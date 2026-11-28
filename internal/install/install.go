// Package install copies the running binary into a prefix and removes exactly
// what it installed. It never calls sudo and never touches paths that are not
// recorded in its manifest (except in the explicit, typed-confirmation
// fallback for binaries installed by other means).
package install

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	BinaryName       = "portscope"
	manifestVersion  = 1
	manifestFileName = "install.json"
)

// Env carries everything that touches the machine, so tests can inject
// temporary directories and never see the real home.
type Env struct {
	Home      string                        // user home directory
	Exe       string                        // path of the running binary
	Path      string                        // value of $PATH
	Version   string                        // version being installed
	TempRoots []string                      // directories treated as temporary
	Now       func() time.Time              // defaults to time.Now
	Running   func(binary string) []int     // PIDs of other portscope processes running binary (e.g. `ui`)
	Confirm   func(prompt string) bool      // y/N prompt
	Typed     func(prompt string) string    // free-text prompt
	Logf      func(format string, a ...any) // user-facing messages
}

func (e Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}
func (e Env) logf(f string, a ...any) {
	if e.Logf != nil {
		e.Logf(f, a...)
	}
}

// SupportDir is where the manifest lives.
func (e Env) SupportDir() string {
	return filepath.Join(e.Home, "Library", "Application Support", "PortScope")
}
func (e Env) ManifestPath() string { return filepath.Join(e.SupportDir(), manifestFileName) }

// DefaultPrefix is ~/.local/bin.
func (e Env) DefaultPrefix() string { return filepath.Join(e.Home, ".local", "bin") }

// Manifest records what Install wrote.
type Manifest struct {
	ManifestVersion int       `json:"manifest_version"`
	Binary          string    `json:"binary"`
	SHA256          string    `json:"sha256"`
	Version         string    `json:"version"`
	InstalledAt     time.Time `json:"installed_at"`
}

var ErrNoManifest = errors.New("no install manifest")

func ReadManifest(e Env) (Manifest, error) {
	b, err := os.ReadFile(e.ManifestPath())
	if errors.Is(err, os.ErrNotExist) {
		return Manifest{}, ErrNoManifest
	}
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, fmt.Errorf("manifest %s is unreadable: %w", e.ManifestPath(), err)
	}
	if m.ManifestVersion != manifestVersion || !filepath.IsAbs(m.Binary) || len(m.SHA256) != 64 {
		return Manifest{}, fmt.Errorf("manifest %s is not valid", e.ManifestPath())
	}
	return m, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// writeAtomic writes data to path through a temp file in the same directory.
func writeAtomic(path string, mode os.FileMode, write func(io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".portscope-tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if err := write(tmp); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// Result describes a completed install.
type Result struct {
	Binary   string
	SHA256   string
	Manifest string
	OnPath   bool
	Replaced bool
}

// Install copies the running binary to prefix/portscope (prefix defaults to
// ~/.local/bin) and writes the manifest. yes answers the overwrite prompt.
func Install(e Env, prefix string, yes bool) (Result, error) {
	if prefix == "" {
		prefix = e.DefaultPrefix()
	}
	prefix, err := filepath.Abs(prefix)
	if err != nil {
		return Result{}, err
	}
	src, err := filepath.EvalSymlinks(e.Exe)
	if err != nil {
		return Result{}, fmt.Errorf("cannot resolve the running binary: %w", err)
	}
	if st, err := os.Stat(prefix); err == nil && !st.IsDir() {
		return Result{}, fmt.Errorf("prefix %s is not a directory", prefix)
	}
	dest := filepath.Join(prefix, BinaryName)
	if resolved, err := filepath.EvalSymlinks(dest); err == nil && resolved == src {
		return Result{}, fmt.Errorf("%s is already the running binary; nothing to install", dest)
	}
	// One install at a time: refuse to orphan a recorded install elsewhere.
	old, merr := ReadManifest(e)
	switch {
	case merr == nil && old.Binary != dest:
		return Result{}, fmt.Errorf("PortScope is already installed at %s; run `portscope uninstall` first or use --prefix %s", old.Binary, filepath.Dir(old.Binary))
	case merr != nil && !errors.Is(merr, ErrNoManifest):
		return Result{}, merr
	}
	replaced := false
	if _, err := os.Lstat(dest); err == nil {
		replaced = true
		if !yes && (e.Confirm == nil || !e.Confirm(fmt.Sprintf("%s already exists. Overwrite?", dest))) {
			return Result{}, errors.New("cancelled")
		}
	}
	if err := os.MkdirAll(prefix, 0o755); err != nil {
		return Result{}, fmt.Errorf("cannot create %s: %w (choose a writable --prefix; PortScope never uses sudo)", prefix, err)
	}
	var sum string
	err = writeAtomic(dest, 0o755, func(w io.Writer) error {
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		h := sha256.New()
		if _, err := io.Copy(io.MultiWriter(w, h), in); err != nil {
			return err
		}
		sum = hex.EncodeToString(h.Sum(nil))
		return nil
	})
	if err != nil {
		return Result{}, fmt.Errorf("cannot write %s: %w (choose a writable --prefix; PortScope never uses sudo)", dest, err)
	}
	m := Manifest{ManifestVersion: manifestVersion, Binary: dest, SHA256: sum, Version: e.Version, InstalledAt: e.now().Truncate(time.Second)}
	if err := os.MkdirAll(e.SupportDir(), 0o755); err == nil {
		err = writeAtomic(e.ManifestPath(), 0o644, func(w io.Writer) error {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(m)
		})
	}
	if err != nil {
		if !replaced {
			os.Remove(dest) // do not leave an untracked file behind
		}
		return Result{}, fmt.Errorf("cannot write manifest: %w", err)
	}
	return Result{Binary: dest, SHA256: sum, Manifest: e.ManifestPath(), OnPath: onPath(e.Path, prefix), Replaced: replaced}, nil
}

func onPath(pathEnv, dir string) bool {
	for _, p := range filepath.SplitList(pathEnv) {
		if p != "" && filepath.Clean(p) == filepath.Clean(dir) {
			return true
		}
	}
	return false
}

// PathHint is the instruction shown when the prefix is not on PATH.
func PathHint(prefix string) string {
	return fmt.Sprintf("%s is not on your PATH. Add it with:\n  echo 'export PATH=\"%s:$PATH\"' >> ~/.zshrc && source ~/.zshrc", prefix, prefix)
}

// Plan is what Uninstall will remove.
type Plan struct {
	FromManifest bool
	Binary       string
	BinaryGone   bool     // manifest names a binary that no longer exists
	Remove       []string // paths that will be removed, in deletion order (support dir only if empty)
	Removed      []string // paths actually deleted (set by Uninstall when not a dry run)
	Warnings     []string
}

func within(path, root string) bool {
	root = filepath.Clean(root)
	return path == root || strings.HasPrefix(path, root+string(filepath.Separator))
}

// refusal returns why the no-manifest path must not be deleted, or "".
func refusal(e Env, path string) string {
	if filepath.Base(path) != BinaryName {
		return fmt.Sprintf("%s is not named %q; refusing to delete it", path, BinaryName)
	}
	for _, part := range strings.Split(path, string(filepath.Separator)) {
		if part == "Cellar" {
			return fmt.Sprintf("%s lives in the Homebrew Cellar; remove it with: brew uninstall portscope", path)
		}
	}
	if strings.Contains(path, "/go-build") {
		return fmt.Sprintf("%s is in the Go build cache (go run); there is nothing to uninstall", path)
	}
	for _, t := range e.TempRoots {
		if t != "" && within(path, t) {
			return fmt.Sprintf("%s is in a temporary directory (go run or a scratch build); there is nothing to uninstall", path)
		}
	}
	return ""
}

// Uninstall removes what the manifest records. Without a manifest it falls
// back to the running binary after a typed "yes". With dryRun nothing is
// deleted or prompted.
func Uninstall(e Env, yes, dryRun, force bool) (Plan, error) {
	m, err := ReadManifest(e)
	switch {
	case err == nil:
		return uninstallManifest(e, m, yes, dryRun, force)
	case errors.Is(err, ErrNoManifest):
		return uninstallLoose(e, dryRun)
	default:
		return Plan{}, err
	}
}

func checkRunning(e Env, binary string) error {
	if e.Running == nil {
		return nil
	}
	if pids := e.Running(binary); len(pids) > 0 {
		return fmt.Errorf("PortScope from %s is still running (PID %v, probably `portscope ui`); stop it first", binary, pids)
	}
	return nil
}

func uninstallManifest(e Env, m Manifest, yes, dryRun, force bool) (Plan, error) {
	p := Plan{FromManifest: true, Binary: m.Binary}
	if filepath.Base(m.Binary) != BinaryName {
		return p, fmt.Errorf("manifest names %s, which is not a %s binary; refusing", m.Binary, BinaryName)
	}
	st, err := os.Lstat(m.Binary)
	switch {
	case errors.Is(err, os.ErrNotExist):
		p.BinaryGone = true
		p.Warnings = append(p.Warnings, m.Binary+" is already gone")
	case err != nil:
		return p, err
	case !st.Mode().IsRegular():
		return p, fmt.Errorf("%s is not a regular file (symlink or directory); refusing to delete it", m.Binary)
	default:
		sum, err := fileSHA256(m.Binary)
		if err != nil {
			return p, err
		}
		if sum != m.SHA256 && !force {
			return p, fmt.Errorf("%s no longer matches the installed checksum (it was replaced or modified); refusing. Use --force to delete it anyway", m.Binary)
		}
		if sum != m.SHA256 {
			p.Warnings = append(p.Warnings, m.Binary+" was modified since install; deleting because of --force")
		}
		if err := checkRunning(e, m.Binary); err != nil {
			return p, err
		}
		p.Remove = append(p.Remove, m.Binary)
	}
	p.Remove = append(p.Remove, e.ManifestPath(), e.SupportDir())
	e.show(p, dryRun)
	if dryRun {
		return p, nil
	}
	if !yes && (e.Confirm == nil || !e.Confirm("Remove the items listed above?")) {
		return p, errors.New("cancelled")
	}
	if !p.BinaryGone {
		if err := os.Remove(m.Binary); err != nil {
			return p, fmt.Errorf("cannot delete %s: %w (nothing else was removed; fix permissions and retry)", m.Binary, err)
		}
		p.Removed = append(p.Removed, m.Binary)
	}
	gone, err := removeSupport(e)
	p.Removed = append(p.Removed, gone...)
	return p, err
}

func (e Env) show(p Plan, dryRun bool) {
	for _, w := range p.Warnings {
		e.logf("note: %s", w)
	}
	verb := "will remove"
	if dryRun {
		verb = "would remove"
	}
	for _, r := range p.Remove {
		if r == e.SupportDir() {
			e.logf("%s: %s (only if empty)", verb, r)
			continue
		}
		e.logf("%s: %s", verb, r)
	}
}

// removeSupport deletes the manifest, then the support directory only if it is
// then empty, so unrelated files are never removed.
func removeSupport(e Env) (removed []string, err error) {
	switch err := os.Remove(e.ManifestPath()); {
	case err == nil:
		removed = append(removed, e.ManifestPath())
	case !errors.Is(err, os.ErrNotExist):
		return removed, err
	}
	switch err := os.Remove(e.SupportDir()); {
	case err == nil:
		removed = append(removed, e.SupportDir())
	case !errors.Is(err, os.ErrNotExist):
		e.logf("left %s in place (not empty)", e.SupportDir())
	}
	return removed, nil
}

func uninstallLoose(e Env, dryRun bool) (Plan, error) {
	p := Plan{Binary: ""}
	exe, err := filepath.EvalSymlinks(e.Exe)
	if err != nil {
		return p, fmt.Errorf("no install manifest, and the running binary cannot be resolved: %w", err)
	}
	p.Binary = exe
	if why := refusal(e, exe); why != "" {
		return p, errors.New(why)
	}
	if err := unix.Access(filepath.Dir(exe), unix.W_OK); err != nil {
		return p, fmt.Errorf("no install manifest, and %s is not writable. PortScope never uses sudo; to remove it yourself run:\n  rm %q", filepath.Dir(exe), exe)
	}
	if err := checkRunning(e, exe); err != nil {
		return p, err
	}
	p.Remove = []string{exe}
	p.Warnings = append(p.Warnings, "No install manifest found: this binary was not installed by `portscope install`.")
	e.show(p, dryRun)
	if dryRun {
		return p, nil
	}
	if e.Typed == nil {
		return p, errors.New("cancelled")
	}
	ans := e.Typed(fmt.Sprintf("Type 'yes' to delete %s:", exe))
	if strings.ToLower(strings.TrimSpace(ans)) != "yes" {
		return p, errors.New("cancelled")
	}
	if err := os.Remove(exe); err != nil {
		return p, fmt.Errorf("cannot delete %s: %w", exe, err)
	}
	p.Removed = []string{exe}
	return p, nil
}
