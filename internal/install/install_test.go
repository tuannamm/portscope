package install

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type sandbox struct {
	t       *testing.T
	root    string
	env     Env
	logs    []string
	prompts []string
	answer  bool
	typed   string
	running []int
}

// newSandbox builds a fake machine under t.TempDir(); nothing outside it is touched.
func newSandbox(t *testing.T) *sandbox {
	t.Helper()
	root := t.TempDir()
	root, _ = filepath.EvalSymlinks(root)
	s := &sandbox{t: t, root: root, answer: true}
	home := filepath.Join(root, "home")
	os.MkdirAll(filepath.Join(home), 0o755)
	src := filepath.Join(root, "build", "src-portscope")
	os.MkdirAll(filepath.Dir(src), 0o755)
	os.WriteFile(src, []byte("#!/bin/sh\necho portscope-binary-v1\n"), 0o755)
	s.env = Env{Home: home, Exe: src, Path: "/usr/bin", Version: "9.9.9",
		TempRoots: []string{filepath.Join(root, "tmp-area")},
		Now:       func() time.Time { return time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC) },
		Running:   func(string) []int { return s.running },
		Confirm:   func(p string) bool { s.prompts = append(s.prompts, p); return s.answer },
		Typed:     func(p string) string { s.prompts = append(s.prompts, p); return s.typed },
		Logf:      func(f string, a ...any) { s.logs = append(s.logs, fmt.Sprintf(f, a...)) },
	}
	return s
}

func (s *sandbox) install(prefix string) Result {
	s.t.Helper()
	r, err := Install(s.env, prefix, false)
	if err != nil {
		s.t.Fatal(err)
	}
	return r
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestInstallWritesBinaryAndManifest(t *testing.T) {
	s := newSandbox(t)
	prefix := filepath.Join(s.root, "prefix", "bin") // does not exist yet
	r := s.install(prefix)
	dest := filepath.Join(prefix, "portscope")
	if r.Binary != dest || r.OnPath || r.Replaced {
		t.Fatalf("%+v", r)
	}
	st, err := os.Stat(dest)
	if err != nil || st.Mode().Perm() != 0o755 {
		t.Fatal(err, st)
	}
	m, err := ReadManifest(s.env)
	if err != nil || m.Binary != dest || m.Version != "9.9.9" || m.SHA256 != r.SHA256 || m.InstalledAt.IsZero() {
		t.Fatalf("%+v %v", m, err)
	}
	if sum, _ := fileSHA256(dest); sum != m.SHA256 {
		t.Fatal("manifest checksum does not match installed file")
	}
	// No temp files left behind.
	entries, _ := os.ReadDir(prefix)
	if len(entries) != 1 {
		t.Fatal(entries)
	}
	if !strings.HasPrefix(s.env.ManifestPath(), filepath.Join(s.env.Home, "Library", "Application Support", "PortScope")) {
		t.Fatal(s.env.ManifestPath())
	}
}

func TestInstallDefaultPrefixAndPathHint(t *testing.T) {
	s := newSandbox(t)
	r := s.install("")
	if r.Binary != filepath.Join(s.env.Home, ".local", "bin", "portscope") {
		t.Fatal(r.Binary)
	}
	s2 := newSandbox(t)
	s2.env.Path = "/usr/bin:" + filepath.Join(s2.env.Home, ".local", "bin")
	if !s2.install("").OnPath {
		t.Fatal("prefix on PATH not detected")
	}
	if !strings.Contains(PathHint("/x/bin"), "/x/bin") {
		t.Fatal()
	}
}

func TestInstallOverwriteAsks(t *testing.T) {
	s := newSandbox(t)
	prefix := filepath.Join(s.root, "bin")
	s.install(prefix)
	os.WriteFile(s.env.Exe, []byte("new build"), 0o755)
	s.answer = false
	if _, err := Install(s.env, prefix, false); err == nil || len(s.prompts) != 1 {
		t.Fatalf("%v %v", err, s.prompts)
	}
	if b, _ := os.ReadFile(filepath.Join(prefix, "portscope")); strings.Contains(string(b), "new build") {
		t.Fatal("overwritten despite refusal")
	}
	s.answer = true
	r, err := Install(s.env, prefix, false)
	if err != nil || !r.Replaced {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(prefix, "portscope")); string(b) != "new build" {
		t.Fatal("not overwritten")
	}
	// --yes skips the prompt.
	s.prompts = nil
	if _, err := Install(s.env, prefix, true); err != nil || len(s.prompts) != 0 {
		t.Fatal(err, s.prompts)
	}
}

func TestInstallRefusals(t *testing.T) {
	s := newSandbox(t)
	prefixA := filepath.Join(s.root, "a")
	s.install(prefixA)
	// A second prefix would orphan the first install.
	if _, err := Install(s.env, filepath.Join(s.root, "b"), true); err == nil || !strings.Contains(err.Error(), "uninstall") {
		t.Fatal(err)
	}
	// Installing the running binary onto itself.
	s2 := newSandbox(t)
	s2.env.Exe = s2.install(filepath.Join(s2.root, "c")).Binary
	if _, err := Install(s2.env, filepath.Join(s2.root, "c"), true); err == nil {
		t.Fatal("self install accepted")
	}
	// Prefix that is a file, and a prefix that cannot be created.
	s3 := newSandbox(t)
	f := filepath.Join(s3.root, "file")
	os.WriteFile(f, nil, 0o644)
	if _, err := Install(s3.env, f, true); err == nil {
		t.Fatal("file prefix accepted")
	}
	ro := filepath.Join(s3.root, "ro")
	os.Mkdir(ro, 0o555)
	defer os.Chmod(ro, 0o755)
	if _, err := Install(s3.env, filepath.Join(ro, "bin"), true); err == nil || !strings.Contains(err.Error(), "sudo") {
		t.Fatal(err)
	}
	if exists(s3.env.ManifestPath()) {
		t.Fatal("manifest written for a failed install")
	}
}

func TestUninstallRemovesExactlyWhatWasInstalled(t *testing.T) {
	s := newSandbox(t)
	prefix := filepath.Join(s.root, "bin")
	os.MkdirAll(prefix, 0o755)
	bystander := filepath.Join(prefix, "other-tool")
	os.WriteFile(bystander, []byte("keep"), 0o755)
	sibling := filepath.Join(s.env.Home, "Library", "Application Support", "OtherApp", "data")
	os.MkdirAll(filepath.Dir(sibling), 0o755)
	os.WriteFile(sibling, []byte("keep"), 0o644)
	r := s.install(prefix)

	// Dry run deletes nothing, prompts nothing.
	s.prompts = nil
	plan, err := Uninstall(s.env, false, true, false)
	if err != nil || len(s.prompts) != 0 || len(plan.Remove) != 3 || !exists(r.Binary) || !exists(s.env.ManifestPath()) {
		t.Fatalf("%v %v %+v", err, s.prompts, plan)
	}
	if !strings.Contains(strings.Join(s.logs, "\n"), "would remove: "+r.Binary) {
		t.Fatal(s.logs)
	}
	// Declined prompt deletes nothing.
	s.answer = false
	if _, err := Uninstall(s.env, false, false, false); err == nil || !exists(r.Binary) {
		t.Fatal(err)
	}
	// Confirmed.
	s.answer = true
	done, err := Uninstall(s.env, false, false, false)
	if err != nil || len(done.Removed) != 3 || done.Removed[2] != s.env.SupportDir() {
		t.Fatal(err, done.Removed)
	}
	if exists(r.Binary) || exists(s.env.ManifestPath()) || exists(s.env.SupportDir()) {
		t.Fatal("installed files remain")
	}
	if !exists(bystander) || !exists(sibling) || !exists(prefix) || !exists(s.env.Exe) {
		t.Fatal("uninstall removed something it did not install")
	}
}

func TestUninstallYesSkipsPrompt(t *testing.T) {
	s := newSandbox(t)
	r := s.install(filepath.Join(s.root, "bin"))
	s.prompts = nil
	if _, err := Uninstall(s.env, true, false, false); err != nil || len(s.prompts) != 0 || exists(r.Binary) {
		t.Fatal(err, s.prompts)
	}
}

func TestUninstallRefusesTamperedBinary(t *testing.T) {
	s := newSandbox(t)
	r := s.install(filepath.Join(s.root, "bin"))
	os.WriteFile(r.Binary, []byte("malicious replacement"), 0o755)
	if _, err := Uninstall(s.env, true, false, false); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatal(err)
	}
	if !exists(r.Binary) || !exists(s.env.ManifestPath()) {
		t.Fatal("tampered install was touched")
	}
	// Dry run refuses too, so the plan is honest.
	if _, err := Uninstall(s.env, true, true, false); err == nil {
		t.Fatal("dry run hid the refusal")
	}
	// --force deletes it, with a warning.
	if p, err := Uninstall(s.env, true, false, true); err != nil || exists(r.Binary) || len(p.Warnings) == 0 {
		t.Fatal(err)
	}
}

func TestUninstallManifestSafety(t *testing.T) {
	s := newSandbox(t)
	victim := filepath.Join(s.root, "victim.txt")
	os.WriteFile(victim, []byte("precious"), 0o644)
	sum, _ := fileSHA256(victim)
	os.MkdirAll(s.env.SupportDir(), 0o755)
	// A hostile manifest naming another file with its real checksum is still refused by name.
	b := fmt.Sprintf(`{"manifest_version":1,"binary":%q,"sha256":%q,"version":"1","installed_at":"2026-01-01T00:00:00Z"}`, victim, sum)
	os.WriteFile(s.env.ManifestPath(), []byte(b), 0o644)
	if _, err := Uninstall(s.env, true, false, true); err == nil || !exists(victim) {
		t.Fatal("deleted a file that is not named portscope")
	}
	// A symlink at the recorded path is not followed or deleted.
	s2 := newSandbox(t)
	r := s2.install(filepath.Join(s2.root, "bin"))
	target := filepath.Join(s2.root, "target")
	os.WriteFile(target, []byte("t"), 0o644)
	os.Remove(r.Binary)
	os.Symlink(target, r.Binary)
	if _, err := Uninstall(s2.env, true, false, true); err == nil || !exists(target) {
		t.Fatal("followed a symlink")
	}
	// Corrupt manifests are errors, never fall back to deleting the running binary.
	s3 := newSandbox(t)
	os.MkdirAll(s3.env.SupportDir(), 0o755)
	os.WriteFile(s3.env.ManifestPath(), []byte("{broken"), 0o644)
	if _, err := Uninstall(s3.env, true, false, false); err == nil || !exists(s3.env.Exe) {
		t.Fatal(err)
	}
}

func TestUninstallBinaryAlreadyGone(t *testing.T) {
	s := newSandbox(t)
	r := s.install(filepath.Join(s.root, "bin"))
	os.Remove(r.Binary)
	if _, err := Uninstall(s.env, true, false, false); err != nil || exists(s.env.ManifestPath()) {
		t.Fatal(err)
	}
}

func TestUninstallKeepsSupportDirWithForeignFiles(t *testing.T) {
	s := newSandbox(t)
	s.install(filepath.Join(s.root, "bin"))
	foreign := filepath.Join(s.env.SupportDir(), "notes.txt")
	os.WriteFile(foreign, []byte("x"), 0o644)
	plan, err := Uninstall(s.env, true, false, false)
	if err != nil || !exists(foreign) || exists(s.env.ManifestPath()) {
		t.Fatal(err)
	}
	for _, r := range plan.Removed {
		if r == s.env.SupportDir() {
			t.Fatalf("support dir reported as removed but it was kept: %v", plan.Removed)
		}
	}
	if len(plan.Removed) != 2 || plan.Removed[1] != s.env.ManifestPath() {
		t.Fatalf("Removed = %v, want binary and manifest only", plan.Removed)
	}
	if !strings.Contains(strings.Join(s.logs, "\n"), s.env.SupportDir()+" (only if empty)") {
		t.Fatalf("plan does not label the support dir: %v", s.logs)
	}
}

func TestUninstallRefusesWhileRunning(t *testing.T) {
	s := newSandbox(t)
	r := s.install(filepath.Join(s.root, "bin"))
	s.running = []int{4242}
	if _, err := Uninstall(s.env, true, false, true); err == nil || !strings.Contains(err.Error(), "4242") || !exists(r.Binary) {
		t.Fatal(err)
	}
}

func TestUninstallWithoutManifest(t *testing.T) {
	mk := func(s *sandbox, rel ...string) string {
		p := filepath.Join(append([]string{s.root}, rel...)...)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("bin"), 0o755)
		s.env.Exe = p
		return p
	}
	t.Run("typed yes required, --yes style confirm is not enough", func(t *testing.T) {
		s := newSandbox(t)
		p := mk(s, "gopath", "bin", "portscope")
		for _, ans := range []string{"", "y", "no", "yess"} {
			s.typed = ans
			if _, err := Uninstall(s.env, true, false, false); err == nil || !exists(p) {
				t.Fatalf("%q accepted", ans)
			}
		}
		if len(s.prompts) != 4 {
			t.Fatal(s.prompts)
		}
		s.typed = " YES\n"
		if _, err := Uninstall(s.env, true, false, false); err != nil || exists(p) {
			t.Fatal(err)
		}
	})
	t.Run("dry run lists and deletes nothing", func(t *testing.T) {
		s := newSandbox(t)
		p := mk(s, "gopath", "bin", "portscope")
		if plan, err := Uninstall(s.env, false, true, false); err != nil || len(plan.Remove) != 1 || !exists(p) || len(s.prompts) != 0 {
			t.Fatal(err)
		}
	})
	t.Run("homebrew cellar", func(t *testing.T) {
		s := newSandbox(t)
		p := mk(s, "opt", "Cellar", "portscope", "0.3.0", "bin", "portscope")
		s.typed = "yes"
		if _, err := Uninstall(s.env, true, false, true); err == nil || !strings.Contains(err.Error(), "brew uninstall") || !exists(p) || len(s.prompts) != 0 {
			t.Fatal(err)
		}
	})
	t.Run("homebrew symlink resolves into the cellar", func(t *testing.T) {
		s := newSandbox(t)
		real := mk(s, "opt", "Cellar", "portscope", "0.3.0", "bin", "portscope")
		link := filepath.Join(s.root, "opt", "bin", "portscope")
		os.MkdirAll(filepath.Dir(link), 0o755)
		os.Symlink(real, link)
		s.env.Exe = link
		s.typed = "yes"
		if _, err := Uninstall(s.env, true, false, true); err == nil || !exists(real) || !exists(link) {
			t.Fatal(err)
		}
	})
	t.Run("temp dir and go build cache", func(t *testing.T) {
		s := newSandbox(t)
		for _, rel := range [][]string{{"tmp-area", "go-build123", "b001", "exe", "portscope"}, {"cache", "go-build", "ab", "portscope"}} {
			p := mk(s, rel...)
			s.typed = "yes"
			if _, err := Uninstall(s.env, true, false, true); err == nil || !exists(p) {
				t.Fatalf("%v: %v", rel, err)
			}
		}
	})
	t.Run("not named portscope", func(t *testing.T) {
		s := newSandbox(t)
		p := mk(s, "gopath", "bin", "tool")
		s.typed = "yes"
		if _, err := Uninstall(s.env, true, false, true); err == nil || !exists(p) {
			t.Fatal(err)
		}
	})
	t.Run("unwritable directory prints the command, never sudo", func(t *testing.T) {
		s := newSandbox(t)
		p := mk(s, "ro", "portscope")
		os.Chmod(filepath.Dir(p), 0o555)
		defer os.Chmod(filepath.Dir(p), 0o755)
		s.typed = "yes"
		_, err := Uninstall(s.env, true, false, false)
		if err == nil || !strings.Contains(err.Error(), "rm ") || strings.Contains(err.Error(), "sudo rm") || !exists(p) || len(s.prompts) != 0 {
			t.Fatal(err)
		}
	})
}
