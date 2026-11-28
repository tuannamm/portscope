package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tuannamm/portscope/internal/install"
	"github.com/tuannamm/portscope/internal/scan"
)

func tempRoots() []string {
	roots := []string{"/tmp", "/private/tmp", "/var/folders", "/private/var/folders"}
	if t := os.TempDir(); t != "" {
		roots = append(roots, t)
		if r, err := filepath.EvalSymlinks(t); err == nil {
			roots = append(roots, r)
		}
	}
	return roots
}

// runningFrom lists other PortScope processes (such as `portscope ui`) that
// hold sockets and run the given binary.
func runningFrom(binary string) []int {
	r, err := scan.Scan(context.Background())
	if err != nil {
		return nil
	}
	seen := map[int]bool{}
	var pids []int
	for _, s := range r.Sockets {
		for _, h := range s.Holders {
			if h.PID == os.Getpid() || h.Executable.Reason != "" || seen[h.PID] {
				continue
			}
			if exe, err := filepath.EvalSymlinks(h.Executable.Value); err == nil && exe == binary {
				seen[h.PID] = true
				pids = append(pids, h.PID)
			}
		}
	}
	return pids
}

func realInstallEnv(stderr io.Writer) (install.Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return install.Env{}, err
	}
	exe, err := os.Executable()
	if err != nil {
		return install.Env{}, err
	}
	return install.Env{
		Home: home, Exe: exe, Path: os.Getenv("PATH"), Version: version, TempRoots: tempRoots(),
		Now:     time.Now,
		Running: runningFrom,
		Confirm: confirm,
		Typed: func(prompt string) string {
			fmt.Fprint(stderr, prompt+" ")
			s, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			return s
		},
		Logf: func(f string, a ...any) { fmt.Fprintf(stderr, f+"\n", a...) },
	}, nil
}

func runInstall(args []string) error {
	env, err := realInstallEnv(os.Stderr)
	if err != nil {
		return err
	}
	return runInstallWith(args, env, os.Stdout, os.Stderr)
}

func runInstallWith(args []string, env install.Env, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	prefix := fs.String("prefix", "", "install directory (default ~/.local/bin)")
	yes := fs.Bool("yes", false, "overwrite an existing install without asking")
	if err := fs.Parse(orderedFlags(args, map[string]bool{"prefix": true})); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments")
	}
	r, err := install.Install(env, *prefix, *yes)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Installed %s (sha256 %s)\nManifest: %s\n", r.Binary, r.SHA256, r.Manifest)
	if !r.OnPath {
		fmt.Fprintln(stdout, install.PathHint(filepath.Dir(r.Binary)))
	}
	return nil
}

func runUninstall(args []string) error {
	env, err := realInstallEnv(os.Stderr)
	if err != nil {
		return err
	}
	return runUninstallWith(args, env, os.Stdout, os.Stderr)
}

func runUninstallWith(args []string, env install.Env, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	yes := fs.Bool("yes", false, "skip the confirmation (not enough without an install manifest)")
	dry := fs.Bool("dry-run", false, "list what would be removed and remove nothing")
	force := fs.Bool("force", false, "remove the binary even if it no longer matches the installed checksum")
	if err := fs.Parse(orderedFlags(args, nil)); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments")
	}
	plan, err := install.Uninstall(env, *yes, *dry, *force)
	if err != nil {
		return err
	}
	if *dry {
		fmt.Fprintln(stdout, "Dry run: nothing was removed.")
	} else {
		fmt.Fprintf(stdout, "Removed %s\n", strings.Join(plan.Removed, ", "))
	}
	return nil
}
