package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/tuannamm/portscope/internal/action"
	"github.com/tuannamm/portscope/internal/docker"
	"github.com/tuannamm/portscope/internal/kill"
	"github.com/tuannamm/portscope/internal/model"
	"github.com/tuannamm/portscope/internal/scan"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
)

func val[T any](v model.Value[T]) string {
	if v.Reason != "" {
		return "unknown (" + v.Reason + ")"
	}
	text := fmt.Sprint(v.Value)
	if v.Note != "" {
		text += " (" + v.Note + ")"
	}
	return text
}

// orderedFlags lets the standard flag parser accept options on either side of a target.
func orderedFlags(args []string, values map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && values[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			positional = append(positional, a)
		}
	}
	return append(flags, positional...)
}
func cell(v model.Value[string]) string {
	if v.Reason != "" || v.Value == "" {
		return "—"
	}
	return val(v)
}
func project(h model.Holder) string {
	if h.Cwd.Reason != "" || h.Cwd.Value == "" || (h.Cwd.Value == "/" && h.Branch.Reason != "") {
		return "—"
	}
	cwd := h.Cwd.Value
	if home, err := os.UserHomeDir(); err == nil {
		home = filepath.Clean(home)
		if home != "/" {
			if cwd == home {
				cwd = "~"
			} else if strings.HasPrefix(cwd, home+string(filepath.Separator)) {
				cwd = "~" + strings.TrimPrefix(cwd, home)
			}
		}
	}
	if h.Branch.Reason != "" {
		return cwd
	}
	return cwd + " · " + h.Branch.Value
}
func confirm(prompt string) bool {
	fmt.Fprint(os.Stderr, prompt+" [y/N] ")
	s, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(s), "y") || strings.EqualFold(strings.TrimSpace(s), "yes")
}
func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "portscope:", e)
		os.Exit(1)
	}
}
func run(args []string) error {
	cmd := "ls"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd = args[0]
		args = args[1:]
	}
	if cmd == "ui" {
		return runUI(args)
	}
	switch cmd {
	case "free":
		return runFree(args)
	case "install":
		return runInstall(args)
	case "uninstall":
		return runUninstall(args)
	case "version":
		return runVersion(args, os.Stdout)
	}
	if cmd == "ls" && len(args) == 1 && args[0] == "--version" {
		return runVersion(nil, os.Stdout)
	}
	if cmd == "kill" {
		return runKill(args)
	}
	fs := flag.NewFlagSet("portscope", flag.ContinueOnError)
	tcp := fs.Bool("tcp", false, "TCP only")
	udp := fs.Bool("udp", false, "UDP only")
	mine := fs.Bool("mine", false, "current user only")
	search := fs.String("search", "", "search")
	asJSON := fs.Bool("json", false, "JSON output")
	showAll := fs.Bool("all", false, "show system and ephemeral UDP sockets")
	if err := fs.Parse(orderedFlags(args, map[string]bool{"search": true})); err != nil {
		return err
	}
	if fs.NArg() > 1 || (fs.NArg() == 1 && cmd != "ls") {
		return fmt.Errorf("unexpected arguments")
	}
	if fs.NArg() == 1 {
		cmd = fs.Arg(0)
	}
	port := 0
	if cmd != "ls" {
		n, e := strconv.Atoi(cmd)
		if e != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid port %q", cmd)
		}
		port = n
	}
	r, e := scan.Scan(context.Background())
	if e != nil {
		return e
	}
	uid := uint32(os.Getuid())
	filtered := []model.Socket{}
	for _, s := range r.Sockets {
		if port != 0 && s.Port != port || *tcp && !*udp && s.Proto != "tcp" || *udp && !*tcp && s.Proto != "udp" {
			continue
		}
		hs := []model.Holder{}
		for _, h := range s.Holders {
			if *mine && (h.UID.Reason != "" || h.UID.Value != uid) {
				continue
			}
			searchText := fmt.Sprintf("%v %v %v %v", h.Name.Value, h.App.Value, h.Cwd.Value, h.Argv.Value)
			if h.Executable.Reason == "" && docker.IsBackend(h.Executable.Value) {
				for _, c := range s.Containers {
					searchText += " " + c.Name + " " + c.Image + " " + c.ComposeProject + " " + c.ComposeService
				}
			}
			if *search != "" && !strings.Contains(strings.ToLower(searchText), strings.ToLower(*search)) {
				continue
			}
			hs = append(hs, h)
		}
		if len(hs) > 0 {
			s.Holders = hs
			hasBackend := false
			for _, h := range hs {
				if h.Executable.Reason == "" && docker.IsBackend(h.Executable.Value) {
					hasBackend = true
					break
				}
			}
			if !hasBackend {
				s.Containers = nil
			}
			filtered = append(filtered, s)
		}
	}
	r.Sockets = filtered
	hidden := hiddenCounts{}
	if port == 0 {
		r.Sockets, hidden = listVisibility(r.Sockets, *showAll)
	}
	if port != 0 && len(filtered) == 0 {
		return fmt.Errorf("port %d not found", port)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if port == 0 {
			return enc.Encode(struct {
				model.Result
				Hidden hiddenCounts `json:"hidden"`
			}{r, hidden})
		}
		return enc.Encode(r)
	}
	for _, w := range r.Warnings {
		fmt.Fprintln(os.Stderr, "Note:", w)
	}
	if port != 0 {
		for _, s := range r.Sockets {
			fmt.Printf("%d %s%s %s\n", s.Port, s.Proto, s.Family, s.Address)
			for _, h := range s.Holders {
				fmt.Printf("  PID: %d\n  Name: %s\n  User: %s (UID %s)\n  PPID: %s\n  Start: %s\n  Executable: %s\n  Argv: %s\n  CWD: %s\n  App: %s\n  Branch: %s\n", h.PID, val(h.Name), val(h.User), val(h.UID), val(h.PPID), val(h.Start), val(h.Executable), val(h.Argv), val(h.Cwd), val(h.App), val(h.Branch))
				fmt.Printf("  Category: %s (%s)\n", h.Category, h.CategoryReason)
				for _, hint := range h.Hints {
					fmt.Printf("  Hint: %s\n  %s\n", hint.Message, hint.Action)
				}
				if h.ReportedOnly {
					fmt.Println("  Reported owner; holder list may be incomplete.")
				}
			}
			for _, c := range s.Containers {
				inferred := ""
				if !c.Exact {
					inferred = " (inferred)"
				}
				fmt.Printf("  Container: %s (%s)%s\n    Image: %s\n    Compose: %s / %s\n    Container port: %d\n", c.Name, c.ID, inferred, c.Image, c.ComposeProject, c.ComposeService, c.ContainerPort)
			}
		}
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PORT\tPROTO\tADDR\tPID\tPROCESS\tAPP\tPROJECT (CWD · BRANCH)\tUSER")
	for _, s := range r.Sockets {
		for _, h := range s.Holders {
			n := cell(h.Name)
			if h.ReportedOnly {
				n += "*"
			}
			app := cell(h.App)
			if h.Executable.Reason == "" && docker.IsBackend(h.Executable.Value) && len(s.Containers) > 0 {
				names := make([]string, 0, len(s.Containers))
				for _, c := range s.Containers {
					names = append(names, c.Name)
				}
				app = "docker: " + strings.Join(names, ", ")
			}
			fmt.Fprintf(w, "%d\t%s%s\t%s\t%d\t%s\t%s\t%s\t%s\n", s.Port, s.Proto, s.Family, s.Address, h.PID, n, app, project(h), cell(h.User))
		}
	}
	w.Flush()
	if *showAll {
		fmt.Fprintf(os.Stderr, "%d hidden by default (system: %d, ephemeral UDP: %d) — showing all\n", hidden.System+hidden.EphemeralUDP, hidden.System, hidden.EphemeralUDP)
	} else {
		fmt.Fprintf(os.Stderr, "%d hidden (system: %d, ephemeral UDP: %d) — use --all to show\n", hidden.System+hidden.EphemeralUDP, hidden.System, hidden.EphemeralUDP)
	}
	fmt.Fprintln(os.Stderr, "* Reported owner; holder list may be incomplete. Results are snapshots.")
	return nil
}

type hiddenCounts struct {
	System       int `json:"system"`
	EphemeralUDP int `json:"ephemeral_udp"`
}

// listVisibility filters and counts holder rows after the explicit list filters.
// The original scan inventory and its socket annotations remain unchanged.
func listVisibility(sockets []model.Socket, all bool) ([]model.Socket, hiddenCounts) {
	visible := make([]model.Socket, 0, len(sockets))
	counts := hiddenCounts{}
	for _, s := range sockets {
		holders := make([]model.Holder, 0, len(s.Holders))
		for _, h := range s.Holders {
			hidden := false
			if h.Category == "system" {
				counts.System++
				hidden = true
			} else if s.HiddenByDefault && s.HiddenReason == "ephemeral_udp" {
				counts.EphemeralUDP++
				hidden = true
			}
			if !hidden {
				holders = append(holders, h)
			}
		}
		if all {
			visible = append(visible, s)
			continue
		}
		if len(holders) == 0 {
			continue
		}
		s.Holders = holders
		hasBackend := false
		for _, h := range holders {
			if h.Executable.Reason == "" && docker.IsBackend(h.Executable.Value) {
				hasBackend = true
				break
			}
		}
		if !hasBackend {
			s.Containers = nil
		}
		visible = append(visible, s)
	}
	return visible, counts
}

func runKill(args []string) error { return runKillWith(args, scan.Scan, kill.System{}, confirm) }
func runKillWith(args []string, scanner func(context.Context) (model.Result, error), sys kill.Signaller, ask func(string) bool) error {
	fs := flag.NewFlagSet("kill", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "skip initial confirmation")
	pid := fs.Int("pid", 0, "select holder PID")
	all := fs.Bool("all-holders", false, "select all holders")
	force := fs.Bool("force", false, "allow SIGKILL escalation")
	allow := fs.Bool("allow-system", false, "allow system executables")
	timeout := fs.Duration("timeout", 3*time.Second, "SIGTERM wait")
	if e := fs.Parse(orderedFlags(args, map[string]bool{"pid": true, "timeout": true})); e != nil {
		return e
	}
	if fs.NArg() > 1 || *timeout < 0 || (*pid != 0 && *all) || *pid < 0 {
		return fmt.Errorf("invalid kill options")
	}
	target := 0
	if fs.NArg() == 1 {
		var err error
		target, err = strconv.Atoi(fs.Arg(0))
		if err != nil || target < 1 || target > 65535 {
			return fmt.Errorf("invalid port")
		}
	} else if *pid == 0 {
		return fmt.Errorf("kill requires a port or explicit --pid")
	}
	r, e := scanner(context.Background())
	if e != nil {
		return e
	}
	for _, w := range r.Warnings {
		fmt.Fprintln(os.Stderr, "Note:", w)
	}
	var holders []model.Holder
	if target == 0 {
		h := sys.Lookup(*pid)
		holders = []model.Holder{h}
		fmt.Fprintf(os.Stderr, "PID %d %s user %s start %s\n", h.PID, val(h.Name), val(h.User), val(h.Start))
		fmt.Fprintf(os.Stderr, "  executable: %s; argv: %s\n", val(h.Executable), val(h.Argv))
	} else {
		for _, s := range r.Sockets {
			if s.Port != target {
				continue
			}
			for _, h := range s.Holders {
				fmt.Fprintf(os.Stderr, "port %d %s%s %s: PID %d %s user %s start %s\n", s.Port, s.Proto, s.Family, s.Address, h.PID, val(h.Name), val(h.User), val(h.Start))
				fmt.Fprintf(os.Stderr, "  executable: %s; argv: %s\n", val(h.Executable), val(h.Argv))
				for _, hint := range h.Hints {
					fmt.Fprintf(os.Stderr, "  Hint: %s\n  %s\n", hint.Message, hint.Action)
				}
				if h.Executable.Reason == "" && docker.IsBackend(h.Executable.Value) {
					for _, c := range s.Containers {
						fmt.Fprintf(os.Stderr, "  Suggestion: docker stop %s\n", "'"+strings.ReplaceAll(c.Name, "'", "'\\''")+"'")
					}
				}
				if h.ReportedOnly {
					fmt.Fprintln(os.Stderr, "  reported owner; holder list may be incomplete")
				}
			}
		}
		var err error
		if holders, err = action.ResolvePort(r, target, *pid, *all); err != nil {
			return err
		}
	}
	holders, refused, warnings := action.Preflight(sys, holders, *allow)
	var failures []string
	for _, rf := range refused {
		msg := fmt.Sprintf("PID %d refused: %v", rf.Holder.PID, rf.Err)
		fmt.Fprintln(os.Stderr, msg)
		failures = append(failures, msg)
	}
	if len(holders) == 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	for range warnings {
		fmt.Fprintln(os.Stderr, "WARNING: killing Docker backend stops Docker as a whole, not just one container.")
	}
	if !*yes && !ask("Send SIGTERM to selected process(es)?") {
		return fmt.Errorf("cancelled")
	}
	for _, h := range holders {
		o := action.Terminate(context.Background(), sys, h, syscall.SIGTERM, *timeout, *allow)
		if !o.Signalled {
			failures = append(failures, fmt.Sprintf("PID %d SIGTERM: %v", h.PID, o.Err))
			continue
		}
		fmt.Fprintf(os.Stderr, "PID %d: SIGTERM sent\n", h.PID)
		if !o.Exited {
			if !*force && !ask(fmt.Sprintf("PID %d still running; send SIGKILL?", h.PID)) {
				failures = append(failures, fmt.Sprintf("PID %d still running", h.PID))
				continue
			}
			if e := action.Signal(sys, h, syscall.SIGKILL, *allow); e != nil {
				failures = append(failures, fmt.Sprintf("PID %d SIGKILL: %v", h.PID, e))
			} else {
				fmt.Fprintf(os.Stderr, "PID %d: SIGKILL sent\n", h.PID)
			}
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}
