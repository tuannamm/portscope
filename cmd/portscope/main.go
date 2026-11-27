package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/tuannamm/portscope/internal/kill"
	"github.com/tuannamm/portscope/internal/model"
	"github.com/tuannamm/portscope/internal/process"
	"github.com/tuannamm/portscope/internal/scan"
	"os"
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
	return fmt.Sprint(v.Value)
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
		return fmt.Errorf("ui is reserved for a future release")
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
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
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
			if *search != "" && !strings.Contains(strings.ToLower(fmt.Sprintf("%v %v %v %v", h.Name.Value, h.App.Value, h.Cwd.Value, h.Argv.Value)), strings.ToLower(*search)) {
				continue
			}
			hs = append(hs, h)
		}
		if len(hs) > 0 {
			s.Holders = hs
			filtered = append(filtered, s)
		}
	}
	r.Sockets = filtered
	if port != 0 && len(filtered) == 0 {
		return fmt.Errorf("port %d not found", port)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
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
				if h.ReportedOnly {
					fmt.Println("  Reported owner; holder list may be incomplete.")
				}
			}
		}
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PORT\tPROTO\tADDR\tPID\tPROCESS\tAPP\tPROJECT (CWD · BRANCH)\tUSER")
	for _, s := range r.Sockets {
		for _, h := range s.Holders {
			n := val(h.Name)
			if h.ReportedOnly {
				n += "*"
			}
			fmt.Fprintf(w, "%d\t%s%s\t%s\t%d\t%s\t%s\t%s · %s\t%s\n", s.Port, s.Proto, s.Family, s.Address, h.PID, n, val(h.App), val(h.Cwd), val(h.Branch), val(h.User))
		}
	}
	w.Flush()
	fmt.Fprintln(os.Stderr, "* Reported owner; holder list may be incomplete. Results are snapshots.")
	return nil
}
func runKill(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("kill requires a port or PID")
	}
	target, e := strconv.Atoi(args[0])
	if e != nil || target < 1 {
		return fmt.Errorf("invalid target")
	}
	fs := flag.NewFlagSet("kill", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "skip initial confirmation")
	pid := fs.Int("pid", 0, "select holder PID")
	all := fs.Bool("all-holders", false, "select all holders")
	force := fs.Bool("force", false, "allow SIGKILL escalation")
	allow := fs.Bool("allow-system", false, "allow system executables")
	timeout := fs.Duration("timeout", 3*time.Second, "SIGTERM wait")
	if e = fs.Parse(args[1:]); e != nil {
		return e
	}
	if fs.NArg() > 0 || *timeout < 0 || (*pid != 0 && *all) {
		return fmt.Errorf("invalid kill options")
	}
	r, e := scan.Scan(context.Background())
	if e != nil {
		return e
	}
	for _, w := range r.Warnings {
		fmt.Fprintln(os.Stderr, "Note:", w)
	}
	holders := map[int]model.Holder{}
	for _, s := range r.Sockets {
		if s.Port == target {
			for _, h := range s.Holders {
				holders[h.PID] = h
				fmt.Fprintf(os.Stderr, "port %d %s%s %s: PID %d %s user %s start %s\n", s.Port, s.Proto, s.Family, s.Address, h.PID, val(h.Name), val(h.User), val(h.Start))
				fmt.Fprintf(os.Stderr, "  executable: %s; argv: %s\n", val(h.Executable), val(h.Argv))
				if h.ReportedOnly {
					fmt.Fprintln(os.Stderr, "  reported owner; holder list may be incomplete")
				}
			}
		}
	}
	if len(holders) == 0 {
		if *pid != 0 || *all {
			return fmt.Errorf("port %d not found", target)
		}
		h := process.Lookup(target)
		holders[target] = h
		fmt.Fprintf(os.Stderr, "PID %d %s user %s start %s\n", target, val(h.Name), val(h.User), val(h.Start))
		fmt.Fprintf(os.Stderr, "  executable: %s; argv: %s\n", val(h.Executable), val(h.Argv))
	}
	if len(holders) > 1 && *pid == 0 && !*all {
		return fmt.Errorf("multiple holders; select --pid or --all-holders")
	}
	if *pid != 0 {
		h, ok := holders[*pid]
		if !ok {
			return fmt.Errorf("PID %d is not a reported holder", *pid)
		}
		holders = map[int]model.Holder{*pid: h}
	}
	for _, h := range holders {
		if h.Name.Value == "com.docker.backend" || strings.Contains(h.Executable.Value, "com.docker.backend") {
			fmt.Fprintln(os.Stderr, "WARNING: killing Docker backend stops Docker as a whole, not just one container.")
		}
	}
	if !*yes && !confirm("Send SIGTERM to selected process(es)?") {
		return fmt.Errorf("cancelled")
	}
	sys := kill.System{}
	var failures []string
	for _, h := range holders {
		if e := kill.Send(sys, h, syscall.SIGTERM, *allow); e != nil {
			failures = append(failures, fmt.Sprintf("PID %d SIGTERM: %v", h.PID, e))
			continue
		}
		fmt.Fprintf(os.Stderr, "PID %d: SIGTERM sent\n", h.PID)
		if e := kill.Wait(context.Background(), sys, h, *timeout); e != nil {
			if !*force && !confirm(fmt.Sprintf("PID %d still running; send SIGKILL?", h.PID)) {
				failures = append(failures, fmt.Sprintf("PID %d still running", h.PID))
				continue
			}
			if e = kill.Send(sys, h, syscall.SIGKILL, *allow); e != nil {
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
