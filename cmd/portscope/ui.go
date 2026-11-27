package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/tuannamm/portscope/internal/web"
)

// version is reported by the web API; override with -ldflags "-X main.version=1.2.3".
var version = "0.2.0-dev"

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func openBrowser(url string) error { return exec.Command("open", url).Run() }

func runUI(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runUIWith(ctx, args, os.Stdout, os.Stderr, openBrowser)
}

func runUIWith(ctx context.Context, args []string, stdout, stderr io.Writer, open func(string) error) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", 0, "fixed port on 127.0.0.1 (default: random)")
	noOpen := fs.Bool("no-open", false, "do not open the browser")
	if err := fs.Parse(orderedFlags(args, map[string]bool{"port": true})); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments")
	}
	if *port < 0 || *port > 65535 {
		return fmt.Errorf("invalid port %d", *port)
	}
	token, err := newToken()
	if err != nil {
		return err
	}
	ln, err := web.Listen(*port)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/#token=%s", ln.Addr().(*net.TCPAddr).Port, token)
	fmt.Fprintln(stdout, url)
	fmt.Fprintln(stderr, "PortScope dashboard running. Press Ctrl+C to stop.")
	if !*noOpen {
		if err := open(url); err != nil {
			fmt.Fprintln(stderr, "Could not open the browser:", err)
		}
	}
	return web.Run(ctx, ln, web.Config{Token: token, Version: version, Logf: func(f string, a ...any) { fmt.Fprintf(stderr, f+"\n", a...) }})
}
