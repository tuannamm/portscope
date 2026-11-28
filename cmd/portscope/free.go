package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/tuannamm/portscope/internal/freeport"
	"github.com/tuannamm/portscope/internal/model"
	"github.com/tuannamm/portscope/internal/scan"
)

func runFree(args []string) error {
	return runFreeWith(context.Background(), args, scan.Scan, freeport.CanBind, os.Stdout, os.Stderr)
}

// runFreeWith prints free ports, one per line (or JSON), and exits nonzero when
// fewer than --count were found.
func runFreeWith(ctx context.Context, args []string, scanner func(context.Context) (model.Result, error), bind freeport.Binder, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("free", flag.ContinueOnError)
	fs.SetOutput(stderr)
	count := fs.Int("count", freeport.DefaultCount, "how many free ports to find (1-20)")
	udp := fs.Bool("udp", false, "look for UDP ports instead of TCP")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(orderedFlags(args, map[string]bool{"count": true})); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return fmt.Errorf("unexpected arguments")
	}
	opt := freeport.Options{Start: freeport.DefaultStart, Count: *count, Proto: "tcp"}
	if *udp {
		opt.Proto = "udp"
	}
	if fs.NArg() == 1 {
		n, err := strconv.Atoi(fs.Arg(0))
		if err != nil {
			return fmt.Errorf("invalid start port %q", fs.Arg(0))
		}
		opt.Start = n
	}
	if err := opt.Validate(); err != nil {
		return err
	}
	r, err := scanner(ctx)
	if err != nil {
		return err
	}
	res, ferr := freeport.Find(ctx, r, opt, bind)
	if ferr != nil && !errors.Is(ferr, freeport.ErrNoneFree) {
		return ferr
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
	} else {
		for _, p := range res.Ports {
			fmt.Fprintln(stdout, p)
		}
		fmt.Fprintln(stderr, "Note:", freeport.Note)
	}
	if ferr != nil {
		return fmt.Errorf("found %d of %d free %s ports in the %d ports checked from %d", len(res.Ports), opt.Count, opt.Proto, res.Checked, opt.Start)
	}
	return nil
}
