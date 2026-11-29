package main

import (
	"fmt"
	"io"
)

// version is reported by `portscope version` and the web API; override with
// -ldflags "-X main.version=1.2.3".
var version = "0.4.0"

func runVersion(args []string, out io.Writer) error {
	if len(args) > 0 {
		return fmt.Errorf("version takes no arguments")
	}
	_, err := fmt.Fprintln(out, version)
	return err
}
