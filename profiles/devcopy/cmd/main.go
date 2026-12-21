// Command devcopy rewrites a profile file from stdin into the local copy
// profiles/run.sh boots, printing each change to stderr.
// Usage: devcopy gateway|dashboard < in.yaml > out.yaml
package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ahmedabdou14/o2router/profiles/devcopy"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "devcopy:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return errors.New("usage: devcopy gateway|dashboard < in.yaml > out.yaml")
	}
	src, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	var out []byte
	var notes []string
	switch os.Args[1] {
	case "gateway":
		out, notes, err = devcopy.Gateway(src)
	case "dashboard":
		out, notes, err = devcopy.Dashboard(src, func(path string) bool {
			_, err := os.Stat(path)
			return err == nil
		})
	default:
		return fmt.Errorf("unknown file kind %q, want gateway or dashboard", os.Args[1])
	}
	if err != nil {
		return err
	}
	for _, n := range notes {
		fmt.Fprintln(os.Stderr, "  local copy only:", n)
	}
	_, err = os.Stdout.Write(out)
	return err
}
