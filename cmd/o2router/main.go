//go:debug x509usefallbackroots=1

// Command o2router runs the O2 Router AI gateway binary, embedding unforked Bifrost OSS
// with all built-in O2 Router plugins wired via declarative o2router.yaml configuration.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"go.opentelemetry.io/otel"

	"github.com/ahmedabdou14/o2router"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/observability"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
)

func main() {
	if err := run(); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		_, _ = fmt.Fprintf(os.Stderr, "o2router: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "keys" {
		return generateKey(os.Args[2:], os.Stdout)
	}
	observability.StartRuntime(otel.GetMeterProvider())
	return gateway.Main(context.Background(), o2router.Factories()...)
}

func generateKey(args []string, out io.Writer) error {
	if len(args) != 3 || args[0] != "generate" || args[1] != "-out" || args[2] == "" {
		return errors.New("usage: o2router keys generate -out <new file>")
	}
	dir, name := filepath.Split(args[2])
	if name == "" {
		return errors.New("keys generate: -out must name a file")
	}
	if dir == "" {
		dir = "."
	}
	secret, digest, err := apikeys.GenerateKey()
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = file.WriteString(secret)
	if err := errors.Join(err, file.Close()); err != nil {
		return errors.Join(err, root.Remove(name))
	}
	_, err = fmt.Fprintln(out, digest)
	return err
}
