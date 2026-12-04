package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"yunqiao/internal/updatesupervisor"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "yunqiao-supervisor: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: yunqiao-supervisor init -config CONFIG -manifest FILE -signature FILE -package FILE | run -config CONFIG")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch args[0] {
	case "init":
		flags := flag.NewFlagSet("init", flag.ContinueOnError)
		flags.SetOutput(os.Stderr)
		configPath := flags.String("config", "", "0600 supervisor JSON config")
		manifestPath := flags.String("manifest", "", "signed update-manifest.json")
		signaturePath := flags.String("signature", "", "raw binary64 update-manifest.sig")
		packagePath := flags.String("package", "", "signed Linux tar.gz package")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || *configPath == "" || *manifestPath == "" || *signaturePath == "" || *packagePath == "" {
			return fmt.Errorf("init requires -config, -manifest, -signature and -package with no positional arguments")
		}
		cfg, err := updatesupervisor.LoadConfig(*configPath)
		if err != nil {
			return err
		}
		return updatesupervisor.Init(ctx, cfg, updatesupervisor.InitOptions{
			ManifestPath: *manifestPath, SignaturePath: *signaturePath, PackagePath: *packagePath,
		})
	case "run":
		flags := flag.NewFlagSet("run", flag.ContinueOnError)
		flags.SetOutput(os.Stderr)
		configPath := flags.String("config", "", "0600 supervisor JSON config")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || *configPath == "" {
			return fmt.Errorf("run requires -config and no positional arguments")
		}
		cfg, err := updatesupervisor.LoadConfig(*configPath)
		if err != nil {
			return err
		}
		supervisor, err := updatesupervisor.New(cfg, updatesupervisor.Dependencies{})
		if err != nil {
			return err
		}
		return supervisor.Run(ctx)
	default:
		return fmt.Errorf("unknown subcommand %q; want init or run", args[0])
	}
}
