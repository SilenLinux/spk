package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var version = "0.2.2"

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `spk `+version+` - Silen package manager

Usage:
  spk [--plain] COMMAND
  spk get PACKAGE... [--branch main|testing]
  spk branch [main|testing]
  spk rm PACKAGE
  spk ls [-a]
  spk search [--exact] PACKAGE
  spk info PACKAGE
  spk sync
  spk update
  spk up | self-update
  spk build
  spk plan FILE.spk ...
  spk verify FILE.spk
  spk pack METADATA.toml ROOT
  spk index SERIAL ASSET_URL KEY.pem [--complete] [--previous INDEX] [--inherit-main INDEX] [--assets LIST] [FILE.spk ...]
  spk --root /path/to/silen get ./FILE.spk
  spk --root /path/to/silen rm PACKAGE
  spk --root /path/to/silen ls
  spk --help
  spk --version`)
}

func run(args []string, stdout, stderr io.Writer) int {
	return runContext(context.Background(), args, stdout, stderr)
}

func runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	plain := len(args) > 0 && args[0] == "--plain"
	if plain {
		args = args[1:]
	}
	ui := newTerminal(stdout, stderr, plain)

	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	command, args := args[0], args[1:]
	usage := func(message string) int {
		fmt.Fprintln(stderr, "spk:", message)
		printUsage(stderr)
		return 2
	}
	var err error
	switch command {
	case "--root":
		if len(args) > 0 && args[0] == "" {
			return usage("--root requires an absolute directory path")
		}
		if len(args) == 2 && (args[1] == "ls" || args[1] == "update") {
			err = targetCommand(ctx, args[0], args[1], nil, ui)
		} else if (len(args) >= 3 && args[1] == "get") || (len(args) == 3 && args[1] == "rm") {
			err = targetCommand(ctx, args[0], args[1], args[2:], ui)
		} else {
			return usage("--root expects a path followed by get, rm, ls or update")
		}
	case "help", "-h", "--help":
		if len(args) != 0 {
			return usage("help takes no arguments")
		}
		printUsage(stdout)
	case "version", "--version":
		if len(args) != 0 {
			return usage("version takes no arguments")
		}
		fmt.Fprintln(stdout, "spk "+version)
		fmt.Fprintln(stdout, "arch: x86_64")
		fmt.Fprintln(stdout, "release key: "+releaseKeyID+" "+releasePublicKeyHex)
	case "pack":
		if len(args) != 2 {
			return usage("pack expects a metadata file and a staging root")
		}
		err = packCommand(args[0], args[1], stdout)
	case "plan":
		if len(args) == 0 {
			return usage("plan expects package archives")
		}
		err = assemblyPlan(args, stdout)
	case "index":
		if len(args) < 3 {
			return usage("index expects a serial, HTTPS asset directory, signing key and package archives")
		}
		err = writeIndex(args[0], args[1], args[2], args[3:], stdout)
	case "branch":
		if len(args) > 1 || (len(args) == 1 && args[0] == "") {
			return usage("branch expects main or testing")
		}
		var branch string
		if len(args) == 1 {
			branch = args[0]
		}
		err = branchCommand(branch, stdout)
	case "verify", "search", "info", "get", "rm":
		if command == "get" {
			var branch string
			if len(args) >= 3 && args[len(args)-2] == "--branch" {
				branch = args[len(args)-1]
				if err := validateBranch(branch); err != nil {
					return usage(err.Error())
				}
				args = args[:len(args)-2]
				if strings.Contains(args[0], "/") {
					return usage("--branch requires a repository package name")
				}
			}
			if len(args) == 0 {
				return usage("get expects at least one package")
			}
			err = targetCommand(ctx, "", command, args, ui, branch)
			break
		}
		if command == "search" && len(args) == 2 && args[0] == "--exact" {
			command = "exact"
			args = args[1:]
		}
		if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
			return usage(command + " expects one argument")
		}
		switch command {
		case "verify":
			err = verifyFile(args[0], stdout)
		case "rm":
			err = targetCommand(ctx, "", command, args, ui)
		default:
			err = queryRepository(ctx, command, args[0], ui)
		}
	case "ls":
		switch {
		case len(args) == 0:
			err = targetCommand(ctx, "", command, nil, ui)
		case len(args) == 1 && args[0] == "-a":
			err = queryRepository(ctx, command, "", ui)
		default:
			return usage("ls accepts only the optional -a flag")
		}
	case "up", "self-update":
		if len(args) != 0 {
			return usage(command + " takes no arguments")
		}
		err = selfUpdateCommand(ctx, ui)
	case "sync", "update", "build":
		if len(args) != 0 {
			return usage(command + " takes no arguments")
		}
		switch command {
		case "build":
			err = buildRecipe(ctx, ui)
		case "sync":
			err = queryRepository(ctx, command, "", ui)
		default:
			err = targetCommand(ctx, "", command, nil, ui)
		}
	default:
		return usage("unknown command " + command)
	}
	if err != nil {
		if ui.stage != "" {
			err = fmt.Errorf("%s: %w", ui.stage, err)
		}
		fmt.Fprintln(stderr, "spk:", err)
		if errors.Is(err, context.Canceled) {
			return 130
		}
		return 1
	}
	return 0
}

func verifyFile(name string, stdout io.Writer) error {
	if !strings.HasSuffix(name, ".spk") {
		return fmt.Errorf("expected a .spk file")
	}
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	m, err := readPackage(f)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, m.filename())
	return err
}

func main() {
	args := os.Args[1:]
	command := args
	if len(command) > 0 && command[0] == "--plain" {
		command = command[1:]
	}
	if len(command) == 0 {
		os.Exit(run(args, os.Stdout, os.Stderr))
	}
	switch command[0] {
	case "get", "rm", "ls", "sync", "update", "build", "--root":
	default:
		os.Exit(run(args, os.Stdout, os.Stderr))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runContext(ctx, args, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func lockExclusive(ctx context.Context, file *os.File) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err != syscall.EWOULDBLOCK && err != syscall.EINTR {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
