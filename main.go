package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

const version = "0.1.0"

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `spk `+version+` - Silen package manager

Usage:
  spk get PACKAGE
  spk rm PACKAGE
  spk ls [-a]
  spk search PACKAGE
  spk info PACKAGE
  spk sync
  spk update
  spk build
  spk verify FILE.spk
  spk pack METADATA.toml ROOT
  spk index SERIAL ASSET_URL KEY.pem [--previous INDEX] FILE.spk ...
  spk --root /path/to/silen get ./FILE.spk
  spk --root /path/to/silen rm PACKAGE
  spk --root /path/to/silen ls
  spk --help
  spk --version`)
}

func run(args []string, stdout, stderr io.Writer) int {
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
	pending := func() int {
		fmt.Fprintf(stderr, "spk: '%s' is not implemented yet\n", command)
		return 3
	}
	var err error
	switch command {
	case "--root":
		if len(args) > 0 && args[0] == "" {
			return usage("--root requires an absolute directory path")
		}
		if len(args) == 2 && args[1] == "ls" {
			err = targetCommand(args[0], args[1], "", stdout)
		} else if len(args) == 3 && (args[1] == "get" || args[1] == "rm") {
			err = targetCommand(args[0], args[1], args[2], stdout)
		} else {
			return usage("--root expects a path followed by get, rm or ls")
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
	case "pack":
		if len(args) != 2 {
			return usage("pack expects a metadata file and a staging root")
		}
		err = packCommand(args[0], args[1], stdout)
	case "index":
		if len(args) < 4 {
			return usage("index expects a serial, HTTPS asset directory, signing key and package archives")
		}
		err = writeIndex(args[0], args[1], args[2], args[3:], stdout)
	case "verify", "search", "info", "get", "rm":
		if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
			return usage(command + " expects one argument")
		}
		switch command {
		case "verify":
			err = verifyFile(args[0], stdout)
		case "get", "rm":
			err = targetCommand("", command, args[0], stdout)
		default:
			err = queryRepository(command, args[0], stdout)
		}
	case "ls":
		switch {
		case len(args) == 0:
			err = targetCommand("", command, "", stdout)
		case len(args) == 1 && args[0] == "-a":
			err = queryRepository(command, "", stdout)
		default:
			return usage("ls accepts only the optional -a flag")
		}
	case "sync", "update", "build":
		if len(args) != 0 {
			return usage(command + " takes no arguments")
		}
		switch command {
		case "build":
			err = buildRecipe(stdout)
		case "sync":
			err = queryRepository(command, "", stdout)
		default:
			return pending()
		}
	default:
		return usage("unknown command " + command)
	}
	if err != nil {
		fmt.Fprintln(stderr, "spk:", err)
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
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
