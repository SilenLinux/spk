package main

import (
	"fmt"
	"io"
	"os"
)

const version = "0.1.0"

const (
	exitUsage   = 2
	exitPending = 3
)

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "spk "+version+" - Silen package manager")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  spk get PACKAGE")
	fmt.Fprintln(w, "  spk rm PACKAGE")
	fmt.Fprintln(w, "  spk ls")
	fmt.Fprintln(w, "  spk ls -a")
	fmt.Fprintln(w, "  spk search PACKAGE")
	fmt.Fprintln(w, "  spk info PACKAGE")
	fmt.Fprintln(w, "  spk sync")
	fmt.Fprintln(w, "  spk update")
	fmt.Fprintln(w, "  spk build")
	fmt.Fprintln(w, "  spk help")
	fmt.Fprintln(w, "  spk version")
}

func pending(w io.Writer, command string) int {
	fmt.Fprintf(w, "spk: '%s' is not implemented yet\n", command)
	return exitPending
}

func usageError(w io.Writer, message string) int {
	fmt.Fprintf(w, "spk: %s\n\n", message)
	printUsage(w)
	return exitUsage
}

func oneArgument(args []string, command string, stderr io.Writer) int {
	if len(args) != 1 {
		return usageError(stderr, "'"+command+"' expects exactly one package name")
	}
	return pending(stderr, command)
}

func noArguments(args []string, command string, stderr io.Writer) int {
	if len(args) != 0 {
		return usageError(stderr, "'"+command+"' takes no arguments")
	}
	return pending(stderr, command)
}

func commandLs(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		return pending(stderr, "ls")
	}
	if len(args) == 1 && args[0] == "-a" {
		return pending(stderr, "ls -a")
	}
	return usageError(stderr, "'ls' accepts only the optional -a flag")
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	command := args[0]
	args = args[1:]

	switch command {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "version", "--version":
		fmt.Fprintln(stdout, "spk "+version)
		return 0
	case "ls":
		return commandLs(args, stderr)
	case "get", "rm", "search", "info":
		return oneArgument(args, command, stderr)
	case "sync", "update", "build":
		return noArguments(args, command, stderr)
	default:
		return usageError(stderr, "unknown command '"+command+"'")
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
