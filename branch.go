package main

import (
	"errors"
	"fmt"
	"io"
	"os"
)

const branchFile = "etc/spk/branch"
const officialMain = "https://github.com/SilenLinux/packages/releases/latest/download/index.signed"
const officialTesting = "https://raw.githubusercontent.com/SilenLinux/packages/index-testing/index.signed"

func validateBranch(branch string) error {
	if branch != "main" && branch != "testing" {
		return fmt.Errorf("invalid branch %q (expected main or testing)", branch)
	}
	return nil
}

func activeBranch(root *os.Root) (string, error) {
	info, err := root.Lstat(branchFile)
	if errors.Is(err, os.ErrNotExist) {
		return "main", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 8 {
		return "", errors.New("unsafe SPK branch file")
	}
	raw, err := root.ReadFile(branchFile)
	if err != nil {
		return "", err
	}
	switch string(raw) {
	case "main\n":
		return "main", nil
	case "testing\n":
		return "testing", nil
	default:
		return "", errors.New("invalid SPK branch file (expected main or testing)")
	}
}

func branchCommand(branch string, output io.Writer) error {
	root, err := openIndependentRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	if branch == "" {
		active, err := activeBranch(root)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(output, active)
		return err
	}
	if err := validateBranch(branch); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("changing the active branch requires root")
	}
	tmp, err := os.CreateTemp("/etc/spk", ".branch-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := fmt.Fprintln(tmp, branch)
	if err := errors.Join(writeErr, tmp.Chmod(0644), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), "/"+branchFile); err != nil {
		return err
	}
	if err := syncDir(root, "etc/spk"); err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, branch)
	return err
}
