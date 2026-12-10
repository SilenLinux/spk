package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPackStage(t *testing.T) {
	stage := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stage, "usr/bin"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "usr/bin/hello"), []byte("#!/bin/sh\necho hello\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("hello", filepath.Join(stage, "usr/bin/hi")); err != nil {
		t.Fatal(err)
	}
	m := metadata{Name: "hello", Version: "1.0", Release: 1, Architecture: "x86_64", Description: "Hello", License: "MIT"}
	output := t.TempDir()
	name, err := packStage(stage, output, m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := packStage(stage, output, m); !os.IsExist(err) {
		t.Fatalf("packing must not replace an existing package: %v", err)
	}
	other, err := packStage(stage, t.TempDir(), m)
	if err != nil {
		t.Fatal(err)
	}
	a, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(other)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("package bytes differ: %v", err)
	}
	root := testRoot(t)
	var out, diag bytes.Buffer
	if status := run([]string{"--root", root, "get", name}, &out, &diag); status != 0 {
		t.Fatalf("install exit %d: %s", status, &diag)
	}
	if contents, err := os.ReadFile(filepath.Join(root, "usr/bin/hi")); err != nil ||
		string(contents) != "#!/bin/sh\necho hello\n" {
		t.Fatalf("packaged symlink and contents = %q: %v", contents, err)
	}
	if err := os.Symlink("/etc/shadow", filepath.Join(stage, "usr/bin/escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := packStage(stage, t.TempDir(), m); err == nil {
		t.Fatal("accepted absolute symlink")
	}
}
