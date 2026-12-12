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

func TestPackRejectsPrivilegedModes(t *testing.T) {
	stage := t.TempDir()
	path := filepath.Join(stage, "usr/bin/hello")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("hello\n"), 0755); err != nil {
		t.Fatal(err)
	}
	m := metadata{Name: "hello", Version: "1.0", Release: 1, Architecture: "x86_64", Description: "Hello", License: "MIT"}
	for _, bit := range []os.FileMode{os.ModeSetuid, os.ModeSetgid, os.ModeSticky} {
		if err := os.Chmod(path, 0755|bit); err != nil {
			t.Fatal(err)
		}
		if _, err := packStage(stage, t.TempDir(), m); err == nil {
			t.Errorf("packed a file with mode bit %v", bit)
		}
	}
}

func TestRootlessRecipe(t *testing.T) {
	image := os.Getenv("SPK_TEST_PODMAN_IMAGE")
	if image == "" {
		t.Skip("set SPK_TEST_PODMAN_IMAGE to a local Linux image with Bash")
	}
	work := t.TempDir()
	if err := os.Mkdir(filepath.Join(work, "src"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "src/hello"), []byte("#!/bin/sh\necho hello\n"), 0644); err != nil {
		t.Fatal(err)
	}
	recipe := `name=hello
version=1.0
release=1
arch=x86_64
description="Shell recipe test"
license=MIT
local_source=src
build() {
    test "$(id -u)" -ne 0
    cp "$srcdir/hello" "$builddir/hello"
    chmod 755 "$builddir/hello"
    test "$("$builddir/hello")" = hello
}
package() {
    install -Dm755 "$builddir/hello" "$pkgdir/usr/bin/hello"
}
`
	if err := os.WriteFile(filepath.Join(work, "SPKBUILD"), []byte(recipe), 0644); err != nil {
		t.Fatal(err)
	}
	binary, err := runRecipe(t.Context(), work, image, false)
	if err != nil {
		logs, _ := filepath.Glob(filepath.Join(work, "*.log"))
		for _, path := range logs {
			raw, _ := os.ReadFile(path)
			t.Log(string(raw))
		}
		t.Fatal(err)
	}
	target := testRoot(t)
	var out, diag bytes.Buffer
	if status := run([]string{"--root", target, "get", binary}, &out, &diag); status != 0 {
		t.Fatalf("install exit %d: %s", status, &diag)
	}
	if raw, err := os.ReadFile(filepath.Join(target, "usr/bin/hello")); err != nil || string(raw) != "#!/bin/sh\necho hello\n" {
		t.Fatalf("installed file = %q: %v", raw, err)
	}
}
