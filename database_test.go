package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"etc/spk", "var/lib"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "etc/spk/root"), []byte("silen-independent1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return root
}

func localPackage(t *testing.T, name, extra string, payload ...testEntry) string {
	t.Helper()
	return versionedTestPackage(t, name, "1.0", extra, payload...)
}

func versionedTestPackage(t *testing.T, name, version, extra string, payload ...testEntry) string {
	t.Helper()
	return versionedTestPackageRelease(t, name, version, 1, extra, payload...)
}

func versionedTestPackageRelease(t *testing.T, name, version string, release int, extra string, payload ...testEntry) string {
	t.Helper()
	var size int
	var hashes strings.Builder
	for _, entry := range payload {
		if entry.kind == tar.TypeReg {
			size += len(entry.data)
			fmt.Fprintf(&hashes, "%x  %s\n", sha256.Sum256([]byte(entry.data)), strings.TrimPrefix(entry.name, "root/"))
		}
	}
	meta := fmt.Sprintf(`name = %q
version = %q
release = %d
architecture = "x86_64"
description = "Test package"
license = "MIT"
installed_size = %d
%s`, name, version, release, size, extra)
	data := makeTestArchive(t, append([]testEntry{
		{"metadata.toml", tar.TypeReg, meta},
		{"manifest.sha256", tar.TypeReg, hashes.String()},
	}, payload...)...)
	archive := filepath.Join(t.TempDir(), fmt.Sprintf("%s-%s-%d-x86_64.spk", name, version, release))
	if err := os.WriteFile(archive, data, 0600); err != nil {
		t.Fatal(err)
	}
	return archive
}

func TestLocalPackageLifecycle(t *testing.T) {
	root := testRoot(t)
	config := filepath.Join(root, "etc/hello.conf")
	executable := filepath.Join(root, "usr/bin/hello")
	link := filepath.Join(root, "usr/bin/hi")
	packageFile := localPackage(t, "hello", "",
		testEntry{"root/usr/bin/hello", tar.TypeReg, "hello\n"},
		testEntry{"root/usr/bin/hi", tar.TypeSymlink, "hello"},
		testEntry{"root/etc/hello.conf", tar.TypeReg, "default\n"})
	dependent := localPackage(t, "helper", "depends = [\"hello\"]\n",
		testEntry{"root/usr/bin/helper", tar.TypeReg, "helper\n"})
	check := func(status int, want string, args ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		if got := run(append([]string{"--root", root}, args...), &out, &diag); got != status ||
			!strings.Contains(out.String()+diag.String(), want) {
			t.Fatalf("%v: exit %d (want %d), stdout %q, stderr %q", args, got, status, &out, &diag)
		}
	}
	check(1, "missing dependency", "get", dependent)
	check(0, "", "get", packageFile)
	check(0, "hello 1.0-1", "ls")
	if target, err := os.Readlink(link); err != nil || target != "hello" {
		t.Fatalf("installed link = %q: %v", target, err)
	}
	if data, err := os.ReadFile(link); err != nil || string(data) != "hello\n" {
		t.Fatalf("installed data = %q: %v", data, err)
	}
	if info, err := os.Stat(executable); err != nil || info.Mode().Perm() != 0755 {
		t.Fatalf("installed permissions = %v: %v", info, err)
	}
	check(1, "is owned", "get", localPackage(t, "conflict", "",
		testEntry{"root/usr/bin/hello", tar.TypeReg, "overwrite"}))
	check(0, "", "get", dependent)
	check(1, "helper depends on hello", "rm", "hello")
	check(0, "", "rm", "helper")
	if err := os.WriteFile(config, []byte("edited\n"), 0644); err != nil {
		t.Fatal(err)
	}
	check(0, "", "rm", "hello")
	for _, name := range []string{executable, link} {
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Fatalf("%s still exists: %v", name, err)
		}
	}
	if data, err := os.ReadFile(config); err != nil || string(data) != "edited\n" {
		t.Fatalf("preserved config = %q: %v", data, err)
	}
	check(1, "existing file", "get", packageFile)
	check(0, "", "get", localPackage(t, "glibc", "",
		testEntry{"root/usr/lib/glibc", tar.TypeReg, "test fixture"}))
	check(1, "essential", "rm", "glibc")
	check(0, "", "get", localPackage(t, "silen-base-files", "",
		testEntry{"root/etc/passwd", tar.TypeReg, "test fixture"}))
	check(1, "essential", "rm", "silen-base-files")
}

func TestTargetSafety(t *testing.T) {
	for _, args := range [][]string{{"get", "./hello.spk"}, {"rm", "hello"}, {"update"}, {"--root", "/", "get", "./hello.spk"}, {"--root", t.TempDir(), "ls"}, {"get", "--source", "hello"}} {
		if status := run(args, &bytes.Buffer{}, &bytes.Buffer{}); status == 0 {
			t.Errorf("%v unexpectedly succeeded", args)
		}
	}
	root, outside := testRoot(t), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "usr")); err != nil {
		t.Fatal(err)
	}
	archive := localPackage(t, "hello", "", testEntry{"root/usr/hello", tar.TypeReg, "escape"})
	var diag bytes.Buffer
	if status := run([]string{"--root", root, "get", archive}, &bytes.Buffer{}, &diag); status != 1 ||
		!strings.Contains(diag.String(), "\"usr\" must be a directory") {
		t.Fatalf("status %d: %s", status, &diag)
	}
	if _, err := os.Stat(filepath.Join(outside, "hello")); !os.IsNotExist(err) {
		t.Fatalf("target path escaped: %v", err)
	}
}

func TestInterruptedTransactions(t *testing.T) {
	for _, install := range []bool{true, false} {
		t.Run(fmt.Sprintf("install=%v", install), func(t *testing.T) {
			name := testRoot(t)
			root, err := openTarget(name)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			for _, dir := range []string{stateDir, txDir, "usr", "usr/bin"} {
				if err := root.Mkdir(dir, 0755); err != nil {
					t.Fatal(err)
				}
			}
			tx := transaction{Generation: 1, Install: install, Files: []string{"usr/bin/hello"}}
			if err := writeState(root, txDir+"/journal", tx); err != nil {
				t.Fatal(err)
			}
			if err := root.WriteFile(txEntry(0), []byte("hello"), 0600); err != nil {
				t.Fatal(err)
			}
			if install {
				if err := root.Link(txEntry(0), tx.Files[0]); err != nil {
					t.Fatal(err)
				}
			}
			var diag bytes.Buffer
			if status := run([]string{"--root", name, "ls"}, &bytes.Buffer{}, &diag); status != 0 {
				t.Fatalf("recovery exit %d: %s", status, &diag)
			}
			_, err = root.Lstat(tx.Files[0])
			if (install && !os.IsNotExist(err)) || (!install && err != nil) {
				t.Fatalf("recovered file state: %v", err)
			}
			if _, err := root.Lstat(txDir); !os.IsNotExist(err) {
				t.Fatalf("journal left after recovery: %v", err)
			}
		})
	}
}

func TestIndependentRelease(t *testing.T) {
	dir := testRoot(t)
	if err := os.MkdirAll(filepath.Join(dir, "usr/lib"), 0755); err != nil {
		t.Fatal(err)
	}
	root, err := openTarget(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, tc := range []struct {
		release string
		valid   bool
	}{
		{"NAME=\"Silen Linux\"\nID=silen\n", true},
		{"ID=\"silen\"\n", true},
		{"ID=silen\nID_LIKE=fedora\n", false},
		{"ID=fedora\n", false},
		{"ID=silen\nID=silen\n", false},
		{"NAME=\"Silen Linux\"\n", false},
	} {
		if err := root.WriteFile("usr/lib/os-release", []byte(tc.release), 0644); err != nil {
			t.Fatal(err)
		}
		if err := independentRelease(root, uint32(os.Geteuid())); (err == nil) != tc.valid {
			t.Errorf("%q: %v", tc.release, err)
		}
	}
}

func TestAssemblyPlan(t *testing.T) {
	base := localPackage(t, "base", "", testEntry{"root/usr/lib/base", tar.TypeReg, "base"})
	app := localPackage(t, "app", "depends = [\"base\"]\n", testEntry{"root/usr/bin/app", tar.TypeReg, "app"})
	conflict := localPackage(t, "conflict", "", testEntry{"root/usr/bin/app", tar.TypeReg, "collision"})
	newer := versionedTestPackage(t, "base", "2.0", "", testEntry{"root/usr/lib/base", tar.TypeReg, "replacement"})
	var output bytes.Buffer
	if err := assemblyPlan([]string{app, base, base}, &output); err != nil {
		t.Fatal(err)
	}
	if got, want := output.String(), base+"\n"+app+"\n"; got != want {
		t.Fatalf("order = %q, want %q", got, want)
	}
	for _, tc := range []struct {
		archives []string
		message  string
	}{
		{[]string{app}, "requires missing package base"},
		{[]string{app, base, conflict}, "both own usr/bin/app"},
		{[]string{base, newer}, "conflicting archives for base"},
	} {
		output.Reset()
		err := assemblyPlan(tc.archives, &output)
		if err == nil || !strings.Contains(err.Error(), tc.message) || output.Len() != 0 {
			t.Fatalf("expected %q before printing a plan, got %v and %q", tc.message, err, &output)
		}
	}
}

func TestSPKExecutableTakeover(t *testing.T) {
	newSPK := localPackage(t, "spk", "", testEntry{"root/usr/bin/spk", tar.TypeReg, "new binary"})
	runOK := func(t *testing.T, root string, args ...string) {
		t.Helper()
		var diag bytes.Buffer
		if status := run(append([]string{"--root", root}, args...), &bytes.Buffer{}, &diag); status != 0 {
			t.Fatalf("%v: %s", args, &diag)
		}
	}
	readDB := func(t *testing.T, root string) database {
		t.Helper()
		system, err := openTarget(root)
		if err != nil {
			t.Fatal(err)
		}
		defer system.Close()
		var db database
		if err := readState(system, dbPath, &db); err != nil {
			t.Fatal(err)
		}
		return db
	}

	t.Run("unowned", func(t *testing.T) {
		root := testRoot(t)
		if err := os.MkdirAll(filepath.Join(root, "usr/bin"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "usr/bin/spk"), []byte("old binary"), 0755); err != nil {
			t.Fatal(err)
		}
		runOK(t, root, "get", newSPK)
		if data, err := os.ReadFile(filepath.Join(root, "usr/bin/spk")); err != nil || string(data) != "new binary" {
			t.Fatalf("usr/bin/spk = %q, %v", data, err)
		}
		db := readDB(t, root)
		if _, owned := db.Packages["spk"].Files["usr/bin/spk"]; !owned {
			t.Fatal("spk does not own usr/bin/spk")
		}
	})

	t.Run("base-files", func(t *testing.T) {
		root := testRoot(t)
		base := localPackage(t, "silen-base-files", "",
			testEntry{"root/usr/bin/spk", tar.TypeReg, "old binary"},
			testEntry{"root/etc/hostname", tar.TypeReg, "silen\n"})
		runOK(t, root, "get", base)
		runOK(t, root, "get", newSPK)
		if data, err := os.ReadFile(filepath.Join(root, "usr/bin/spk")); err != nil || string(data) != "new binary" {
			t.Fatalf("usr/bin/spk = %q, %v", data, err)
		}
		db := readDB(t, root)
		if _, owned := db.Packages["silen-base-files"].Files["usr/bin/spk"]; owned {
			t.Fatal("silen-base-files still owns usr/bin/spk")
		}
		if _, owned := db.Packages["spk"].Files["usr/bin/spk"]; !owned {
			t.Fatal("spk does not own usr/bin/spk")
		}
	})

	t.Run("other-owner", func(t *testing.T) {
		root := testRoot(t)
		other := localPackage(t, "other", "", testEntry{"root/usr/bin/spk", tar.TypeReg, "other"})
		runOK(t, root, "get", other)
		var diag bytes.Buffer
		if status := run([]string{"--root", root, "get", newSPK}, &bytes.Buffer{}, &diag); status != 1 || !strings.Contains(diag.String(), "owned by other") {
			t.Fatalf("status %d: %s", status, &diag)
		}
		if data, err := os.ReadFile(filepath.Join(root, "usr/bin/spk")); err != nil || string(data) != "other" {
			t.Fatalf("usr/bin/spk = %q, %v", data, err)
		}
	})

	t.Run("other-package", func(t *testing.T) {
		root := testRoot(t)
		other := localPackage(t, "other", "", testEntry{"root/usr/bin/spk", tar.TypeReg, "new binary"})
		if err := os.MkdirAll(filepath.Join(root, "usr/bin"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "usr/bin/spk"), []byte("unowned"), 0755); err != nil {
			t.Fatal(err)
		}
		var diag bytes.Buffer
		if status := run([]string{"--root", root, "get", other}, &bytes.Buffer{}, &diag); status != 1 || !strings.Contains(diag.String(), "existing file") {
			t.Fatalf("status %d: %s", status, &diag)
		}
		if data, err := os.ReadFile(filepath.Join(root, "usr/bin/spk")); err != nil || string(data) != "unowned" {
			t.Fatalf("usr/bin/spk = %q, %v", data, err)
		}
	})
}
