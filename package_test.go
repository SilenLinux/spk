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

	"github.com/klauspost/compress/zstd"
)

type testEntry struct {
	name string
	kind byte
	data string
}

func makeTestArchive(t *testing.T, entries ...testEntry) []byte {
	t.Helper()
	var result bytes.Buffer
	z, err := zstd.NewWriter(&result)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(z)
	for _, e := range entries {
		h := tar.Header{Name: e.name, Typeflag: e.kind, Mode: 0755}
		switch e.kind {
		case tar.TypeReg:
			h.Size = int64(len(e.data))
		case tar.TypeSymlink, tar.TypeLink:
			h.Linkname = e.data
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if e.kind == tar.TypeReg {
			if _, err := tw.Write([]byte(e.data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return result.Bytes()
}

func TestVerifyPackage(t *testing.T) {
	meta := testEntry{"metadata.toml", tar.TypeReg, `name = "hello"
version = "1.0"
release = 1
architecture = "x86_64"
description = "Hello"
license = "MIT"
installed_size = 3
`}
	file := testEntry{"root/usr/bin/hello", tar.TypeReg, "hi\n"}
	manifest := testEntry{"manifest.sha256", tar.TypeReg, fmt.Sprintf("%x  usr/bin/hello\n", sha256.Sum256([]byte(file.data)))}
	link := testEntry{"root/usr/bin/hi", tar.TypeSymlink, "hello"}
	archive := makeTestArchive(t, meta, manifest, file, link)

	name := filepath.Join(t.TempDir(), "hello.spk")
	if err := os.WriteFile(name, archive, 0600); err != nil {
		t.Fatal(err)
	}
	var out, diagnostic bytes.Buffer
	if status := run([]string{"verify", name}, &out, &diagnostic); status != 0 ||
		out.String() != "hello-1.0-1-x86_64.spk\n" {
		t.Fatalf("status %d, stdout %q, stderr %q", status, &out, &diagnostic)
	}

	for _, tc := range []struct {
		name    string
		entries []testEntry
	}{
		{"missing manifest", []testEntry{meta, file}},
		{"wrong hash", []testEntry{meta, manifest, {file.name, tar.TypeReg, "no\n"}}},
		{"unmanifested file", []testEntry{meta, manifest, file, {"root/usr/bin/other", tar.TypeReg, ""}}},
		{"duplicate path", []testEntry{meta, manifest, file, file}},
		{"outside root", []testEntry{meta, manifest, file, {"root/../../escape", tar.TypeDir, ""}}},
		{"absolute path", []testEntry{meta, manifest, file, {"/escape", tar.TypeDir, ""}}},
		{"absolute symlink", []testEntry{meta, manifest, file, {link.name, tar.TypeSymlink, "/etc/shadow"}}},
		{"escaping symlink", []testEntry{meta, manifest, file, {link.name, tar.TypeSymlink, "../../../secret"}}},
		{"symlink as parent", []testEntry{meta, manifest, file, link, {link.name + "/other", tar.TypeDir, ""}}},
		{"hard link", []testEntry{meta, manifest, file, {link.name, tar.TypeLink, file.name}}},
		{"device", []testEntry{meta, manifest, file, {link.name, tar.TypeChar, ""}}},
		{"missing size", []testEntry{{meta.name, meta.kind, strings.ReplaceAll(meta.data, "installed_size = 3\n", "")}, manifest, file}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := readPackage(bytes.NewReader(makeTestArchive(t, tc.entries...))); err == nil {
				t.Fatal("invalid package accepted")
			}
		})
	}
	if _, err := readPackage(bytes.NewReader(archive[:len(archive)-1])); err == nil {
		t.Fatal("truncated compression accepted")
	}
}
