package main

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func testRecord(name, version string) string {
	filename := fmt.Sprintf("%s-%s-1-x86_64.spk", name, version)
	return fmt.Sprintf(`name="%s"
version="%s"
release="1"
arch="x86_64"
depends=""
filename="%s"
sha256="%064x"
url="https://example.test/%s"
`, name, version, filename, 1, filename)
}

func TestSignedSyncAndQuery(t *testing.T) {
	key, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(serial int, body string) []byte {
		signed := fmt.Sprintf("SPK1 %d\n%s", serial, body)
		return fmt.Appendf(nil, "%x\n%s", ed25519.Sign(secret, []byte(signed)), signed)
	}
	records := testRecord("hello", "1.9") + "\n" + testRecord("hello", "1.10")
	valid := sign(2, records)
	invalid := bytes.Clone(valid)
	invalid[len(invalid)-2] ^= 1
	responses := make(chan []byte, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(<-responses)
	}))
	defer server.Close()
	transport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = transport }()

	config, cache := t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("XDG_CACHE_HOME", cache)
	if err := os.Mkdir(filepath.Join(config, "spk"), 0700); err != nil {
		t.Fatal(err)
	}
	settings := fmt.Sprintf("url = %q\npublic_key = %q\n", server.URL, fmt.Sprintf("%x", key))
	if err := os.WriteFile(filepath.Join(config, "spk", "repository.toml"), []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}

	var out, diagnostic bytes.Buffer
	responses <- valid
	if status := run([]string{"sync"}, &out, &diagnostic); status != 0 {
		t.Fatalf("sync status %d: %s", status, &diagnostic)
	}
	for _, tc := range []struct {
		payload []byte
		want    string
	}{
		{invalid, "invalid repository signature"},
		{sign(1, records), "went backwards"},
		{sign(2, testRecord("other", "1.0")), "reused a serial"},
		{sign(3, strings.Replace(records, "depends=\"\"", "depends=\"$(id)\"", 1)), "invalid depends"},
		{sign(3, strings.Replace(records, "https://", "http://", 1)), "invalid or duplicate"},
	} {
		diagnostic.Reset()
		responses <- tc.payload
		if status := run([]string{"sync"}, &out, &diagnostic); status != 1 || !strings.Contains(diagnostic.String(), tc.want) {
			t.Errorf("sync status %d: got %q; want %q", status, &diagnostic, tc.want)
		}
	}
	out.Reset()
	if status := run([]string{"search", "hell"}, &out, &diagnostic); status != 0 || out.String() != "hello 1.10-1\n" {
		t.Fatalf("search status %d: %q, %q", status, &out, &diagnostic)
	}
	out.Reset()
	if status := run([]string{"info", "hello"}, &out, &diagnostic); status != 0 || !strings.Contains(out.String(), "File: hello-1.10-1-x86_64.spk") {
		t.Fatalf("info status %d: %q, %q", status, &out, &diagnostic)
	}
}

func TestVersionOrder(t *testing.T) {
	for _, pair := range [][2]string{{"2.9", "2.10"}, {"2.0~rc12", "2.0"}, {"2.0", "2.0.1"}, {"1.99999999999999999999", "1.100000000000000000000"}} {
		if compareVersion(pair[0], pair[1]) >= 0 || compareVersion(pair[1], pair[0]) <= 0 {
			t.Errorf("expected %q before %q", pair[0], pair[1])
		}
	}
}

func TestRepositoryIndexHints(t *testing.T) {
	if hint := indexHint(true); !strings.Contains(hint, "sudo spk sync") {
		t.Fatalf("system hint does not name sudo spk sync: %q", hint)
	}
	for _, err := range []error{os.ErrNotExist, os.ErrPermission} {
		if hint := systemIndexError(err).Error(); !strings.Contains(hint, "sudo spk sync") {
			t.Fatalf("system index error does not name sudo spk sync: %q", hint)
		}
	}
}

func TestRepositoryInstall(t *testing.T) {
	key, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	fixtures := map[string][]byte{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := fixtures[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()
	transport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = transport }()

	var body strings.Builder
	for _, name := range []string{"base", "hello", "cycle-a", "cycle-b", "bad"} {
		var deps string
		switch name {
		case "hello", "bad":
			deps = "base"
		case "cycle-a":
			deps = "cycle-b"
		case "cycle-b":
			deps = "cycle-a"
		}
		var extra string
		if deps != "" {
			extra = fmt.Sprintf("depends = [%q]\n", deps)
		}
		file := localPackage(t, name, extra, testEntry{"root/usr/bin/" + name, tar.TypeReg, name})
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		record := testRecord(name, "1.0")
		record = strings.Replace(record, "https://example.test", server.URL, 1)
		record = strings.Replace(record, "depends=\"\"", fmt.Sprintf("depends=%q", deps), 1)
		record = strings.Replace(record, fmt.Sprintf("%064x", 1), fmt.Sprintf("%x", sha256.Sum256(data)), 1)
		if body.Len() != 0 {
			body.WriteByte('\n')
		}
		body.WriteString(record)
		if name == "bad" {
			data[0] ^= 1
		}
		fixtures["/"+filepath.Base(file)] = data
	}
	signed := "SPK1 1\n" + body.String()
	fixtures["/index.signed"] = fmt.Appendf(nil, "%x\n%s", ed25519.Sign(secret, []byte(signed)), signed)

	config, cache := t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("XDG_CACHE_HOME", cache)
	if err := os.Mkdir(filepath.Join(config, "spk"), 0700); err != nil {
		t.Fatal(err)
	}
	settings := fmt.Sprintf("url = %q\npublic_key = %q\n", server.URL+"/index.signed", fmt.Sprintf("%x", key))
	if err := os.WriteFile(filepath.Join(config, "spk", "repository.toml"), []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	root := testRoot(t)
	check := func(status int, want string, args ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		if got := run(args, &out, &diag); got != status || !strings.Contains(out.String()+diag.String(), want) {
			t.Fatalf("%v: exit %d (want %d), stdout %q, stderr %q", args, got, status, &out, &diag)
		}
	}
	check(0, "", "sync")
	check(1, "dependency cycle", "--root", root, "get", "cycle-a")
	check(1, "does not match the signed SHA-256", "--root", root, "get", "bad")
	if _, err := os.Stat(filepath.Join(root, "usr/bin/base")); !os.IsNotExist(err) {
		t.Fatalf("dependency left behind after failed install: %v", err)
	}
	check(0, "", "--root", root, "get", "hello")
	check(0, "base 1.0-1\nhello 1.0-1\n", "--root", root, "ls")
	check(1, "hello depends on base", "--root", root, "rm", "base")
	check(0, "", "--root", root, "rm", "hello")
	check(0, "", "--root", root, "rm", "base")
	server.Close()
	check(0, "", "--root", root, "get", "hello")
}

func TestIndexRequiresMatchingPublishedAssets(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "index-test-key.pem")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), 0600); err != nil {
		t.Fatal(err)
	}
	file := localPackage(t, "hello", "", testEntry{"root/usr/bin/hello", tar.TypeReg, "hello"})
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}

	var mode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rolling/"+filepath.Base(file) || mode.Load() == 1 {
			http.NotFound(w, r)
			return
		}
		if mode.Load() == 2 {
			_, _ = w.Write([]byte("wrong archive"))
			return
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()
	transport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = transport }()

	args := []string{"index", "5", server.URL + "/rolling", keyFile, file}
	var out, diag bytes.Buffer
	if status := run(args, &out, &diag); status != 0 {
		t.Fatalf("index exit %d: %s", status, &diag)
	}
	idx, err := verifyIndex(out.Bytes(), pub)
	if err != nil || idx.Serial != 5 || len(idx.Records) != 1 {
		t.Fatalf("index = %#v, error = %v", idx, err)
	}
	r := idx.Records[0]
	if r.URL != server.URL+"/rolling/"+filepath.Base(file) || r.SHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Fatalf("unexpected index record %#v", r)
	}

	previous := filepath.Join(t.TempDir(), "index.signed")
	if err := os.WriteFile(previous, out.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ serial, want string }{{"5", "serial must increase"}, {"6", "duplicate archive"}} {
		diag.Reset()
		out.Reset()
		if run([]string{"index", tc.serial, args[2], keyFile, "--previous", previous, file}, &out, &diag) != 1 || out.Len() != 0 || !strings.Contains(diag.String(), tc.want) {
			t.Fatalf("previous index: %s", &diag)
		}
	}
	for i, want := range []string{"HTTP status 404", "does not match the signed SHA-256"} {
		mode.Store(int32(i + 1))
		out.Reset()
		diag.Reset()
		if status := run(args, &out, &diag); status != 1 || out.Len() != 0 || !strings.Contains(diag.String(), want) {
			t.Fatalf("index exit %d, stdout %q, stderr %q", status, &out, &diag)
		}
	}
}

func TestRepositoryUpgrade(t *testing.T) {
	key, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	first := localPackage(t, "hello", "",
		testEntry{"root/usr/bin/hello", tar.TypeReg, "old"},
		testEntry{"root/usr/bin/removed", tar.TypeReg, "obsolete"},
		testEntry{"root/etc/example.conf", tar.TypeReg, "default"})
	next := versionedTestPackage(t, "hello", "2.0", "",
		testEntry{"root/usr/bin/hello", tar.TypeReg, "new"},
		testEntry{"root/etc/example.conf", tar.TypeReg, "default"})
	nextData, err := os.ReadFile(next)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+filepath.Base(next) {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(nextData)
	}))
	defer server.Close()
	transport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = transport }()

	root, config, cache := testRoot(t), t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("XDG_CACHE_HOME", cache)
	for _, dir := range []string{config, cache} {
		if err := os.Mkdir(filepath.Join(dir, "spk"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	settings := fmt.Sprintf("url = %q\npublic_key = %q\n", server.URL, fmt.Sprintf("%x", key))
	if err := os.WriteFile(filepath.Join(config, "spk", "repository.toml"), []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(testRecord("hello", "2.0"), "https://example.test", server.URL, 1)
	body = strings.Replace(body, fmt.Sprintf("%064x", 1), fmt.Sprintf("%x", sha256.Sum256(nextData)), 1)
	signed := []byte("SPK1 2\n" + body)
	raw := fmt.Appendf(nil, "%x\n%s", ed25519.Sign(secret, signed), signed)
	if err := os.WriteFile(filepath.Join(cache, "spk/index.signed"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	check := func(args ...string) {
		t.Helper()
		var diag bytes.Buffer
		if status := run(append([]string{"--root", root}, args...), &bytes.Buffer{}, &diag); status != 0 {
			t.Fatalf("%v: %s", args, &diag)
		}
	}
	check("get", first)
	configPath := filepath.Join(root, "etc/example.conf")
	if err := os.WriteFile(configPath, []byte("local"), 0644); err != nil {
		t.Fatal(err)
	}
	check("update")
	for file, want := range map[string]string{"usr/bin/hello": "new", "etc/example.conf": "local"} {
		if data, err := os.ReadFile(filepath.Join(root, file)); err != nil || string(data) != want {
			t.Errorf("%s = %q, error = %v", file, data, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "usr/bin/removed")); !os.IsNotExist(err) {
		t.Errorf("obsolete file remains: %v", err)
	}
	check("update")
	check("rm", "hello")
}

func TestBranchSignatureBinding(t *testing.T) {
	key, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signed := []byte("SPK2 testing 9\n" + testRecord("hello", "1.0"))
	raw := fmt.Appendf(nil, "%x\n%s", ed25519.Sign(secret, signed), signed)
	testingCache := filepath.Join(t.TempDir(), "testing-index.signed")
	mainCache := filepath.Join(t.TempDir(), "index.signed")
	ui := newTerminal(&bytes.Buffer{}, &bytes.Buffer{}, true)
	if err := cacheIndex(t.Context(), testingCache, key, raw, ui); err != nil {
		t.Fatal(err)
	}
	if err := cacheIndex(t.Context(), mainCache, key, raw, ui); err == nil {
		t.Fatal("testing index accepted into main")
	}
	signed = []byte("SPK2 testing 8\n" + testRecord("hello", "1.0"))
	raw = fmt.Appendf(nil, "%x\n%s", ed25519.Sign(secret, signed), signed)
	if err := cacheIndex(t.Context(), testingCache, key, raw, ui); err == nil {
		t.Fatal("older testing index accepted")
	}
}
