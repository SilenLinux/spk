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
	check(0, "base 1.0", "search", "--exact", "base")
	check(2, "--branch requires", "get", "./file.spk", "hello", "--branch", "testing")
	check(2, "branch", "get", "hello", "base", "--branch", "bogus")
	check(1, "invalid repository package", "--root", root, "get", "hello", "")
	check(1, "no package matching", "search", "--exact", "bas")
	check(1, "invalid repository package", "--root", root, "get", "./local.spk", "hello")
	check(1, "missing from this branch", "--root", root, "get", "hello", "absent")
	check(1, "dependency cycle", "--root", root, "get", "hello", "cycle-a")
	check(1, "does not match the signed SHA-256", "--root", root, "get", "hello", "bad")
	if _, err := os.Stat(filepath.Join(root, "usr/bin/hello")); !os.IsNotExist(err) {
		t.Fatalf("first target survived failed transaction: %v", err)
	}
	check(1, "does not match the signed SHA-256", "--root", root, "get", "bad")
	if _, err := os.Stat(filepath.Join(root, "usr/bin/base")); !os.IsNotExist(err) {
		t.Fatalf("dependency left behind after failed install: %v", err)
	}
	check(0, "", "--root", root, "get", "base", "hello", "hello")
	check(0, "base 1.0-1\nhello 1.0-1\n", "--root", root, "ls")
	system, err := openTarget(root)
	if err != nil {
		t.Fatal(err)
	}
	var installed database
	if err := readState(system, dbPath, &installed); err != nil {
		system.Close()
		t.Fatal(err)
	}
	system.Close()
	if installed.Packages["hello"].Branch != "main" {
		t.Fatalf("repository install branch = %q, want main", installed.Packages["hello"].Branch)
	}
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
	mode.Store(0)
	assets := filepath.Join(t.TempDir(), "assets")
	if err := os.WriteFile(assets, []byte(file+"\t"+args[2]+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	if run([]string{"index", "5", server.URL + "/unused", keyFile, "--assets", assets}, &out, &diag) != 0 {
		t.Fatalf("index with asset list: %s", &diag)
	}
	idx, err = verifyIndex(out.Bytes(), pub)
	if err != nil || len(idx.Records) != 1 || idx.Records[0].URL != r.URL {
		t.Fatalf("asset list index = %#v, error = %v", idx, err)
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

func TestLegacyAudioMigration(t *testing.T) {
	key, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy := localPackage(t, legacyAudio, "",
		testEntry{"root/usr/bin/pipewire", tar.TypeReg, "old pipewire"},
		testEntry{"root/usr/bin/wireplumber", tar.TypeReg, "old wireplumber"},
		testEntry{"root/etc/audio.conf", tar.TypeReg, "factory"},
		testEntry{"root/usr/bin/audio-obsolete", tar.TypeReg, "obsolete"})
	pipewire := localPackage(t, "pipewire", "",
		testEntry{"root/usr/bin/pipewire", tar.TypeReg, "new pipewire"},
		testEntry{"root/etc/audio.conf", tar.TypeReg, "factory"})
	wireplumber := localPackage(t, "wireplumber", "", testEntry{"root/usr/bin/wireplumber", tar.TypeReg, "new wireplumber"})
	meta := versionedTestPackageRelease(t, legacyAudio, "1.0", 3, "depends = [\"pipewire\", \"wireplumber\"]\n")

	for _, scenario := range []string{"fresh", "upgrade", "conflict"} {
		t.Run(scenario, func(t *testing.T) {
			root, config, cache := testRoot(t), t.TempDir(), t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", config)
			t.Setenv("XDG_CACHE_HOME", cache)
			if err := os.Mkdir(filepath.Join(config, "spk"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(cache, "spk/packages"), 0700); err != nil {
				t.Fatal(err)
			}
			settings := fmt.Sprintf("url = \"https://example.test/index.signed\"\npublic_key = %q\n", fmt.Sprintf("%x", key))
			if err := os.WriteFile(filepath.Join(config, "spk/repository.toml"), []byte(settings), 0600); err != nil {
				t.Fatal(err)
			}
			var records []string
			for i, filename := range []string{pipewire, wireplumber, meta} {
				f, err := os.Open(filename)
				if err != nil {
					t.Fatal(err)
				}
				m, err := readPackage(f)
				f.Close()
				if err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(filename)
				if err != nil {
					t.Fatal(err)
				}
				digest := fmt.Sprintf("%x", sha256.Sum256(data))
				if err := os.WriteFile(filepath.Join(cache, "spk/packages", digest+".spk"), data, 0600); err != nil {
					t.Fatal(err)
				}
				// Visit PipeWire first so the conflict occurs after ownership transfer was planned.
				if i == 1 && scenario == "conflict" {
					m.Depends = []string{"pipewire"}
				}
				records = append(records, fmt.Sprintf("name=%q\nversion=%q\nrelease=\"%d\"\narch=%q\ndepends=%q\nfilename=%q\nsha256=%q\nurl=%q\n",
					m.Name, m.Version, m.Release, m.Architecture, strings.Join(m.Depends, " "), m.filename(), digest,
					"https://example.test/"+m.filename()))
			}
			body := []byte("SPK1 2\n" + strings.Join(records, "\n"))
			raw := fmt.Appendf(nil, "%x\n%s", ed25519.Sign(secret, body), body)
			if err := os.WriteFile(filepath.Join(cache, "spk/index.signed"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			check := func(status int, args ...string) {
				t.Helper()
				var diag bytes.Buffer
				if got := run(append([]string{"--root", root}, args...), &bytes.Buffer{}, &diag); got != status {
					t.Fatalf("%v: got %d, want %d: %s", args, got, status, &diag)
				}
			}
			if scenario != "fresh" {
				check(0, "get", legacy)
				if err := os.WriteFile(filepath.Join(root, "etc/audio.conf"), []byte("local"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "fresh":
				check(0, "get", legacyAudio)
			case "upgrade":
				check(0, "get", "pipewire")
			case "conflict":
				check(1, "update")
			}
			system, err := openTarget(root)
			if err != nil {
				t.Fatal(err)
			}
			defer system.Close()
			var db database
			if err := readState(system, dbPath, &db); err != nil {
				t.Fatal(err)
			}
			owner := legacyAudio
			content := "old pipewire"
			if scenario != "conflict" {
				owner, content = "pipewire", "new pipewire"
				if len(db.Packages[legacyAudio].Files) != 0 {
					t.Fatal("metapackage still owns files")
				}
				if _, err := system.Lstat("usr/bin/audio-obsolete"); !os.IsNotExist(err) {
					t.Fatalf("obsolete file: %v", err)
				}
			}
			if _, ok := db.Packages[owner].Files["usr/bin/pipewire"]; !ok {
				t.Fatalf("%s does not own PipeWire", owner)
			}
			if data, err := system.ReadFile("usr/bin/pipewire"); err != nil || string(data) != content {
				t.Fatalf("PipeWire = %q, %v", data, err)
			}
			configValue := "local"
			if scenario == "fresh" {
				configValue = "factory"
			}
			if data, err := system.ReadFile("etc/audio.conf"); err != nil || string(data) != configValue {
				t.Fatalf("custom configuration = %q, %v", data, err)
			}
		})
	}
}

func TestKernelHoldDoesNotBlockDependencyInstall(t *testing.T) {
	kernel := metadata{Name: "linux", Version: "7.3.8", Release: 5}
	installed := map[string]installedPackage{"linux": {Metadata: kernel}}
	newer := kernel
	newer.Release++
	records := []record{
		{metadata: newer},
		{metadata: metadata{Name: "linux-headers", Version: "7.3.8", Release: 6, Depends: []string{"linux"}}},
	}
	changes, err := resolveChanges(records, installed, "linux-headers")
	if err != nil || len(changes) != 1 || changes[0].Name != "linux-headers" {
		t.Fatalf("headers install = %v, %v", changes, err)
	}
	if _, err := resolveChanges(records, installed, "linux"); err == nil {
		t.Fatal("kernel upgrade was not held")
	}
}

func TestLegacyDependentBranchCompatibility(t *testing.T) {
	dep := metadata{Name: "libxext", Version: "1.3.7", Release: 2}
	legacy := metadata{Name: "nvidia-580xx-utils", Version: "580.196.11", Release: 1, Architecture: "x86_64", Depends: []string{"libxext"}}
	unknown := map[string]installedPackage{
		"nvidia-580xx-utils": {Metadata: legacy},
	}
	changes, err := resolveChanges([]record{{metadata: dep}}, unknown, "libxext")
	if err != nil || len(changes) != 1 || changes[0].Name != "libxext" {
		t.Fatalf("unowned legacy dependent blocked dependency upgrade: %v, %v", changes, err)
	}

	branchRecord := record{metadata: metadata{Name: "dependent", Version: "2.0", Release: 1, Architecture: "x86_64", Depends: []string{"libxext"}},
		Filename: "dependent-2.0-1-x86_64.spk", SHA256: strings.Repeat("a", 64)}
	olderBranch := map[string]installedPackage{
		"dependent": {Metadata: metadata{Name: "dependent", Version: "1.0", Release: 1, Architecture: "x86_64", Depends: []string{"libxext"}}},
	}
	records := []record{{metadata: dep}, branchRecord}
	if _, err := resolveChanges(records, olderBranch, "libxext"); err != nil {
		t.Fatalf("older legacy dependent blocked dependency upgrade: %v", err)
	}

	known := map[string]installedPackage{
		"dependent": {Metadata: branchRecord.metadata, Branch: "main"},
	}
	if _, err := resolveChanges(records, known, "libxext"); err != nil {
		t.Fatalf("matching main dependent blocked dependency upgrade: %v", err)
	}
	records[1].Filename = "dependent-2.0-2-x86_64.spk"
	if _, err := resolveChanges(records, known, "libxext"); err == nil || !strings.Contains(err.Error(), "incompatible branches") {
		t.Fatalf("known branch mismatch was not rejected: %v", err)
	}
	if _, err := resolveChanges([]record{{metadata: dep}}, known, "libxext"); err == nil || !strings.Contains(err.Error(), "incompatible branches") {
		t.Fatalf("known branch dependent missing from branch was not rejected: %v", err)
	}

	for _, tc := range []struct {
		name   string
		record record
	}{
		{"filename", record{metadata: branchRecord.metadata, Filename: "dependent-2.0-1-other.spk"}},
		{"sha", record{metadata: branchRecord.metadata, Filename: "dependent-2.0-1-x86_64.spk", SHA256: strings.Repeat("b", 64)}},
		{"depends", record{metadata: metadata{Name: "dependent", Version: "2.0", Release: 1, Architecture: "x86_64", Depends: []string{"libxext", "glibc"}},
			Filename: "dependent-2.0-1-x86_64.spk"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := map[string]installedPackage{
				"dependent": {Metadata: branchRecord.metadata, SHA256: strings.Repeat("a", 64)},
			}
			records := []record{{metadata: dep}, tc.record}
			if _, err := resolveChanges(records, current, "libxext"); err == nil || !strings.Contains(err.Error(), "incompatible packages") {
				t.Fatalf("same-version conflict was not rejected: %v", err)
			}
		})
	}
}

func TestRepositoryUpgradeLegacySPKLayout(t *testing.T) {
	key, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldSPK := versionedTestPackage(t, "spk", "0.2.0", "",
		testEntry{"root/usr/libexec/spk/spk", tar.TypeReg, "old binary"},
		testEntry{"root/usr/bin/spk-next", tar.TypeSymlink, "../libexec/spk/spk"},
		testEntry{"root/usr/share/licenses/spk/LICENSE", tar.TypeReg, "license"})
	baseFiles := localPackage(t, "silen-base-files", "",
		testEntry{"root/usr/bin/spk", tar.TypeReg, "old image binary"},
		testEntry{"root/etc/hostname", tar.TypeReg, "silen\n"})
	next := versionedTestPackage(t, "spk", "0.2.1", "",
		testEntry{"root/usr/libexec/spk/spk", tar.TypeReg, "new binary"},
		testEntry{"root/usr/bin/spk-next", tar.TypeSymlink, "../libexec/spk/spk"},
		testEntry{"root/usr/share/licenses/spk/LICENSE", tar.TypeReg, "license"})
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
	if err := os.WriteFile(filepath.Join(config, "spk/repository.toml"),
		[]byte(fmt.Sprintf("url = %q\npublic_key = %q\n", server.URL, fmt.Sprintf("%x", key))), 0600); err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(testRecord("spk", "0.2.1"), "https://example.test", server.URL, 1)
	body = strings.Replace(body, fmt.Sprintf("%064x", 1), fmt.Sprintf("%x", sha256.Sum256(nextData)), 1)
	signed := []byte("SPK1 22\n" + body)
	if err := os.WriteFile(filepath.Join(cache, "spk/index.signed"),
		fmt.Appendf(nil, "%x\n%s", ed25519.Sign(secret, signed), signed), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(args ...string) {
		t.Helper()
		var diag bytes.Buffer
		if status := run(append([]string{"--root", root}, args...), &bytes.Buffer{}, &diag); status != 0 {
			t.Fatalf("%v: %s", args, &diag)
		}
	}
	check("get", baseFiles)
	check("get", oldSPK)
	check("get", "spk")
	if data, err := os.ReadFile(filepath.Join(root, "usr/libexec/spk/spk")); err != nil || string(data) != "new binary" {
		t.Fatalf("/usr/libexec/spk/spk = %q, %v", data, err)
	}
	if target, err := os.Readlink(filepath.Join(root, "usr/bin/spk-next")); err != nil || target != "../libexec/spk/spk" {
		t.Fatalf("/usr/bin/spk-next = %q, %v", target, err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "usr/bin/spk")); err != nil || string(data) != "old image binary" {
		t.Fatalf("/usr/bin/spk = %q, %v", data, err)
	}
	system, err := openTarget(root)
	if err != nil {
		t.Fatal(err)
	}
	defer system.Close()
	var db database
	if err := readState(system, dbPath, &db); err != nil {
		t.Fatal(err)
	}
	p := db.Packages["spk"]
	if p.Metadata.Version != "0.2.1" || p.Branch != "main" || len(p.Files) != 3 {
		t.Fatalf("installed spk = %#v", p)
	}
	if _, owned := p.Files["usr/bin/spk"]; owned {
		t.Fatal("0.2.1 package claimed /usr/bin/spk")
	}
	if _, owned := db.Packages["silen-base-files"].Files["usr/bin/spk"]; !owned {
		t.Fatal("silen-base-files lost /usr/bin/spk")
	}
}

func TestRepositoryUpgradeFutureSPKOwnershipTakeover(t *testing.T) {
	key, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldSPK := versionedTestPackage(t, "spk", "0.2.1", "",
		testEntry{"root/usr/libexec/spk/spk", tar.TypeReg, "old binary"},
		testEntry{"root/usr/bin/spk-next", tar.TypeSymlink, "../libexec/spk/spk"},
		testEntry{"root/usr/share/licenses/spk/LICENSE", tar.TypeReg, "license"})
	baseFiles := localPackage(t, "silen-base-files", "",
		testEntry{"root/usr/bin/spk", tar.TypeReg, "old image binary"},
		testEntry{"root/etc/hostname", tar.TypeReg, "silen\n"})
	next := versionedTestPackage(t, "spk", "0.2.2", "",
		testEntry{"root/usr/bin/spk", tar.TypeReg, "new binary"},
		testEntry{"root/usr/share/licenses/spk/LICENSE", tar.TypeReg, "license"})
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
	if err := os.WriteFile(filepath.Join(config, "spk/repository.toml"),
		[]byte(fmt.Sprintf("url = %q\npublic_key = %q\n", server.URL, fmt.Sprintf("%x", key))), 0600); err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(testRecord("spk", "0.2.2"), "https://example.test", server.URL, 1)
	body = strings.Replace(body, fmt.Sprintf("%064x", 1), fmt.Sprintf("%x", sha256.Sum256(nextData)), 1)
	signed := []byte("SPK1 22\n" + body)
	if err := os.WriteFile(filepath.Join(cache, "spk/index.signed"),
		fmt.Appendf(nil, "%x\n%s", ed25519.Sign(secret, signed), signed), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(args ...string) {
		t.Helper()
		var diag bytes.Buffer
		if status := run(append([]string{"--root", root}, args...), &bytes.Buffer{}, &diag); status != 0 {
			t.Fatalf("%v: %s", args, &diag)
		}
	}
	check("get", baseFiles)
	check("get", oldSPK)
	check("get", "spk")
	if data, err := os.ReadFile(filepath.Join(root, "usr/bin/spk")); err != nil || string(data) != "new binary" {
		t.Fatalf("usr/bin/spk = %q, %v", data, err)
	}
	for _, name := range []string{"usr/libexec/spk/spk", "usr/bin/spk-next"} {
		if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatalf("old SPK path %s remains: %v", name, err)
		}
	}
	system, err := openTarget(root)
	if err != nil {
		t.Fatal(err)
	}
	defer system.Close()
	var db database
	if err := readState(system, dbPath, &db); err != nil {
		t.Fatal(err)
	}
	p := db.Packages["spk"]
	if p.Metadata.Version != "0.2.2" || p.Branch != "main" {
		t.Fatalf("installed spk = %#v", p)
	}
	if _, owned := p.Files["usr/bin/spk"]; !owned || len(p.Files) != 2 {
		t.Fatalf("spk files = %#v", p.Files)
	}
	if _, owned := db.Packages["silen-base-files"].Files["usr/bin/spk"]; owned {
		t.Fatal("silen-base-files still owns usr/bin/spk")
	}
}

func TestRepositoryInstallDoesNotClaimLegacyOrigin(t *testing.T) {
	root := testRoot(t)
	pkg := localPackage(t, "local-tool", "", testEntry{"root/usr/bin/local-tool", tar.TypeReg, "tool"})
	var out, diag bytes.Buffer
	if status := run([]string{"--root", root, "get", pkg}, &out, &diag); status != 0 {
		t.Fatalf("local install: %s", &diag)
	}
	system, err := openTarget(root)
	if err != nil {
		t.Fatal(err)
	}
	defer system.Close()
	var db database
	if err := readState(system, dbPath, &db); err != nil {
		t.Fatal(err)
	}
	if db.Packages["local-tool"].Branch != "" {
		t.Fatalf("local package branch = %q", db.Packages["local-tool"].Branch)
	}
}
