package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type updateFixture struct {
	root      string
	target    string
	oldBinary []byte
	newBinary []byte
	opts      selfUpdateOptions
	server    *httptest.Server
	downloads atomic.Int32
	override  http.HandlerFunc
	manifest  releaseManifest
	manifestB []byte
	sig       []byte
}

func newUpdateFixture(t *testing.T, latest string, modify func(*releaseManifest, *githubRelease)) *updateFixture {
	t.Helper()
	root := testRoot(t)
	for _, dir := range []string{"usr", "usr/bin"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	oldBinary := []byte("#!/bin/sh\necho 'spk 0.1.1'\n")
	newBinary := []byte("#!/bin/sh\necho 'spk " + latest + "'\n")
	target := filepath.Join(root, "usr/bin/spk")
	if err := os.WriteFile(target, oldBinary, 0755); err != nil {
		t.Fatal(err)
	}
	key, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(newBinary)
	manifest := releaseManifest{
		Version:           latest,
		Architecture:      "x86_64",
		Filename:          releaseBinaryName,
		SHA256:            fmt.Sprintf("%x", digest),
		Size:              int64(len(newBinary)),
		BootstrapFilename: "spk-bootstrap.sh",
		BootstrapSHA256:   strings.Repeat("a", 64),
		BootstrapSize:     100,
		KeyID:             releaseKeyID,
	}
	release := githubRelease{TagName: "v" + latest}
	if modify != nil {
		modify(&manifest, &release)
	}
	manifestB, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	manifestB = append(manifestB, '\n')
	sig := ed25519.Sign(secret, manifestB)
	f := &updateFixture{root: root, target: target, oldBinary: oldBinary, newBinary: newBinary,
		manifest: manifest, manifestB: manifestB, sig: sig}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.override != nil {
			f.override(w, r)
			return
		}
		switch r.URL.Path {
		case "/api/releases/latest":
			_ = json.NewEncoder(w).Encode(release)
		case "/download/" + release.TagName + "/" + releaseManifestName:
			_, _ = w.Write(f.manifestB)
		case "/download/" + release.TagName + "/" + releaseSignature:
			_, _ = w.Write(f.sig)
		case "/download/" + release.TagName + "/" + releaseBinaryName:
			f.downloads.Add(1)
			_, _ = w.Write(newBinary)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.server.Close)
	marked, err := openMarkedRoot(root, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { marked.Close() })
	f.opts = selfUpdateOptions{
		APIURL:       f.server.URL + "/api/releases/latest",
		DownloadBase: f.server.URL + "/download/",
		Executable:   target,
		RootPath:     root,
		Root:         marked,
		PublicKey:    key,
		Client:       f.server.Client(),
	}
	return f
}

func testUI() *terminal {
	return newTerminal(&bytes.Buffer{}, &bytes.Buffer{}, true)
}

func (f *updateFixture) targetContent(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(f.target)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (f *updateFixture) backupContent(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, "var/lib/spk/self-update/spk.backup"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSelfUpdateInstallsAndKeepsBackup(t *testing.T) {
	f := newUpdateFixture(t, "0.2.2", nil)
	if err := runSelfUpdate(context.Background(), f.opts, testUI()); err != nil {
		t.Fatal(err)
	}
	if got := string(f.targetContent(t)); got != string(f.newBinary) {
		t.Fatalf("target was not replaced: %q", got)
	}
	info, err := os.Lstat(f.target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0755 {
		t.Fatalf("mode changed to %o", info.Mode().Perm())
	}
	if got := string(f.backupContent(t)); got != string(f.oldBinary) {
		t.Fatalf("backup is %q", got)
	}
	entries, err := os.ReadDir(filepath.Dir(f.target))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "spk" {
		t.Fatalf("leftover files: %v", entries)
	}
}

func TestSelfUpdateUpToDateAndDowngrade(t *testing.T) {
	t.Run("up-to-date", func(t *testing.T) {
		f := newUpdateFixture(t, version, nil)
		if err := runSelfUpdate(context.Background(), f.opts, testUI()); err != nil {
			t.Fatal(err)
		}
		if f.downloads.Load() != 0 {
			t.Fatal("up-to-date check downloaded a binary")
		}
		if got := string(f.targetContent(t)); got != string(f.oldBinary) {
			t.Fatal("target changed on up-to-date check")
		}
	})
	t.Run("downgrade", func(t *testing.T) {
		f := newUpdateFixture(t, "0.1.9", nil)
		err := runSelfUpdate(context.Background(), f.opts, testUI())
		if err == nil || !strings.Contains(err.Error(), "downgrade") {
			t.Fatalf("expected downgrade error, got %v", err)
		}
		if got := string(f.targetContent(t)); got != string(f.oldBinary) {
			t.Fatal("target changed on downgrade")
		}
	})
}

func TestSelfUpdateRefusesPrereleaseAndBadSignature(t *testing.T) {
	t.Run("prerelease flag", func(t *testing.T) {
		f := newUpdateFixture(t, "0.2.2", func(_ *releaseManifest, r *githubRelease) { r.Prerelease = true })
		if err := runSelfUpdate(context.Background(), f.opts, testUI()); err == nil || !strings.Contains(err.Error(), "prerelease") {
			t.Fatalf("expected prerelease error, got %v", err)
		}
		if got := string(f.targetContent(t)); got != string(f.oldBinary) {
			t.Fatal("target changed")
		}
	})
	t.Run("prerelease version", func(t *testing.T) {
		f := newUpdateFixture(t, "0.2.1-rc.1", nil)
		if err := runSelfUpdate(context.Background(), f.opts, testUI()); err == nil || !strings.Contains(err.Error(), "non-stable") {
			t.Fatalf("expected non-stable error, got %v", err)
		}
	})
	t.Run("bad signature", func(t *testing.T) {
		f := newUpdateFixture(t, "0.2.2", nil)
		f.sig = bytes.Clone(f.sig)
		f.sig[0] ^= 1
		if err := runSelfUpdate(context.Background(), f.opts, testUI()); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("expected signature error, got %v", err)
		}
		if got := string(f.targetContent(t)); got != string(f.oldBinary) {
			t.Fatal("target changed after bad signature")
		}
	})
}

func TestSelfUpdateRejectsChecksumMismatchAndCleansTemp(t *testing.T) {
	f := newUpdateFixture(t, "0.2.2", func(m *releaseManifest, _ *githubRelease) {
		m.SHA256 = strings.Repeat("b", 64)
	})
	if err := runSelfUpdate(context.Background(), f.opts, testUI()); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected checksum error, got %v", err)
	}
	if got := string(f.targetContent(t)); got != string(f.oldBinary) {
		t.Fatal("target changed after checksum mismatch")
	}
	entries, err := os.ReadDir(filepath.Dir(f.target))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestSelfUpdateRestoresOnFailedValidation(t *testing.T) {
	f := newUpdateFixture(t, "0.2.2", nil)
	_, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.opts.PublicKey = secret.Public().(ed25519.PublicKey)
	bad := []byte("#!/bin/sh\necho 'spk 9.9.9'\n")
	digest := sha256.Sum256(bad)
	f.manifest.SHA256 = fmt.Sprintf("%x", digest)
	f.manifest.Size = int64(len(bad))
	f.manifestB, err = json.MarshalIndent(f.manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	f.manifestB = append(f.manifestB, '\n')
	f.sig = ed25519.Sign(secret, f.manifestB)
	f.override = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{TagName: "v0.2.2"})
		case "/download/v0.2.2/" + releaseManifestName:
			_, _ = w.Write(f.manifestB)
		case "/download/v0.2.2/" + releaseSignature:
			_, _ = w.Write(f.sig)
		case "/download/v0.2.2/" + releaseBinaryName:
			_, _ = w.Write(bad)
		default:
			http.NotFound(w, r)
		}
	})
	err = runSelfUpdate(context.Background(), f.opts, testUI())
	if err == nil || !strings.Contains(err.Error(), "validation") {
		t.Fatalf("expected validation error, got %v", err)
	}
	if got := string(f.targetContent(t)); got != string(f.oldBinary) {
		t.Fatalf("backup was not restored: %q", got)
	}
	if got := string(f.backupContent(t)); got != string(f.oldBinary) {
		t.Fatalf("backup changed: %q", got)
	}
	entries, err := os.ReadDir(filepath.Dir(f.target))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestSelfUpdateInterruptedDownloadCleansTemp(t *testing.T) {
	f := newUpdateFixture(t, "0.2.2", nil)
	f.override = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{TagName: "v0.2.2"})
		case "/download/v0.2.2/" + releaseManifestName:
			_, _ = w.Write(f.manifestB)
		case "/download/v0.2.2/" + releaseSignature:
			_, _ = w.Write(f.sig)
		case "/download/v0.2.2/" + releaseBinaryName:
			w.Header().Set("Content-Length", "100000")
			_, _ = w.Write([]byte("partial"))
		default:
			http.NotFound(w, r)
		}
	})
	err := runSelfUpdate(context.Background(), f.opts, testUI())
	if err == nil || !strings.Contains(err.Error(), "download") {
		t.Fatalf("expected download error, got %v", err)
	}
	if got := string(f.targetContent(t)); got != string(f.oldBinary) {
		t.Fatal("target changed after interrupted download")
	}
	entries, err := os.ReadDir(filepath.Dir(f.target))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestSelfUpdateWaitsForTransactionLock(t *testing.T) {
	f := newUpdateFixture(t, "0.2.2", nil)
	state := filepath.Join(f.root, "var/lib/spk")
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(state, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err = runSelfUpdate(ctx, f.opts, testUI())
	if err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("expected lock wait to be canceled, got %v", err)
	}
	if f.downloads.Load() != 0 {
		t.Fatal("update proceeded while transaction lock was held")
	}
}

func TestInstalledExecutableRejectsTestBinary(t *testing.T) {
	if _, err := installedExecutable(); err == nil || !strings.Contains(err.Error(), "unexpected executable") {
		t.Fatalf("expected unexpected executable error, got %v", err)
	}
}

func newLibexecUpdateFixture(t *testing.T, latest string) *updateFixture {
	t.Helper()
	f := newUpdateFixture(t, latest, nil)
	libexecDir := filepath.Join(f.root, "usr/libexec/spk")
	if err := os.MkdirAll(libexecDir, 0755); err != nil {
		t.Fatal(err)
	}
	libexec := filepath.Join(libexecDir, "spk")
	if err := os.WriteFile(libexec, f.oldBinary, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../libexec/spk/spk", filepath.Join(f.root, "usr/bin/spk-next")); err != nil {
		t.Fatal(err)
	}
	f.target = libexec
	f.opts.Executable = libexec
	return f
}

func TestSelfUpdateMigratesLibexecLayout(t *testing.T) {
	f := newLibexecUpdateFixture(t, "0.2.2")
	canonical := filepath.Join(f.root, "usr/bin/spk")
	legacy := []byte("#!/bin/sh\necho 'spk 0.1.0'\n")
	if err := os.WriteFile(canonical, legacy, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(canonical, 0750); err != nil {
		t.Fatal(err)
	}
	if err := runSelfUpdate(context.Background(), f.opts, testUI()); err != nil {
		t.Fatal(err)
	}
	if got := string(f.targetContent(t)); got != string(f.newBinary) {
		t.Fatalf("libexec target was not replaced: %q", got)
	}
	data, err := os.ReadFile(canonical)
	if err != nil || string(data) != string(f.newBinary) {
		t.Fatalf("/usr/bin/spk = %q, %v", data, err)
	}
	info, err := os.Lstat(canonical)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0750 {
		t.Fatalf("/usr/bin/spk mode changed to %o", info.Mode().Perm())
	}
	if got := string(f.backupContent(t)); got != string(f.oldBinary) {
		t.Fatalf("backup is %q", got)
	}
	if target, err := os.Readlink(filepath.Join(f.root, "usr/bin/spk-next")); err != nil || target != "../libexec/spk/spk" {
		t.Fatalf("spk-next symlink = %q, %v", target, err)
	}
	for _, dir := range []string{filepath.Dir(f.target), filepath.Dir(canonical)} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".spk-") {
				t.Fatalf("temp file left behind: %s", filepath.Join(dir, entry.Name()))
			}
		}
	}
}

func TestSelfUpdateLibexecSymlinkCanonical(t *testing.T) {
	f := newLibexecUpdateFixture(t, "0.2.2")
	canonical := filepath.Join(f.root, "usr/bin/spk")
	if err := os.Remove(canonical); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../libexec/spk/spk", canonical); err != nil {
		t.Fatal(err)
	}
	if err := runSelfUpdate(context.Background(), f.opts, testUI()); err != nil {
		t.Fatal(err)
	}
	if got := string(f.targetContent(t)); got != string(f.newBinary) {
		t.Fatalf("libexec target was not replaced: %q", got)
	}
	if target, err := os.Readlink(canonical); err != nil || target != "../libexec/spk/spk" {
		t.Fatalf("/usr/bin/spk symlink = %q, %v", target, err)
	}
	if data, err := os.ReadFile(canonical); err != nil || string(data) != string(f.newBinary) {
		t.Fatalf("/usr/bin/spk contents = %q, %v", data, err)
	}
}

func TestSelfUpdateLibexecUpToDateSyncsCanonical(t *testing.T) {
	for _, scenario := range []string{"replace", "missing"} {
		t.Run(scenario, func(t *testing.T) {
			f := newLibexecUpdateFixture(t, version)
			current := []byte("#!/bin/sh\necho 'spk " + version + "'\n")
			if err := os.WriteFile(f.target, current, 0755); err != nil {
				t.Fatal(err)
			}
			canonical := filepath.Join(f.root, "usr/bin/spk")
			legacy := []byte("#!/bin/sh\necho 'spk 0.1.1'\n")
			if scenario == "replace" {
				if err := os.WriteFile(canonical, legacy, 0755); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(canonical); err != nil {
				t.Fatal(err)
			}
			if err := runSelfUpdate(context.Background(), f.opts, testUI()); err != nil {
				t.Fatal(err)
			}
			if f.downloads.Load() != 0 {
				t.Fatal("up-to-date canonical sync downloaded a binary")
			}
			if data, err := os.ReadFile(canonical); err != nil || string(data) != string(current) {
				t.Fatalf("/usr/bin/spk = %q, %v", data, err)
			}
			if scenario == "replace" {
				if got := string(f.backupContent(t)); got != string(legacy) {
					t.Fatalf("backup is %q", got)
				}
			}
		})
	}
}

func TestSelfUpdateLibexecRestoresBothOnValidationFailure(t *testing.T) {
	f := newLibexecUpdateFixture(t, "0.2.2")
	canonical := filepath.Join(f.root, "usr/bin/spk")
	legacy := []byte("#!/bin/sh\necho 'spk 0.1.1'\n")
	if err := os.WriteFile(canonical, legacy, 0755); err != nil {
		t.Fatal(err)
	}
	key, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.opts.PublicKey = key
	bad := []byte("#!/bin/sh\necho 'spk 9.9.9'\n")
	digest := sha256.Sum256(bad)
	f.manifest.SHA256 = fmt.Sprintf("%x", digest)
	f.manifest.Size = int64(len(bad))
	f.manifestB, err = json.MarshalIndent(f.manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	f.manifestB = append(f.manifestB, '\n')
	f.sig = ed25519.Sign(secret, f.manifestB)
	f.override = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{TagName: "v0.2.2"})
		case "/download/v0.2.2/" + releaseManifestName:
			_, _ = w.Write(f.manifestB)
		case "/download/v0.2.2/" + releaseSignature:
			_, _ = w.Write(f.sig)
		case "/download/v0.2.2/" + releaseBinaryName:
			_, _ = w.Write(bad)
		default:
			http.NotFound(w, r)
		}
	})
	err = runSelfUpdate(context.Background(), f.opts, testUI())
	if err == nil || !strings.Contains(err.Error(), "validation") {
		t.Fatalf("expected validation error, got %v", err)
	}
	if got := string(f.targetContent(t)); got != string(f.oldBinary) {
		t.Fatalf("libexec backup was not restored: %q", got)
	}
	if got, err := os.ReadFile(canonical); err != nil || string(got) != string(legacy) {
		t.Fatalf("/usr/bin/spk changed: %q, %v", got, err)
	}
	for _, dir := range []string{filepath.Dir(f.target), filepath.Dir(canonical)} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".spk-") {
				t.Fatalf("temp file left behind: %s", filepath.Join(dir, entry.Name()))
			}
		}
	}
}
