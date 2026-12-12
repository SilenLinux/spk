package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestProgressDisplay(t *testing.T) {
	for _, tc := range []struct {
		name      string
		width     int
		unicode   bool
		total     int64
		want      []string
		forbidden string
	}{
		{"unicode", 80, true, 100, []string{"✦", "50%", "━━", "150 B"}, ""},
		{"ascii", 80, false, 100, []string{"-*-", "50%", "=====", "150 B"}, "✦"},
		{"unknown", 80, true, -1, []string{"✦", "150 B"}, "%"},
		{"narrow", 12, false, 100, []string{"-*- Downloa"}, "%"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			ui := terminal{status: &output, animate: true, unicode: tc.unicode, columns: func() int { return tc.width }}
			progress := &progressCount{base: 100}
			progress.total.Store(tc.total)
			_, _ = progress.Write(make([]byte, 50))
			ui.start()
			ui.step("Downloading", "2/2 package-name", progress)
			ui.finish()
			for _, value := range tc.want {
				if !strings.Contains(output.String(), value) {
					t.Errorf("missing %q in %q", value, &output)
				}
			}
			if tc.forbidden != "" && strings.Contains(output.String(), tc.forbidden) {
				t.Errorf("unexpected %q in %q", tc.forbidden, &output)
			}
			if !strings.HasSuffix(output.String(), "\r\x1b[2K") || strings.Contains(output.String(), "?25") {
				t.Fatalf("terminal state was changed or active line left behind: %q", &output)
			}
		})
	}
}

func TestDownloadReportsReceivedBytes(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprint(known), func(t *testing.T) {
			body := []byte("first part and the remainder")
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if known {
					w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				}
				_, _ = w.Write(body[:10])
				w.(http.Flusher).Flush()
				_, _ = w.Write(body[10:])
			}))
			defer server.Close()
			transport := http.DefaultTransport
			http.DefaultTransport = server.Client().Transport
			defer func() { http.DefaultTransport = transport }()
			progress := &progressCount{base: 12}
			r := record{URL: server.URL, SHA256: fmt.Sprintf("%x", sha256.Sum256(body))}
			var output bytes.Buffer
			n, err := downloadPackage(t.Context(), r, &output, progress)
			if err != nil || n != int64(len(body)) || !bytes.Equal(output.Bytes(), body) || progress.read.Load() != n {
				t.Fatalf("read %d, progress %d, body %q, error %v", n, progress.read.Load(), &output, err)
			}
			if total := progress.total.Load(); known && total != n || !known && total != -1 {
				t.Fatalf("reported length %d with known=%v", total, known)
			}
		})
	}
}

func TestCancelledSync(t *testing.T) {
	var output, diagnostic bytes.Buffer
	config, cache := t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("XDG_CACHE_HOME", cache)
	started := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	}))
	defer server.Close()
	transport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = transport }()
	if err := os.Mkdir(config+"/spk", 0700); err != nil {
		t.Fatal(err)
	}
	settings := fmt.Sprintf("url = %q\npublic_key = %q\n", server.URL, fmt.Sprintf("%064x", 1))
	if err := os.WriteFile(config+"/spk/repository.toml", []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan int, 1)
	go func() { result <- runContext(ctx, []string{"sync"}, &output, &diagnostic) }()
	select {
	case <-started:
	case status := <-result:
		t.Fatalf("sync returned %d before receiving a reply: %s", status, &diagnostic)
	case <-time.After(5 * time.Second):
		t.Fatal("sync did not connect")
	}
	cancel()
	if status := <-result; status != 130 || output.Len() != 0 ||
		!strings.Contains(diagnostic.String(), "Synchronizing repository") || !strings.Contains(diagnostic.String(), "context canceled") ||
		strings.Contains(diagnostic.String(), "\x1b") {
		t.Fatalf("exit %d, stdout %q, stderr %q", status, &output, &diagnostic)
	}
	if entries, err := os.ReadDir(cache); err != nil || len(entries) != 0 {
		t.Fatalf("cancelled sync saved cache: %v, %v", entries, err)
	}
}

func TestNoTerminalOutput(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	ui := newTerminal(io.Discard, io.Discard, false)
	if ui.animate || ui.color {
		t.Fatal("enabled terminal features for redirected output")
	}
	if status := run([]string{"--plain", "no-command"}, io.Discard, io.Discard); status != 2 {
		t.Fatalf("invalid command status %d, want 2", status)
	}
}

func TestTerminalModes(t *testing.T) {
	pty, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("PTY unavailable: %v", err)
	}
	defer pty.Close()
	t.Setenv("CI", "")
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("LC_ALL", "C.UTF-8")
	t.Setenv("NO_COLOR", "")
	if ui := newTerminal(pty, pty, false); !ui.animate || ui.color || !ui.unicode {
		t.Fatal("NO_COLOR must keep the UTF-8 indicator without color")
	}
	if ui := newTerminal(pty, pty, true); ui.animate || ui.color {
		t.Fatal("plain mode used terminal features")
	}
	if ui := newTerminal(pty, io.Discard, false); ui.animate || ui.color {
		t.Fatal("used terminal features with redirected diagnostics")
	}
	t.Setenv("TERM", "linux")
	if ui := newTerminal(pty, pty, false); !ui.animate || ui.unicode {
		t.Fatal("Linux console must use the ASCII indicator")
	}
	t.Setenv("TERM", "dumb")
	if ui := newTerminal(pty, pty, false); ui.animate || ui.color {
		t.Fatal("dumb terminal used terminal features")
	}
	t.Setenv("TERM", "xterm")
	t.Setenv("LC_ALL", "C")
	if ui := newTerminal(pty, pty, false); !ui.animate || ui.unicode {
		t.Fatal("C locale must use the ASCII indicator")
	}
	t.Setenv("CI", "true")
	if ui := newTerminal(pty, pty, false); ui.animate || ui.color {
		t.Fatal("CI used terminal features")
	}
}
