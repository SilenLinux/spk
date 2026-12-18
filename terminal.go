package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

type terminal struct {
	out, status io.Writer
	columns     func() int
	animate     bool
	color       bool
	unicode     bool

	mu       sync.Mutex
	stop     chan struct{}
	done     chan struct{}
	stage    string
	label    string
	frame    int
	progress *progressCount
}

type progressCount struct {
	total atomic.Int64
	base  int64
	files bool
	read  atomic.Int64
}

func (t *progressCount) Write(p []byte) (int, error) {
	t.read.Add(int64(len(p)))
	return len(p), nil
}

func terminalColumns(w io.Writer) int {
	f, ok := w.(*os.File)
	if !ok {
		return 0
	}
	var size struct{ rows, columns, x, y uint16 }
	_, _, err := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&size)))
	if err != 0 {
		return 0
	}
	if size.columns == 0 {
		return 80
	}
	return int(size.columns)
}

func newTerminal(out, status io.Writer, plain bool) *terminal {
	term := os.Getenv("TERM")
	interactive := !plain && term != "" && term != "dumb" && os.Getenv("CI") == "" &&
		terminalColumns(out) > 0 && terminalColumns(status) > 0
	_, noColor := os.LookupEnv("NO_COLOR")
	locale := ""
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if locale = os.Getenv(name); locale != "" {
			break
		}
	}
	locale = strings.ToLower(locale)
	return &terminal{out: out, status: status, animate: interactive, color: interactive && !noColor,
		unicode: term != "linux" && (strings.Contains(locale, "utf-8") || strings.Contains(locale, "utf8")),
		columns: func() int { return terminalColumns(status) }}
}

func (t *terminal) paint(code, value string) string {
	if t.color {
		return "\x1b[" + code + "m" + value + "\x1b[0m"
	}
	return value
}

func (t *terminal) start() {
	if !t.animate {
		return
	}
	t.stop, t.done = make(chan struct{}), make(chan struct{})
	go func() {
		defer close(t.done)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-t.stop:
				return
			case <-ticker.C:
				t.mu.Lock()
				if t.label != "" {
					t.frame++
					t.draw()
				}
				t.mu.Unlock()
			}
		}
	}()
}

func (t *terminal) finish() {
	if t.stop == nil {
		return
	}
	close(t.stop)
	<-t.done
	t.clear()
}

func (t *terminal) clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.label != "" {
		fmt.Fprint(t.status, "\r\x1b[2K")
		t.label = ""
	}
}

func (t *terminal) step(stage, detail string, progress *progressCount) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stage = stage
	if !t.animate {
		return
	}
	t.label, t.progress = stage, progress
	if detail != "" {
		t.label += " " + strings.Map(func(r rune) rune {
			if r >= 32 && r <= 126 {
				return r
			}
			return '?'
		}, detail)
	}
	t.draw()
}

func (t *terminal) line(value string) {
	if !t.animate {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.label != "" {
		fmt.Fprint(t.status, "\r\x1b[2K")
	}
	fmt.Fprintln(t.status, "  "+value)
}

func (t *terminal) draw() {
	frames := []string{"|", "/", "-", "\\"}
	if t.unicode {
		frames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	}
	suffix := ""
	width := t.columns() - 1
	if t.progress != nil {
		n := t.progress.read.Load()
		total := t.progress.total.Load()
		if t.progress.files {
			if total > 0 {
				suffix = fmt.Sprintf("  %d/%d files", n, total)
			} else {
				suffix = fmt.Sprintf("  %d files", n)
			}
		} else {
			suffix = "  " + byteSize(t.progress.base+n)
		}
		if total > 0 {
			percent := min(n, total) * 100 / total
			suffix += fmt.Sprintf("  %3d%%", percent)
			if !t.progress.files && width >= 55 {
				filled := int(percent) / 10
				bar := strings.Repeat("=", filled) + strings.Repeat("-", 10-filled)
				if t.unicode {
					bar = strings.Repeat("━", filled) + strings.Repeat("─", 10-filled)
				}
				suffix += " [" + bar + "]"
			}
		}
	}
	label := t.label
	if len(label)+len([]rune(suffix))+4 > width {
		label = t.stage
	}
	if len(label)+len([]rune(suffix))+4 > width {
		suffix = ""
	}
	line := []rune(label + suffix)
	if width < 5 {
		fmt.Fprint(t.status, "\r\x1b[2K")
		return
	}
	if len(line) > width-4 {
		line = line[:width-4]
	}
	fmt.Fprint(t.status, "\r\x1b[2K", t.paint("34", frames[t.frame%len(frames)]), " ", string(line))
}

func byteSize(n int64) string {
	for i, unit := range []string{"KiB", "MiB", "GiB", "TiB", "PiB"} {
		size := int64(1024) << (10 * i)
		if n < size {
			break
		}
		if n < size*1024 || unit == "PiB" {
			return fmt.Sprintf("%.1f %s", float64(n)/float64(size), unit)
		}
	}
	return fmt.Sprintf("%d B", n)
}

func (t *terminal) packageLine(m metadata, dependency bool) {
	label := "Package"
	if dependency {
		label = "Dependency"
	}
	value := fmt.Sprintf("%s %s-%d", m.Name, m.Version, m.Release)
	if len(m.Depends) != 0 {
		value += "  (needs " + strings.Join(m.Depends, ", ") + ")"
	}
	t.line(t.paint("36", label) + "  " + value)
}

func (t *terminal) completion(message string) {
	if t.animate {
		mark := "+"
		if t.unicode {
			mark = "✓"
		}
		fmt.Fprintln(t.status, t.paint("32", mark)+" "+message)
	}
}
