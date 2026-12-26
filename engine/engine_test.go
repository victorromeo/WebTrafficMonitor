package engine

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"webtrafficmonitor/parse"
)

const ua = "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"

func logLine(t time.Time, ip, user, method, uri string, status int) string {
	return fmt.Sprintf("%s - %s [%s] \"%s %s HTTP/1.1\" %d 1000 \"-\" \"%s\"\n", ip, user, t.Format("02/Jan/2006:15:04:05 -0700"), method, uri, status, ua)
}

func open(t *testing.T, dir string, alert func(*Alert)) *Engine {
	t.Helper()
	e, err := Open(dir, alert, func(s string) { t.Log("warn:", s) })
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func total(e *Engine) uint64 {
	f, to, _ := e.DataRange("")
	return e.Summarise("", f, to+60_000).Totals.Req
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timed out waiting for " + what)
}

func write(t *testing.T, path string, flag int, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|flag, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func lines(from, n int) string {
	var b strings.Builder
	t0 := time.Now().Add(-3 * time.Hour)
	for i := from; i < from+n; i++ {
		b.WriteString(logLine(t0.Add(time.Duration(i)*time.Second), fmt.Sprintf("240.1.%d.%d", i/250, i%250), "-", "GET", fmt.Sprintf("/p/%d?n=%d", i%7, i), 200))
	}
	return b.String()
}

// Every line must be counted exactly once through appends, rotation,
// compression, truncation, restarts and lines written in two pieces.
func TestFollowExactlyOnce(t *testing.T) {
	dir, logs := t.TempDir(), t.TempDir()
	p := filepath.Join(logs, "access.log")
	write(t, p, 0, lines(0, 1000))
	e := open(t, dir, nil)
	if _, err := e.AddSource("A", []string{p}, parse.Options{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first read", func() bool { return total(e) == 1000 })

	half := lines(1000, 2)
	write(t, p, os.O_APPEND, half[:len(half)-30])
	waitFor(t, "a complete line", func() bool { return total(e) == 1001 })
	write(t, p, os.O_APPEND, half[len(half)-30:])
	waitFor(t, "the rest of the line", func() bool { return total(e) == 1002 })

	// Rotate with unread lines still in the old file.
	write(t, p, os.O_APPEND, lines(1002, 50))
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	write(t, p, 0, lines(1052, 10))
	waitFor(t, "rotation", func() bool { return total(e) == 1062 })

	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	write(t, p, os.O_APPEND, lines(1062, 5)) // written while the monitor is off
	e = open(t, dir, nil)
	waitFor(t, "restart", func() bool { return total(e) == 1067 })

	// The rotated file, compressed and imported by hand, is not counted again.
	b, _ := os.ReadFile(p + ".1")
	zp := filepath.Join(logs, "old.gz")
	zf, _ := os.Create(zp)
	z := gzip.NewWriter(zf)
	z.Write(b)
	z.Close()
	zf.Close()
	r, err := e.Import(context.Background(), e.sources[0], []string{zp}, func(p string) (io.ReadCloser, error) { return os.Open(p) })
	if err != nil || !r.Already || total(e) != 1067 {
		t.Fatalf("import again: %+v %v total %d", r, err, total(e))
	}

	write(t, p, os.O_TRUNC, lines(2000, 3)) // copytruncate
	waitFor(t, "truncation", func() bool { return total(e) == 1070 })
	f, err := e.Search(Filter{From: 0, To: time.Now().UnixMilli(), Path: "/p/3", Limit: 5})
	if err != nil || len(f.Requests) != 5 || f.Matched < 100 {
		t.Fatalf("search: %v %d %d", err, len(f.Requests), f.Matched)
	}
	e.Close()
}

// After a crash the state must match the last checkpoint and reading must
// carry on from there, even if later segment writes reached the disk.
func TestCrashRecovery(t *testing.T) {
	dir, logs := t.TempDir(), t.TempDir()
	p := filepath.Join(logs, "access.log")
	write(t, p, 0, lines(0, 500))
	e := open(t, dir, nil)
	e.AddSource("A", []string{p}, parse.Options{})
	waitFor(t, "read", func() bool { return total(e) == 500 })
	if err := e.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	state, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	write(t, p, os.O_APPEND, lines(500, 200))
	waitFor(t, "more", func() bool { return total(e) == 700 })
	e.Close()
	// Put back the older checkpoint: segments and rollups are now ahead of it.
	os.WriteFile(filepath.Join(dir, "state.json"), state, 0o600)
	e = open(t, dir, nil)
	defer e.Close()
	waitFor(t, "recovery", func() bool { return total(e) == 700 })
}

func TestSecondMonitorIsRefused(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir, nil)
	defer e.Close()
	if x, err := Open(dir, nil, func(string) {}); err == nil {
		x.Close()
		t.Fatal("two monitors opened the same folder")
	}
}

func TestLiveFloodNotifies(t *testing.T) {
	logs := t.TempDir()
	p := filepath.Join(logs, "access.log")
	var b strings.Builder
	now := time.Now()
	for i := 90; i > 0; i-- {
		for j := range 12 {
			b.WriteString(logLine(now.Add(-time.Duration(i)*time.Minute+time.Duration(j)*time.Second), fmt.Sprintf("240.9.%d.%d", i, j), "-", "GET", "/", 200))
		}
	}
	write(t, p, 0, b.String())
	got := make(chan *Alert, 20)
	e := open(t, t.TempDir(), func(a *Alert) { got <- a })
	defer e.Close()
	e.AddSource("A", []string{p}, parse.Options{})
	waitFor(t, "history", func() bool { return total(e) == 90*12 })
	b.Reset()
	for range 900 {
		b.WriteString(logLine(time.Now(), "203.0.113.5", "-", "GET", "/", 200))
	}
	write(t, p, os.O_APPEND, b.String())
	select {
	case a := <-got:
		if a.Client != "203.0.113.5" || !strings.Contains(a.Title, "flood") {
			t.Fatalf("unexpected alert %+v", a)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("no alert within 8 seconds")
	}
}

func openRW(t *testing.T, p string) *os.File {
	t.Helper()
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	return f
}
