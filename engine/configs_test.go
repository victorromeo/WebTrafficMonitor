package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func scanFast(t *testing.T) {
	old := settleTime
	settleTime = 0
	t.Cleanup(func() { settleTime = old })
}

func events(e *Engine) string {
	st := e.Configs()
	var l []string
	for i := len(st.Records) - 1; i >= 0; i-- {
		if st.Records[i].Path == settingsPath {
			continue // checked in changes_test.go
		}
		l = append(l, st.Records[i].Event+" "+filepath.Base(st.Records[i].Path))
	}
	return strings.Join(l, ", ")
}

func put(t *testing.T, p, s string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestConfigChain(t *testing.T) {
	scanFast(t)
	dir, site := t.TempDir(), filepath.Join(t.TempDir(), "site")
	put(t, site+"/web.config", "a")
	put(t, site+"/sites/default", "b")
	put(t, site+"/logo.png", "x")
	put(t, site+"/node_modules/x/config.json", "x")
	told := make(chan *Alert, 50)
	e := open(t, dir, func(a *Alert) { told <- a })
	if err := e.WatchConfig("site", true); err == nil {
		t.Error("a relative path was accepted")
	}
	if err := e.WatchConfig(site, true); err != nil {
		t.Fatal(err)
	}
	if got := events(e); got != "watch site, baseline default, baseline web.config" {
		t.Fatal(got)
	}
	if len(e.ConfigAlerts(0, 1<<62)) != 0 {
		t.Error("the first look must not raise alerts")
	}
	e.ScanConfigs()
	if n := e.Configs().Chain.Records; n != 5 { // with two about the settings
		t.Errorf("an unchanged scan added records: %d", n)
	}
	// Same size and time stamps, different content.
	fi, _ := os.Stat(site + "/web.config")
	put(t, site+"/web.config", "Z")
	os.Chtimes(site+"/web.config", fi.ModTime(), fi.ModTime())
	e.ScanConfigs()
	put(t, site+"/new.conf", "n")
	os.Remove(site + "/sites/default")
	e.ScanConfigs()
	if got := events(e); !strings.HasSuffix(got, "changed web.config, added new.conf, removed default") {
		t.Fatal(got)
	}
	al := e.ConfigAlerts(0, 1<<62)
	if len(al) != 2 || al[1].Path != filepath.Join(site, "web.config") || al[0].Peak != 2 || len(told) != 2 {
		t.Fatalf("%d told, %+v", len(told), al)
	}
	e.Ack(al[1].ID, true)
	e.Close()

	// A change while the monitor is off, and an acknowledgement that lasts.
	put(t, site+"/new.conf", "n2")
	e = open(t, dir, func(a *Alert) { told <- a })
	e.ScanConfigs()
	al = e.ConfigAlerts(0, 1<<62)
	if len(al) != 3 || !al[2].Acked || al[0].Acked || len(e.Configs().Chain.Breaks) != 0 {
		t.Fatalf("%+v %+v", al, e.Configs().Chain)
	}
	if err := e.WatchConfig(site, false); err != nil {
		t.Fatal(err)
	}
	n := len(e.ConfigAlerts(0, 1<<62))
	e.Close()
	e = open(t, dir, nil)
	defer e.Close()
	e.ScanConfigs()
	if len(e.ConfigAlerts(0, 1<<62)) != n || len(e.Configs().Files) != 0 {
		t.Errorf("files that are no longer watched came back: %s", events(e))
	}
}

func TestConfigPermissions(t *testing.T) {
	scanFast(t)
	p := t.TempDir() + "/a.conf"
	put(t, p, "a")
	e := open(t, t.TempDir(), nil)
	defer e.Close()
	if err := e.WatchConfig(p, true); err != nil {
		t.Fatal(err)
	}
	if e.Configs().Files[0].Mode == "" {
		t.Skip("no permissions on this system")
	}
	os.Chmod(p, 0o666)
	e.ScanConfigs()
	if al := e.ConfigAlerts(0, 1<<62); len(al) != 1 || al[0].Severity != "critical" {
		t.Fatalf("%+v", al)
	}
}

// Every way to touch the history has to be noticed, stay on record, and be
// reported once.
func TestChainTampering(t *testing.T) {
	scanFast(t)
	lines := func(b []byte) []string { return strings.SplitAfter(string(b), "\n") }
	for name, edit := range map[string]func(string) string{
		"edit a line":    func(s string) string { return strings.Replace(s, `"size":1`, `"size":2`, 1) },
		"remove a line":  func(s string) string { l := lines([]byte(s)); return strings.Join(append(l[:1:1], l[2:]...), "") },
		"swap lines":     func(s string) string { l := lines([]byte(s)); l[1], l[2] = l[2], l[1]; return strings.Join(l, "") },
		"cut off end":    func(s string) string { l := lines([]byte(s)); return strings.Join(l[:len(l)-2], "") },
		"delete it all":  func(string) string { return "" },
		"damage a line":  func(s string) string { l := lines([]byte(s)); l[1] = "garbage\n"; return strings.Join(l, "") },
		"insert a field": func(s string) string { return strings.Replace(s, `"prev"`, `"x":1,"prev"`, 1) },
	} {
		for _, running := range []bool{false, true} {
			dir, p := t.TempDir(), t.TempDir()+"/a.conf"
			put(t, p, "1")
			told := make(chan *Alert, 50)
			e := open(t, dir, func(a *Alert) { told <- a })
			if err := e.WatchConfig(p, true); err != nil {
				t.Fatal(err)
			}
			for _, s := range []string{"2", "3"} {
				put(t, p, s)
				e.ScanConfigs()
			}
			if !running {
				e.Close()
			}
			b, _ := os.ReadFile(e.chainPath())
			c := edit(string(b))
			if c == string(b) {
				t.Fatal(name, "did nothing")
			}
			time.Sleep(2 * time.Millisecond)
			put(t, e.chainPath(), c)
			if !running {
				e = open(t, dir, func(a *Alert) { told <- a })
			}
			e.ScanConfigs()
			crit := func() (n int) {
				for _, a := range e.ConfigAlerts(0, 1<<62) {
					if a.Severity == "critical" {
						n++
					}
				}
				return
			}
			if crit() != 1 || len(e.Configs().Chain.Breaks) == 0 {
				t.Errorf("%s (running %v): %d critical alerts, %+v", name, running, crit(), e.Configs().Chain)
			}
			found := false
			for len(told) > 0 {
				found = (<-told).Severity == "critical" || found
			}
			if !found {
				t.Errorf("%s (running %v): nobody was told", name, running)
			}
			e.ScanConfigs()
			e.Close()
			e = open(t, dir, nil)
			e.ScanConfigs()
			if crit() != 1 {
				t.Errorf("%s (running %v): %d critical alerts after a restart", name, running, crit())
			}
			e.Close()
		}
	}
}
