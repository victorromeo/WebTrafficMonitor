package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTrustSet(t *testing.T) {
	s := Settings{TrustedIPs: []string{"10.0.0.0/24 # office", "192.0.2.7", "198.51.100.0/24", "203.0.113.5", "5.5.5.1-5.5.5.9", "2001:db8::/32"},
		Blacklist: []string{"10.0.0.9", "192.0.2.0/24 # noisy", "198.51.100.0/24", "5.5.5.5-5.5.5.20"}}
	tr := s.trusted()
	for ip, want := range map[string]bool{
		"10.0.0.1": true, "::ffff:10.0.0.1": true, "10.0.1.1": false,
		"10.0.0.9":     false, // the blacklist entry is narrower
		"192.0.2.7":    true,  // the whitelist entry is narrower
		"192.0.2.8":    false,
		"198.51.100.1": false, // a tie goes to the blacklist
		"203.0.113.5":  true, "5.5.5.2": true, "5.5.5.6": false, "2001:db8::1": true, "junk": false, "": false,
	} {
		if tr.has(ip) != want {
			t.Errorf("%s: %v", ip, !want)
		}
	}
	for p, want := range map[string]bool{"10.0.0.128/25": true, "10.0.0.0/25": false, "10.0.0.0/16": false, "2001:db8:1::/48": true, "203.0.113.0/24": false} {
		q, _ := parsePrefix(p)
		if got := tr.covers(q); got != want {
			t.Errorf("covers %s: %v", p, got)
		}
	}
	if new(Settings).trusted().has("1.1.1.1") {
		t.Error("an empty whitelist trusts someone")
	}
}

// A whitelisted scanner must not raise anything, in the past or the future,
// alone or through the measures of the whole site.
func TestWhitelistedScanner(t *testing.T) {
	var b strings.Builder
	t0 := time.Now().Add(-6 * time.Hour).Truncate(time.Hour)
	for m := range 5 * 60 {
		at := t0.Add(time.Duration(m) * time.Minute)
		for i := range 30 {
			b.WriteString(logLine(at.Add(time.Duration(i)*time.Second), fmt.Sprintf("240.1.%d.%d", i%7, m%200+1), "-", "GET", "/p", 200))
		}
		if m >= 240 && m < 250 {
			for i := range 900 {
				u := []string{"/.env", "/p?id=1%27%20UNION%20SELECT%201--", "/login", "/nope", "/a.php", "/b.jsp"}[i%6]
				method, st := "GET", 404
				if u == "/login" {
					method, st = "POST", 401
				}
				b.WriteString(logLine(at.Add(time.Duration(i%60)*time.Second), "198.51.100.10", "-", method, u, st))
			}
		}
	}
	e := imported(t, b.String())
	if n := len(alerts(e)); n < 1 {
		t.Fatalf("the scan went unnoticed: %d", n)
	}
	if err := e.Whitelist("198.51.100.10 # scanner", true); err != nil {
		t.Fatal(err)
	}
	for _, a := range alerts(e) {
		t.Errorf("still raised: %s %s %s", a.Title, a.Detail, a.Client)
	}
	f, to, _ := e.DataRange("")
	s := e.Summarise("", f, to+60_000)
	if s.Totals.Req != 300*30+9000 || s.Totals.Attack != 0 || len(s.Threats) != 0 {
		t.Errorf("%+v %+v", s.Totals, s.Threats)
	}
	if l := rated(t, e, "198.51.100.10"); l[LevelWhitelisted] != 9000 {
		t.Error("not labelled", l)
	}
	for _, a := range e.Recommend("", true) {
		if a.ID == "block-dotfiles" || strings.HasPrefix(a.ID, "block-") {
			t.Error("recommended because of the scanner:", a.Title)
		}
	}
	if err := e.Whitelist("198.51.100.10", false); err != nil || len(alerts(e)) < 1 {
		t.Error(err, "removing the entry must bring the alerts back")
	}
}

func listEvents(e *Engine) string {
	var l []string
	r := e.Lists().Records
	for i := len(r) - 1; i >= 0; i-- {
		x := r[i].Event + " " + r[i].Path
		if r[i].Outside {
			x += "!"
		}
		l = append(l, x)
	}
	return strings.Join(l, ", ")
}

func TestListHistory(t *testing.T) {
	scanFast(t)
	dir := t.TempDir()
	told := make(chan *Alert, 50)
	e := open(t, dir, func(a *Alert) { told <- a })
	if got := listEvents(e); got != "" {
		t.Fatal(got)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.Whitelist("10.0.0.5 # scanner", true))
	must(e.Blacklist("203.0.113.9", true))
	must(e.Whitelist("10.0.0.5 # our scanner", true)) // a new note replaces the old
	if _, err := e.AddList("bad.txt", strings.NewReader("192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.4\n")); err != nil {
		t.Fatal(err)
	}
	want := "list-changed whitelist, list-changed blacklist, list-changed whitelist, list-changed blacklists/bad.txt"
	if got := listEvents(e); got != want {
		t.Fatal(got)
	}
	if e.Whitelist("203.0.113.9", true) == nil || e.Blacklist("10.0.0.5", true) == nil || e.Whitelist("0.0.0.0/0", true) == nil || e.Whitelist("x", true) == nil || e.Whitelist("9.9.9.9", false) == nil {
		t.Error("accepted a mistake")
	}
	if len(e.Settings().TrustedIPs) != 1 || len(told) != 4 {
		t.Fatalf("%v, %d told", e.Settings().TrustedIPs, len(told))
	}
	for _, a := range e.ConfigAlerts(0, 1<<62) {
		if a.Severity != "info" {
			t.Errorf("%+v", a)
		}
	}
	last := func() Alert { return e.ConfigAlerts(0, 1<<62)[0] }

	// Edited in the file while the monitor runs: reported and put back.
	set := filepath.Join(dir, "settings.json")
	edit := func(old, new string) {
		b, err := os.ReadFile(set)
		must(err)
		if !strings.Contains(string(b), old) {
			t.Fatalf("no %s in %s", old, b)
		}
		must(os.WriteFile(set, []byte(strings.Replace(string(b), old, new, 1)), 0o600))
	}
	edit("10.0.0.5 # our scanner", "6.6.6.6")
	e.ScanConfigs()
	if a := last(); a.Severity != "critical" || !strings.Contains(a.Title, "put back") || !strings.Contains(a.Evidence[0], "6.6.6.6") {
		t.Fatalf("%+v", a)
	}
	if b, _ := os.ReadFile(set); strings.Contains(string(b), "6.6.6.6") {
		t.Error("not put back")
	}
	n := len(e.Lists().Records)
	e.ScanConfigs()
	// ... also if the next thing that happens is a normal change.
	edit("203.0.113.9", "7.7.7.7")
	must(e.Whitelist("10.0.0.6", true))
	if got := len(e.Lists().Records); got != n+2 {
		t.Errorf("%d records, want %d: %s", got, n+2, listEvents(e))
	}
	// A list file edited without a trace in its size or date.
	p := filepath.Join(dir, ListFolder, "bad.txt")
	fi, _ := os.Stat(p)
	must(os.WriteFile(p, []byte("192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.8\n"), 0o600))
	os.Chtimes(p, fi.ModTime(), fi.ModTime())
	e.checkLists(true)
	if a := last(); a.Severity != "info" || !strings.HasSuffix(listEvents(e), "blacklists/bad.txt!") || e.black.Load().find("192.0.2.8") == "" {
		t.Fatalf("%s %+v", listEvents(e), a)
	}
	must(e.Close())

	// Edited while the monitor is off.
	edit("10.0.0.6", "6.6.6.6")
	must(os.Remove(p))
	e = open(t, dir, nil)
	al := e.ConfigAlerts(0, 1<<62)
	if al[0].Severity == al[1].Severity || !strings.Contains(listEvents(e), "list-removed blacklists/bad.txt!, list-changed whitelist!") {
		t.Fatalf("%s %+v", listEvents(e), al[:2])
	}
	for _, a := range al[:2] {
		if a.Severity == "critical" && a.Evidence[0] != "Added 6.6.6.6; removed 10.0.0.6" {
			t.Errorf("%+v", a)
		}
	}
	n = len(e.Lists().Records)
	if len(e.Configs().Chain.Breaks) != 0 {
		t.Error(e.Configs().Chain.Breaks)
	}
	must(e.Close())
	e = open(t, dir, nil)
	defer e.Close()
	if len(e.Lists().Records) != n {
		t.Error("reported again after a restart:", listEvents(e))
	}
}

// Upgrading from a version without list records is not an attack, but
// deleting the history is.
func TestListHistoryStart(t *testing.T) {
	scanFast(t)
	dir := t.TempDir()
	put(t, dir+"/settings.json", `{"trustedIPs":["10.0.0.5"]}`)
	e := open(t, dir, nil)
	if got := listEvents(e); got != "list whitelist" || len(e.ConfigAlerts(0, 1<<62)) != 0 {
		t.Fatal(got)
	}
	e.Close()
	os.Remove(filepath.Join(dir, ChainName))
	e = open(t, dir, nil)
	defer e.Close()
	if al := e.ConfigAlerts(0, 1<<62); len(al) == 0 || al[len(al)-1].Severity != "critical" {
		t.Fatalf("%+v", al)
	}
}
