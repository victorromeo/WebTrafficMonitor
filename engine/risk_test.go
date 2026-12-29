package engine

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"webtrafficmonitor/parse"
)

func rated(t *testing.T, e *Engine, ip string) [nLevels]int64 {
	t.Helper()
	f, err := e.Search(Filter{IP: ip, To: 1 << 60})
	if err != nil {
		t.Fatal(err)
	}
	return f.Levels
}

// shopLog has 30 hours of ordinary traffic. One address attacks after 20 hours
// and browses normally shortly before, and also long before.
func shopLog(t *testing.T, dir string) *Engine {
	t.Helper()
	e, err := Open(dir, nil, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	s, err := e.AddSource("Shop", nil, parse.Options{})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-60 * time.Hour).Truncate(time.Hour)
	var b strings.Builder
	line := func(at time.Time, ip, uri string, status int) {
		fmt.Fprintf(&b, "%s - - [%s] \"GET %s HTTP/1.1\" %d 900 \"-\" \"Mozilla/5.0\"\n", ip, at.Format("02/Jan/2006:15:04:05 -0700"), uri, status)
	}
	for m := range 30 * 60 {
		at := start.Add(time.Duration(m) * time.Minute)
		for i := range 10 {
			line(at.Add(time.Duration(i)*time.Second), fmt.Sprintf("20.0.%d.%d", m%200, i+1), "/", 200)
		}
		switch m {
		case 1, 19 * 60:
			line(at.Add(20*time.Second), "9.9.9.9", "/", 200)
		case 20 * 60:
			for i := range 8 {
				line(at.Add(time.Duration(20+i)*time.Second), "9.9.9.9", "/p?id=1%27%20UNION%20SELECT%201,2--", 403)
			}
		case 21 * 60:
			line(at.Add(20*time.Second), "8.8.4.4", "/", 200)
		}
	}
	p := filepath.Join(t.TempDir(), "a.log")
	os.WriteFile(p, []byte(b.String()), 0o600)
	if _, err := e.Import(t.Context(), s, []string{p}, func(p string) (io.ReadCloser, error) { return os.Open(p) }); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestLevels(t *testing.T) {
	dir := t.TempDir()
	e := shopLog(t, dir)
	check := func(when string) {
		t.Helper()
		// 24 hours reach back to the visit an hour before, and to minute 1.
		if l := rated(t, e, "9.9.9.9"); l != [nLevels]int64{0, 2, 8} {
			t.Fatalf("%s: attacker %v", when, l)
		}
		if l := rated(t, e, "20.0.1.1"); l[0] == 0 || l[1]+l[2]+l[3] > 0 {
			t.Fatalf("%s: visitor %v", when, l)
		}
	}
	check("at first")
	set := e.Settings()
	set.SuspectHours = 2
	if err := e.SetSettings(set); err != nil {
		t.Fatal(err)
	}
	if l := rated(t, e, "9.9.9.9"); l != [nLevels]int64{1, 1, 8} {
		t.Fatalf("2 hours: %v", l)
	}
	set.SuspectHours = 24
	e.SetSettings(set)

	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e, _ = Open(dir, nil, func(string) {})
	check("after a restart")

	// The chart and the list agree.
	var sum [nLevels]uint32
	from, to, _ := e.DataRange("")
	for _, p := range e.Summarise("", from, to+60_000).Points {
		n := uint32(0)
		for i, v := range p.Risk {
			sum[i] += v
			n += v
		}
		if n != p.Req {
			t.Fatalf("%d rated of %d", n, p.Req)
		}
	}
	all, _ := e.Search(Filter{To: 1 << 60, Limit: 100_000})
	for i := range sum {
		if int64(sum[i]) != all.Levels[i] {
			t.Fatalf("chart %v, list %v", sum, all.Levels)
		}
	}
	if x, _ := e.Search(Filter{To: 1 << 60, Limit: 100_000, Level: "risky"}); x.Matched != 10 {
		t.Fatal("risky", x.Matched)
	}

	// Trust beats everything; a rule that is off does not taint.
	set = e.Settings()
	set.TrustedIPs = []string{"9.9.9.9"}
	e.SetSettings(set)
	if l := rated(t, e, "9.9.9.9"); l[LevelWhitelisted] != 10 {
		t.Fatal("trusted", l)
	}
	set.TrustedIPs = nil
	set.Tuning = map[string]Tuning{"sqli": {Off: true}}
	e.SetSettings(set)
	if l := rated(t, e, "9.9.9.9"); l[LevelIgnored] == 0 || l[LevelOK]+l[LevelIgnored] != 10 {
		t.Fatal("rule off", l)
	}
	e.Close()
}

func TestBlacklist(t *testing.T) {
	dir := t.TempDir()
	e := shopLog(t, dir)
	find := func() *Alert {
		for _, a := range e.Alerts("", 0, 1<<60) {
			if a.Kind == "blacklist" {
				return &a
			}
		}
		return nil
	}
	if find() != nil {
		t.Fatal("alert without a blacklist")
	}
	if err := e.Blacklist("8.8.4.0/24 # known scraper", true); err != nil {
		t.Fatal(err)
	}
	a := find()
	if a == nil || a.Severity != "critical" || a.Client != "8.8.4.4" || rated(t, e, "8.8.4.4")[LevelBlacklisted] != 1 {
		t.Fatalf("%+v %v", a, rated(t, e, "8.8.4.4"))
	}
	ok := false
	for _, x := range e.Recommend("", true) {
		ok = ok || strings.HasPrefix(x.ID, "blacklisted-") && strings.Contains(x.Snippets[0].Code, "deny 8.8.4.4;")
	}
	if !ok {
		t.Fatal("no recommendation")
	}
	if err := e.Blacklist("8.8.4.0/24", false); err != nil || find() != nil {
		t.Fatal(err, "still listed")
	}
	for _, bad := range []string{"", "nonsense", "1.2.3.4/99", "5.5.5.5-4.4.4.4"} {
		if e.Blacklist(bad, true) == nil {
			t.Fatalf("accepted %q", bad)
		}
	}

	// A list in one of the usual formats, uploaded.
	l, err := e.AddList("../../bad list.txt", strings.NewReader("; comment\n# another\n8.8.0.0/16 ; SBL123\n10.0.0.0/8\n1.1.1.1 - 1.1.1.9, x\n2001:db8::/32\nword\n"))
	if err != nil || l.Entries != 4 || l.Skipped != 1 || strings.ContainsAny(l.Name, "/ ") {
		t.Fatalf("%+v %v", l, err)
	}
	if a = find(); a == nil || !strings.Contains(a.Detail, l.Name) {
		t.Fatalf("%+v", a)
	}
	b := e.black.Load()
	for ip, want := range map[string]bool{"8.8.255.255": true, "8.9.0.0": false, "1.1.1.9": true, "1.1.1.10": false, "2001:db8::5": true, "2001:db9::": false, "10.1.1.1": false, "::ffff:8.8.1.1": true, "x": false} {
		if (b.find(ip) != "") != want {
			t.Errorf("%s: %q", ip, b.find(ip))
		}
	}
	if _, err := e.AddList("page.html", strings.NewReader("<html>\n<body>no\n")); err == nil {
		t.Fatal("accepted a web page")
	}
	e.Close()
	e, _ = Open(dir, nil, func(string) {})
	defer e.Close()
	if find() == nil {
		t.Fatal("list forgotten")
	}
	if e.RemoveList("../settings.json") == nil {
		t.Fatal("removed a file elsewhere")
	}
	if err := e.RemoveList(l.Name); err != nil || find() != nil {
		t.Fatal(err)
	}
	// A file put in the folder by hand counts too.
	os.WriteFile(filepath.Join(dir, ListFolder, "drop.csv"), []byte("ip,why\n8.8.4.4,spam\n"), 0o600)
	e.checkLists(false)
	if find() == nil {
		t.Fatal("dropped file ignored")
	}
}

func TestTuning(t *testing.T) {
	e := shopLog(t, t.TempDir())
	defer e.Close()
	get := func() string {
		for _, a := range e.Alerts("", 0, 1<<60) {
			if slices.Contains(a.Rules, "sqli") {
				return a.Severity
			}
		}
		return ""
	}
	set := e.Settings()
	try := func(m map[string]Tuning, want string) {
		t.Helper()
		set.Tuning = m
		if err := e.SetSettings(set); err != nil {
			t.Fatal(err)
		}
		if got := get(); got != want {
			t.Fatalf("%v: %q, want %q", m, got, want)
		}
	}
	try(nil, "warning")
	try(map[string]Tuning{"sqli": {Severity: "critical"}}, "critical")
	try(map[string]Tuning{"sqli": {Severity: "info"}}, "info")
	try(map[string]Tuning{"sqli": {Off: true}}, "")
	try(nil, "warning")
	for _, bad := range []map[string]Tuning{{"nope": {Off: true}}, {"sqli": {Severity: "huge"}}, {"requests": {Sensitivity: "x"}}, {"requests": {Min: -1}}, {"sqli": {Except: []string{"no-slash"}}}} {
		set.Tuning = bad
		if e.SetSettings(set) == nil {
			t.Fatalf("accepted %v", bad)
		}
	}

	// Pages left out of a rule are not flagged when they are read.
	set.Tuning = map[string]Tuning{"sqli": {Except: []string{"/p"}}, "xss": {Except: []string{"/api/*"}}}
	if err := e.SetSettings(set); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		path string
		was  parse.Threat
		want parse.Threat
	}{{"/p", parse.SQLi, parse.SQLi << parse.Spared}, {"/p/x", parse.SQLi, parse.SQLi}, {"/api/a/b", parse.XSS, parse.XSS << parse.Spared}, {"/api/a", parse.XSS | parse.SQLi, parse.SQLi | parse.XSS<<parse.Spared}} {
		r := parse.Record{Path: x.path, Threat: x.was}
		set := e.Settings()
		set.spare(&r)
		if r.Threat != x.want {
			t.Errorf("%s: %b", x.path, r.Threat)
		}
	}
	// Every rule an alert can carry is in the list the user can change.
	for _, n := range parse.ThreatNames {
		if id := ruleOf(n.Key); id != "" && !slices.ContainsFunc(Catalog, func(r RuleInfo) bool { return r.ID == id }) {
			t.Errorf("no rule for %s", id)
		}
	}
}
