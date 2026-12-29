package engine

import (
	"bytes"
	"compress/gzip"
	"context"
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

func rec(at time.Time, ip, method, path, query string, status int) *parse.Record {
	r := &parse.Record{Time: at.UnixMilli(), IP: ip, Method: method, Path: path, Query: query, Status: status, Bytes: 900, LatencyUS: -1}
	parse.Classify(r)
	return r
}

// Many addresses of one network, or many networks within an hour, cannot
// change what a page normally gets. Several networks over more than a day
// can, and then the user is told.
func TestHabitsAreHardToMove(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name  string
		ip    func(int) string
		every time.Duration
		moved bool
	}{
		{"one IPv6 network", func(i int) string { return fmt.Sprintf("2001:db8:1:%x::1", i) }, time.Hour, false},
		{"one IPv4 network", func(i int) string { return fmt.Sprintf("203.0.113.%d", i) }, time.Hour, false},
		{"many networks at once", func(i int) string { return fmt.Sprintf("203.0.%d.1", i) }, time.Minute, false},
		{"many networks over days", func(i int) string { return fmt.Sprintf("203.0.%d.1", i) }, time.Hour, true},
	} {
		told := 0
		say := func(int64, string, string, string) { told++ }
		sh, ps := &Shapes{told: say}, &Posture{told: say}
		for i := range 400 {
			r := rec(t0.Add(time.Duration(i)*time.Second), fmt.Sprintf("20.%d.1.1", i%50), "GET", "/item", fmt.Sprint("id=", i), 200)
			sh.check(r)
			ps.check(r, "", false, func(string) string { return "" })
		}
		value, param, method := "", "", ""
		for i := range 50 {
			at, ip := t0.Add(time.Hour+time.Duration(i)*c.every), c.ip(i)
			value = sh.check(rec(at, ip, "GET", "/item", "id=a+b", 200))
			param = sh.check(rec(at, ip, "GET", "/item", "id=5&debug=1", 200))
			method = ps.check(rec(at, ip, "PUT", "/item", "", 200), "", false, func(string) string { return "" })
		}
		if got := value == "" && param == "" && method == ""; got != c.moved {
			t.Errorf("%s: %q %q %q", c.name, value, param, method)
		}
		if (told == 3) != c.moved || told > 3 {
			t.Errorf("%s: told %d times", c.name, told)
		}
	}
}

// A protected page stays protected, whoever opens it and for how long.
func TestProtectedPagesStayProtected(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	none := func(string) string { return "" }
	ps := &Posture{}
	for i := range 100 {
		ps.check(rec(t0.Add(time.Duration(i)*time.Minute), fmt.Sprintf("20.%d.1.1", i%50), "GET", "/admin", "", 403), "", false, none)
	}
	for i := range 200 {
		if ps.check(rec(t0.Add(3*time.Hour+time.Duration(i)*time.Hour), fmt.Sprintf("30.%d.1.1", i), "GET", "/admin", "", 200), "", false, none) == "" {
			t.Fatalf("visit %d went unnoticed", i)
		}
	}
}

// Most sites send strangers to a sign-in page instead of refusing them.
func TestSignInRedirects(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	none := func(string) string { return "" }
	learn := func(next string) (*Posture, func(ip, method, path string, status int, at time.Duration) string) {
		ps := &Posture{}
		see := func(ip, method, path string, status int, at time.Duration) string {
			r := rec(t0.Add(at), ip, method, path, "", status)
			return ps.check(r, "", parse.IsLoginPath(path), none)
		}
		for i := range 60 {
			ip, at := fmt.Sprintf("20.%d.1.1", i), time.Duration(i)*time.Minute
			see(ip, "GET", "/admin/users", 302, at)
			see(ip, "GET", next, 200, at+time.Second)
		}
		return ps, see
	}
	_, see := learn("/login")
	if s := see("30.1.1.1", "GET", "/admin/users", 200, 2*time.Hour); !strings.HasPrefix(s, "access|/admin/users|") {
		t.Errorf("a stranger got in unnoticed: %q", s)
	}
	_, see = learn("/login")
	see("30.1.1.1", "POST", "/login", 302, 2*time.Hour)
	if s := see("30.1.1.1", "GET", "/admin/users", 200, 2*time.Hour+time.Second); s != "" {
		t.Errorf("an administrator raised an alarm: %q", s)
	}
	_, see = learn("/login")
	see("30.1.1.1", "POST", "/login", 200, 2*time.Hour) // refused: the form again
	if s := see("30.1.1.1", "GET", "/admin/users", 200, 2*time.Hour+time.Second); s == "" {
		t.Error("a failed sign-in counted as one")
	}
	// A page that merely moved is not protected.
	_, see = learn("/admin/people")
	if s := see("30.1.1.1", "GET", "/admin/users", 200, 2*time.Hour); s != "" {
		t.Errorf("false alarm: %q", s)
	}
}

func TestLearnedSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir, nil)
	s, _ := e.AddSource("Test", nil, parse.Options{})
	var b strings.Builder
	for i := range 300 {
		b.WriteString(logLine(time.Now().Add(-time.Hour).Add(time.Duration(i)*time.Second), fmt.Sprintf("20.%d.1.1", i%50), "-", "GET", fmt.Sprint("/item?id=", i), 200))
	}
	if _, err := e.Import(context.Background(), s, []string{"a"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(b.String())), nil }); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	s.habitChanged(time.Now().UnixMilli(), "/x", "Something is normal now.", "info")
	e.mu.Unlock()
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e = open(t, dir, nil)
	defer e.Close()
	s = e.sources[0]
	if s.Shapes.Pages["/item"] == nil || s.Shapes.Pages["/item"].N != 300 || s.Posture.Pages["/item"] == nil || s.Stack.N != 300 {
		t.Errorf("forgot everything: %+v", s.Shapes)
	}
	if !slices.ContainsFunc(alerts(e), func(a Alert) bool { return a.Kind == "habit" && a.Path == "/x" }) {
		t.Error("the change of habit is gone")
	}
}

func TestSuccessDecides(t *testing.T) {
	bad := func(uri string, n, status, size int) func(traffic) {
		return func(g traffic) {
			for i := range n {
				g.add(100, i*3%60, "198.51.100.1", "-", "GET", uri, status, size+i, "")
			}
		}
	}
	steady := func(per func(m int) int) func(traffic) {
		return func(g traffic) {
			for m := range trafficMinutes {
				for i := range per(m) {
					g.add(m, i%60, "198.51.100.1", "-", "GET", fmt.Sprint("/page/", i%17), 200, 3000, "")
				}
			}
		}
	}
	const file = "/v?f=../../../../etc/passwd"
	for _, c := range []struct {
		name   string
		set    func(*Settings)
		attack func(traffic)
		want   string
	}{
		{"injection answered", nil, bad(union, 4, 200, 900), "critical SQL injection"},
		{"injection refused", nil, bad(union, 40, 403, 900), "warning SQL injection"},
		{"traversal answered", nil, bad(file, 4, 200, 900), "critical Path traversal"},
		{"traversal refused", nil, bad(file, 40, 403, 900), "warning Path traversal"},
		{"some scripts answered", nil, bad("/v?q=%3Cscript%3Ealert(1)%3C/script%3E", 5, 200, 900), "warning Cross-site scripting"},
		{"many scripts answered", nil, bad("/v?q=%3Cscript%3Ealert(1)%3C/script%3E", 30, 200, 900), "critical Cross-site scripting"},
		{"injection refused, page served", nil, func(g traffic) {
			bad(union, 5, 403, 900)(g)
			bad("/phpinfo.php", 1, 200, 100)(g)
		}, "warning SQL injection"},
		{"flood that climbs slowly", nil, steady(func(m int) int { return 50 + m*8 }), "warning Request flood"},
		{"flood that was always there", nil, func(g traffic) {
			steady(func(int) int { return 3100 })(g)
			for m := range trafficMinutes {
				for i := range 400 {
					g.add(m, i%60, fmt.Sprintf("%d.8.8.8", 20+i%40), "-", "GET", "/page/1", 200, 3000, "")
				}
			}
		}, "critical Request flood"},
		{"silenced for this address", func(s *Settings) {
			at := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC).UnixMilli()
			s.Silences = []Silence{{"sqli", "198.51.100.1", at, at + 24*hourMS}}
		}, bad(union, 40, 403, 900), ""},
		{"another rule silenced", func(s *Settings) {
			at := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC).UnixMilli()
			s.Silences = []Silence{{"sqli", "198.51.100.1", at, at + 24*hourMS}}
		}, bad(file, 4, 200, 900), "critical Path traversal"},
		{"silence is over", func(s *Settings) {
			at := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC).UnixMilli()
			s.Silences = []Silence{{"sqli", "198.51.100.1", at, at + 24*hourMS}}
		}, bad(union, 40, 403, 900), "warning SQL injection"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			_, al := scenario(t, c.set, parse.Options{}, c.attack)
			var got []string
			for _, a := range al {
				if a.Client == "198.51.100.1" {
					got = append(got, a.Severity+" "+a.Title)
				}
			}
			if c.want == "" && len(got) > 0 || c.want != "" && !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, c.want) }) {
				t.Errorf("want %q, got %q", c.want, got)
			}
		})
	}
}

// One alert about many addresses names all of them.
func TestEveryAddressIsNamed(t *testing.T) {
	t.Parallel()
	_, al := scenario(t, nil, parse.Options{}, func(g traffic) {
		for i := range 40 {
			for j := range 4 {
				g.add(100, i, fmt.Sprintf("%d.44.5.6", 60+i), "-", "GET", union, 403, 900+j, "")
			}
		}
	})
	for _, a := range al {
		if a.Title == "Attack from many clients at once" {
			if n := len(a.Clients); n != 30 || strings.Count(strings.Join(a.Evidence, " "), ".44.5.6") != 30 {
				t.Errorf("%d addresses: %q", n, a.Evidence)
			}
			return
		}
	}
	t.Error("no combined alert")
}

func TestSuspectsMakeRoom(t *testing.T) {
	e := &Engine{suspects: map[string][]mark{}}
	for i := range maxSuspects + 10 {
		e.suspect(fmt.Sprintf("%d.%d.%d.1", i>>16, i>>8&255, i&255), int64(1000+i/1000), parse.SQLi)
	}
	if n := len(e.suspects); n > maxSuspects || n < maxSuspects/2 {
		t.Error(n)
	}
	if i := maxSuspects + 9; e.suspects[fmt.Sprintf("%d.%d.%d.1", i>>16, i>>8&255, i&255)] == nil {
		t.Error("a new address was not remembered")
	}
	if e.suspects["0.0.1.1"] != nil {
		t.Error("the oldest was kept")
	}
}

func TestAdviceDoesNotBlind(t *testing.T) {
	t.Parallel()
	e, _ := scenario(t, func(s *Settings) { s.Tuning = map[string]Tuning{"sqli": {Off: true}} }, parse.Options{}, func(g traffic) {
		for m := range trafficMinutes {
			for i := range 300 { // four load balancers
				g.add(m, i%60, fmt.Sprintf("10.0.0.%d", 1+i%4), "-", "GET", fmt.Sprint("/page/", i%17), 200, 3000, "")
			}
		}
		for i := range 5 {
			g.add(100, i, "10.0.0.1", "-", "GET", union, 403, 900, "")
			g.add(100, i, "10.9.9.9", "-", "GET", "/v?f=../../../etc/passwd", 403, 900, "")
		}
	})
	l := e.Recommend("", true)
	by := map[string]Advice{}
	for _, a := range l {
		k, _, _ := strings.Cut(a.ID, "-1")
		by[k] = a
		if a.Apply["addTrusted"] != nil || strings.Contains(a.Title, "10.0.0.") && a.ID != "real-ip" {
			t.Errorf("%+v", a)
		}
	}
	if a := by["real-ip"]; !strings.Contains(a.Why, "10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4") && strings.Count(a.Why, "10.0.0.") != 4 {
		t.Errorf("%+v", a)
	}
	if a := by["silence"]; !strings.Contains(a.Title, "10.9.9.9") {
		t.Errorf("%+v", l)
	} else if err := e.ApplyAdvice(a.ID, true); err != nil || len(e.Settings().Silences) != 1 || e.Settings().Silences[0].Rule != "traversal" || len(e.Settings().TrustedIPs) != 0 {
		t.Errorf("%v %+v", err, e.Settings().Silences)
	}
	off := by["rules-off"]
	if !off.Pinned || !strings.Contains(off.Why, "SQL injection") || !strings.Contains(off.Why, "5 requests") {
		t.Errorf("%+v", off)
	}
	set := e.Settings()
	set.Dismissed = []string{"rules-off"}
	e.SetSettings(set)
	if !slices.ContainsFunc(e.Recommend("", true), func(a Advice) bool { return a.ID == "rules-off" }) {
		t.Error("the reminder was dismissed")
	}
	if err := e.ApplyAdvice("rules-off", true); err != nil || e.Settings().Tuning["sqli"].Off {
		t.Error("still off", err)
	}
	if e.Whitelist("10.0.0.0/8", true) == nil || e.Whitelist("2001:db8::/31", true) == nil || e.Whitelist("10.1.0.0/16", true) != nil {
		t.Error("limits of the whitelist")
	}
}

// ---- the log itself ----

func logEvents(s *Source) (l []string) {
	for _, x := range s.Events {
		if x.Rule == "log" {
			l = append(l, x.Severity+" "+x.Title)
		}
	}
	return
}

func TestLogTroubles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	line := func(i int) string {
		return logLine(time.Now().Add(-time.Hour).Add(time.Duration(i)*time.Second), "20.1.1.1", "-", "GET", fmt.Sprint("/", i), 200)
	}
	var all strings.Builder
	for i := range 50 {
		all.WriteString(line(i))
	}
	e := open(t, t.TempDir(), nil)
	defer e.Close()
	s, _ := e.AddSource("Test", nil, parse.Options{})
	read := func(text string) {
		t.Helper()
		put(t, p, text)
		if err := e.readFile(context.Background(), s, p, false); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(want ...string) {
		t.Helper()
		if got := logEvents(s); !slices.Equal(got, want) {
			t.Fatalf("%q, want %q", got, want)
		}
	}
	read(all.String())
	expect()
	// Rotated the usual way.
	os.Rename(p, p+".1")
	read(line(100) + line(101))
	expect()
	text := strings.Repeat(line(102), 20)
	read(line(100) + line(101) + text)
	n := s.Lines
	read(line(100) + line(101) + strings.Repeat(line(102), 14))
	expect("critical Lines were removed from the end of a log")
	if s.Lines != n {
		t.Errorf("%d lines were counted again", s.Lines-n)
	}
	read(strings.Repeat(line(200), 30))
	expect("critical Lines were removed from the end of a log", "warning A log was emptied or replaced")

	s.watchReading("", "x")
	s.watchReading("No file matches x", "x")
	if s.trouble.told {
		t.Error("told at once; rotation takes a moment")
	}
	s.trouble.since -= 3 * minuteMS
	s.watchReading("No file matches x", "x")
	s.watchReading("No file matches x", "x")
	expect("critical Lines were removed from the end of a log", "warning A log was emptied or replaced", "critical A log can no longer be read")
	e.mu.Lock()
	e.eventAlerts(s)
	e.mu.Unlock()
	if al := alerts(e); len(al) != 0 && al[0].Kind != "log" {
		t.Errorf("%+v", al)
	}
}

func TestSilentLog(t *testing.T) {
	e := open(t, t.TempDir(), nil)
	defer e.Close()
	t0 := time.Now().Add(-80 * time.Hour)
	var b strings.Builder
	for i := range 36 * 6 { // every ten minutes, with a pause of two hours a day
		if h := i / 6 % 24; h != 3 && h != 4 {
			b.WriteString(logLine(t0.Add(time.Duration(i)*10*time.Minute), "20.1.1.1", "-", "GET", "/", 200))
		}
	}
	for i := range 20 * 6 {
		b.WriteString(logLine(t0.Add(time.Duration(i+36*6)*10*time.Minute), "20.1.1.1", "-", "GET", "/", 200))
	}
	s, _ := e.AddSource("Test", nil, parse.Options{})
	if _, err := e.Import(context.Background(), s, []string{"a"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(b.String())), nil }); err != nil {
		t.Fatal(err)
	}
	s.Paths = []string{"x"}
	for _, c := range []struct {
		after time.Duration
		want  int
	}{{30 * time.Minute, 0}, {4 * time.Hour, 0}, {5 * time.Hour, 1}, {6 * time.Hour, 1}} {
		e.watchSilence(s.newest + c.after.Milliseconds())
		if n := len(logEvents(s)); n != c.want {
			t.Errorf("after %v: %d alerts, want %d", c.after, n, c.want)
		}
	}
	s.Paths = nil
}

// zeros is a line that never ends.
type zeros struct{ n int64 }

func (z *zeros) Read(b []byte) (int, error) {
	if z.n <= 0 {
		return 0, io.EOF
	}
	n := min(int64(len(b)), z.n)
	z.n -= n
	for i := range b[:n] {
		b[i] = 'a'
	}
	return int(n), nil
}

func TestHugeLogs(t *testing.T) {
	e := open(t, t.TempDir(), nil)
	defer e.Close()
	s, _ := e.AddSource("Test", nil, parse.Options{})
	send := func(name string, r io.Reader) (ImportResult, error) {
		return e.Import(context.Background(), s, []string{name}, func(string) (io.ReadCloser, error) { return io.NopCloser(r), nil })
	}
	good := func(p string) string { return logLine(time.Now().Add(-time.Hour), "20.1.1.1", "-", "GET", p, 200) }
	res, err := send("a", io.MultiReader(strings.NewReader(good("/a")), &zeros{300 << 20}, strings.NewReader("\n"+good("/b"))))
	if err != nil || res.Added != 2 || res.Skipped != 1 {
		t.Errorf("%+v %v", res, err)
	}
	if off := s.Cursors[0].Offset; off != int64(len(good("/a"))+300<<20+1+len(good("/b"))) {
		t.Errorf("the position is off: %d", off)
	}

	old := MaxImport
	MaxImport = 1 << 20
	defer func() { MaxImport = old }()
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	for range 20_000 {
		io.WriteString(w, good("/c"))
	}
	w.Close()
	if _, err := send("b", &z); err == nil || !strings.Contains(err.Error(), "-max-import") {
		t.Errorf("a file of %d bytes unpacked without a limit: %v", z.Len(), err)
	}
}
