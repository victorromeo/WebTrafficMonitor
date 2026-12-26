package engine

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"webtrafficmonitor/demo"
	"webtrafficmonitor/parse"
)

func imported(t *testing.T, logs ...string) *Engine {
	t.Helper()
	e := open(t, t.TempDir(), nil)
	t.Cleanup(func() { e.Close() })
	s, err := e.AddSource("Test", nil, parse.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for i := range logs {
		names = append(names, fmt.Sprint(i))
	}
	_, err = e.Import(context.Background(), s, names, func(n string) (io.ReadCloser, error) {
		var i int
		fmt.Sscan(n, &i)
		return io.NopCloser(strings.NewReader(logs[i])), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func alerts(e *Engine) []Alert {
	f, to, _ := e.DataRange("")
	return e.Alerts("", f, to+60_000)
}

// Every incident planted in the demo has to be found, at the right time, and
// ordinary traffic around them must stay quiet.
func TestDemoIncidents(t *testing.T) {
	y, m, d := time.Now().Date()
	for _, hour := range []int{0, 6, 12, 18} {
		t.Run(fmt.Sprintf("at %d", hour), func(t *testing.T) {
			t.Parallel()
			demoIncidents(t, time.Date(y, m, d, hour, 24, 0, 0, time.Local))
		})
	}
}

func demoIncidents(t *testing.T, now time.Time) {
	var b bytes.Buffer
	if err := demo.History(&b, 4, now); err != nil {
		t.Fatal(err)
	}
	e := imported(t, b.String())
	al := alerts(e)
	want := []struct {
		ago       time.Duration
		kind, has string
	}{
		{70 * time.Hour, "client", "203.0.113.77"}, {50 * time.Hour, "client", "SQL injection"}, {31 * time.Hour, "errors", "5xx"}, {26 * time.Hour, "spike", "spike"},
		{20 * time.Hour, "client", "Password guessing"}, {44 * time.Hour, "client", "Technology mismatch"}, {14 * time.Hour, "range", "192.0.2.0/24"}, {10 * time.Hour, "client", "Unusual query"}, {8 * time.Hour, "client", "Unusual method"},
		{7 * time.Hour, "security", "without sign-in"}, {6 * time.Hour, "pair", "acting together"}, {5 * time.Hour, "security", "weaker security"}, {3 * time.Hour, "drop", "Traffic stopped"}, {95 * time.Minute, "spike", "Bandwidth"},
	}
	for _, w := range want {
		if w.kind == "drop" && now.Hour() == 6 {
			continue // eight silent minutes at 3 am are normal for this site
		}
		found := false
		for _, a := range al {
			d := time.UnixMilli(a.Start).Sub(now.Add(-w.ago))
			found = found || a.Kind == w.kind && strings.Contains(a.Title, w.has) && d > -3*time.Minute && d < 8*time.Minute
		}
		if !found {
			t.Errorf("missed %s %q %v ago", w.kind, w.has, w.ago)
		}
	}
	if len(al) > len(want)+6 {
		t.Errorf("%d alerts for %d incidents", len(al), len(want))
	}
}

// Two servers' logs that cover the same hours must add up exactly.
func TestOverlappingLogs(t *testing.T) {
	var a, b strings.Builder
	t0 := time.Now().Add(-20 * time.Hour).Truncate(time.Hour)
	for i := range 20 * 360 {
		at := t0.Add(time.Duration(i) * 10 * time.Second)
		a.WriteString(logLine(at, fmt.Sprintf("240.1.0.%d", i%200), "-", "GET", fmt.Sprintf("/a/%d", i), 200))
		b.WriteString(logLine(at, fmt.Sprintf("240.2.0.%d", i%200), "-", "GET", "/b", 200))
	}
	e := imported(t, a.String(), b.String())
	f, to, _ := e.DataRange("")
	s := e.Summarise("", f, to+60_000)
	if s.Totals.Req != 14400 || s.Paths[0].Name != "/b" || s.Paths[0].Req != 7200 {
		t.Fatalf("%d requests, top page %+v", s.Totals.Req, s.Paths[0])
	}
	if v := s.Totals.Visitors; v < 380 || v > 420 {
		t.Fatalf("%d visitors, want about 400", v)
	}
	for _, h := range e.sources[0].hours {
		if h.rough {
			t.Fatal("an hour was left approximate")
		}
	}
}

// Text in a log is written by strangers. It must never become part of
// configuration that someone pastes into a server.
func TestAdviceIgnoresHostileNames(t *testing.T) {
	var b strings.Builder
	t0 := time.Now().Add(-10 * time.Hour)
	r := rand.New(rand.NewPCG(1, 1))
	evil := "/x;}include/etc/passwd;{/login"
	for i := range 6000 {
		at := t0.Add(time.Duration(i) * 6 * time.Second)
		b.WriteString(logLine(at, fmt.Sprintf("240.%d.0.%d", r.IntN(9), i%200), "-", "GET", fmt.Sprintf("/list?n=%d&e}vil=%d", i%50, i%9), 200))
		if i > 4000 && i < 4400 {
			b.WriteString(logLine(at, "203.0.113.8", "-", "POST", evil, 401))
			b.WriteString(logLine(at, "203.0.113.8;}", "-", "TR}ACE", "/list?n=a&e}vil=b", 200))
		}
	}
	e := imported(t, b.String())
	n := 0
	for _, a := range e.Recommend("", false) {
		for _, s := range a.Snippets {
			n++
			if strings.Contains(s.Code, "include/etc") || strings.Contains(s.Code, "e}vil") || strings.Contains(s.Code, "TR}") || strings.Contains(s.Code, ".8;}") {
				t.Errorf("%s for %s contains log text:\n%s", a.ID, s.Server, s.Code)
			}
		}
	}
	if n == 0 {
		t.Fatal("no recommendations to check")
	}
}

func TestSecretsAreNotStored(t *testing.T) {
	e := imported(t, logLine(time.Now().Add(-time.Hour), "240.0.0.1", "-", "GET", "/reset?token=supersecretvalue&x=1", 200))
	f, err := e.Search(Filter{To: time.Now().UnixMilli()})
	if err != nil || len(f.Requests) != 1 || f.Requests[0].URI != "/reset?token=[hidden]&x=1" {
		t.Fatalf("%v %+v", err, f.Requests)
	}
}

func TestSettingsAreChecked(t *testing.T) {
	for _, f := range []func(*Settings){func(s *Settings) { s.Sensitivity = "x" }, func(s *Settings) { s.FloodPerMin = 0 }, func(s *Settings) { s.TrustedIPs = []string{"nope"} }, func(s *Settings) { s.Rules = []Rule{{Metric: "x", Op: ">", Minutes: 1}} }} {
		s := DefaultSettings()
		f(&s)
		if s.Validate() == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}

func TestSegmentDetectsDamage(t *testing.T) {
	p := t.TempDir() + "/x.seg"
	r := parse.Record{Time: 1, IP: "1.1.1.1", Method: "GET", Path: "/", LatencyUS: -1}
	n, err := appendBlock(p, 0, encode(nil, &r))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := appendBlock(p, n, encode(nil, &r))
	write(t, p, 0, "")
	b := []byte{0xff}
	f := openRW(t, p)
	f.WriteAt(b, n+10)
	f.Close()
	c := 0
	good, err := readSegment(p, m, func(*parse.Record) bool { c++; return true })
	if err == nil || good != n || c != 1 {
		t.Fatalf("good %d want %d, %d records, err %v", good, n, c, err)
	}
}
