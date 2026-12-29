package engine

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"webtrafficmonitor/parse"
)

// traffic is three hours of a quiet site, to which a test adds an attack.
type traffic map[int][]string

const trafficMinutes = 180

func (g traffic) add(min, sec int, ip, user, method, uri string, status, size int, extra string) {
	at := time.Date(2026, 12, 20, 10, min, sec, 0, time.UTC)
	k := min*60 + sec
	g[k] = append(g[k], fmt.Sprintf(`%s - %s [%s] "%s %s HTTP/1.1" %d %d "-" "%s"%s`, ip, user, at.Format("02/Jan/2006:15:04:05 -0700"), method, uri, status, size, ua, extra))
}

func (g traffic) text() string {
	var b strings.Builder
	for s := range trafficMinutes * 60 {
		for _, l := range g[s] {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

func scenario(t *testing.T, set func(*Settings), o parse.Options, attack func(traffic)) (*Engine, []Alert) {
	t.Helper()
	g := traffic{}
	for m := range trafficMinutes {
		for i := range 40 {
			g.add(m, i, fmt.Sprintf("%d.%d.7.%d", 20+(i*7+m)%60, i, i+1), "-", "GET", fmt.Sprintf("/page/%d", (i*m)%17), 200, 3000+i, "")
		}
		g.add(m, 50, "21.1.1.1", "-", "GET", "/", 200, 7000, "")
	}
	attack(g)
	e := open(t, t.TempDir(), nil)
	t.Cleanup(func() { e.Close() })
	s := e.Settings()
	if set != nil {
		set(&s)
	}
	if err := e.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	src, err := e.AddSource("Test", nil, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Import(context.Background(), src, []string{"a"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(g.text())), nil }); err != nil {
		t.Fatal(err)
	}
	return e, alerts(e)
}

const (
	bad     = "198.51.100.1"
	union   = "/p?id=1%27%20union%20select%201"
	command = "/ping?h=1;cat%20/etc/passwd"
)

func TestAttacksAreReported(t *testing.T) {
	proxied := parse.Options{Forwarded: true}
	busy := func(g traffic, m int) {
		for i := range 300 {
			g.add(m, i%60, fmt.Sprintf("%d.%d.5.5", 100+i%100, i%100), "-", "GET", fmt.Sprintf("/page/%d", i%7), 200, 3000, "")
		}
	}
	guess := func(page string) func(traffic) {
		return func(g traffic) {
			for i := range 600 {
				g.add(100+i/120, i%60, bad, "-", "POST", page, 200, 900, "")
			}
		}
	}
	for _, c := range []struct {
		name   string
		set    func(*Settings)
		o      parse.Options
		attack func(traffic)
		want   []string // severity and part of the title; none: must stay quiet
	}{
		{"ordinary traffic", nil, parse.Options{}, func(traffic) {}, nil},

		{"user name with a bracket", nil, parse.Options{}, func(g traffic) {
			for i := range 100 {
				g.add(100+i/50, i%50, bad, "[", "GET", union, 200, 900+i, "")
			}
		}, []string{"critical SQL injection from " + bad}},
		{"lines broken in another way", nil, parse.Options{}, func(g traffic) {
			for i := range 20 {
				g[100*60+i] = append(g[100*60+i], bad+` - - [20/Dec/2026:11:40:00 +0000] `+union)
			}
		}, []string{"warning Log lines could not be read", "warning SQL injection"}},
		{"lines that say nothing", nil, parse.Options{}, func(g traffic) { g[6000] = append(g[6000], "garbage", "garbage") }, []string{"info Log lines could not be read"}},

		{"claims a whitelisted address", func(s *Settings) { s.TrustedIPs = []string{"192.0.2.10"} }, proxied, func(g traffic) {
			for i := range 100 {
				g.add(100+i/50, i%50, "10.0.0.2", "-", "GET", union, 200, 900+i, ` "192.0.2.10, `+bad+`"`)
			}
		}, []string{"critical SQL injection from " + bad}},
		{"invents an address each time", nil, proxied, func(g traffic) {
			for i := range 100 {
				g.add(100+i/50, i%50, "10.0.0.2", "-", "GET", union, 200, 900+i, fmt.Sprintf(` "%d.%d.3.4, %s"`, 30+i, i, bad))
			}
		}, []string{"critical SQL injection from " + bad}},

		{"secret served three times", nil, parse.Options{}, func(g traffic) {
			for i := range 3 {
				g.add(100, 5+i, bad, "-", "GET", "/.env", 200, 512, "")
			}
		}, []string{"critical Sensitive file"}},
		{"secret under several spellings", nil, parse.Options{}, func(g traffic) {
			for i, p := range []string{"/.env", "/a/../.env", "//.env", "/%2eenv", "/.env;x.sql"} {
				g.add(100, 5+i, bad, "-", "GET", p, 200, 512, "")
			}
		}, []string{"critical Sensitive file"}},
		{"secret in parts as large as other parts", nil, parse.Options{}, func(g traffic) {
			for i, p := range []string{"/a.sql", "/b.bak", "/c.old", "/.env"} {
				g.add(100, 5+i, bad, "-", "GET", p, 206, 100, "")
			}
		}, []string{"critical Sensitive file"}},
		{"secret while someone else gets equal answers", nil, parse.Options{}, func(g traffic) {
			g.add(100, 5, bad, "-", "GET", "/.env", 200, 512, "")
			for i := range 3 {
				g.add(100, 10+i, "203.0.113.77", "-", "GET", "/?q=%3Cscript%3E", 200, 3000, "")
			}
		}, []string{"critical Sensitive file"}},
		{"secret on a site that answers everything", nil, parse.Options{}, func(g traffic) {
			for i, p := range []string{"/id_rsa", "/a.sql", "/x.bak", "/wp-config.php", "/server.key"} {
				g.add(100, 5+i, bad, "-", "GET", p, 200, 7777, "")
			}
			g.add(100, 20, bad, "-", "GET", "/.env", 200, 512, "")
		}, []string{"critical Sensitive file"}},
		{"front page for every address", nil, parse.Options{}, func(g traffic) {
			g.add(100, 5, bad, "-", "GET", "/.env", 200, 7000, "")
			g.add(100, 6, bad, "-", "GET", "/boaform/admin", 200, 7000, "")
		}, nil},
		{"one page for every address", nil, parse.Options{}, func(g traffic) {
			for i, p := range []string{"/.env", "/a.sql", "/x.bak", "/wp-config.php", "/server.key"} {
				g.add(100, 5+i, bad, "-", "GET", p, 200, 7777, "")
			}
		}, nil},
		{"web shell", nil, parse.Options{}, func(g traffic) { g.add(100, 5, bad, "-", "GET", "/wso.php", 200, 512, "") }, []string{"critical Possible web shell"}},

		{"one command injection that worked", nil, parse.Options{}, func(g traffic) { g.add(100, 5, bad, "-", "GET", command, 200, 900, "") }, []string{"critical Command or code injection from " + bad}},
		{"one command injection that was refused", nil, parse.Options{}, func(g traffic) { g.add(100, 5, bad, "-", "GET", command, 403, 900, "") }, nil},
		{"slow attack", nil, parse.Options{}, func(g traffic) {
			for i := range 30 {
				g.add(20+i/2*10, i%2*20, bad, "-", "GET", union, 200, 900+i, "")
			}
		}, []string{"critical SQL injection from " + bad}},
		{"attack from many addresses", nil, parse.Options{}, func(g traffic) {
			for i := range 200 {
				k := i % 100
				g.add(100+i/20, i%20, fmt.Sprintf("%d.%d.9.9", 60+k/50, k), "-", "GET", union, 200, 900+i, "")
			}
		}, []string{"warning Surge of attack requests"}},

		{"blacklisted, in a busy minute", func(s *Settings) { s.Blacklist = []string{"198.51.100.66"} }, parse.Options{}, func(g traffic) {
			for m := 100; m < 180; m++ {
				busy(g, m)
			}
			g.add(179, 5, "198.51.100.66", "-", "GET", "/page/1", 200, 3000, "")
		}, []string{"critical Blacklisted address visited: 198.51.100.66"}},

		{"password guessing on /login.php", nil, parse.Options{}, guess("/login.php"), []string{"critical Password guessing"}},
		{"password guessing on a page of its own", func(s *Settings) { s.LoginPages = []string{"/members/enter"} }, parse.Options{}, guess("/members/enter"), []string{"critical Password guessing"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			_, al := scenario(t, c.set, c.o, c.attack)
			var got []string
			for _, a := range al {
				got = append(got, a.Severity+" "+a.Title)
			}
			for _, w := range c.want {
				if !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, w) }) {
					t.Errorf("no alert %q in %q", w, got)
				}
			}
			if len(c.want) == 0 && slices.ContainsFunc(al, func(a Alert) bool { return a.Severity != "info" }) {
				t.Errorf("false alarm: %q", got)
			}
			if len(al) > 5 {
				t.Errorf("%d alerts for one incident: %q", len(al), got)
			}
		})
	}
}

// An unreadable line can still be found by who sent it.
func TestUnreadableLinesAreKept(t *testing.T) {
	t.Parallel()
	e, _ := scenario(t, nil, parse.Options{}, func(g traffic) {
		g[6000] = append(g[6000], bad+` - - [20/Dec/2026:11:40:00 +0000] nonsense`)
	})
	f, err := e.Search(Filter{IP: bad, To: 1 << 60})
	if err != nil || len(f.Requests) != 1 || f.Requests[0].Method != parse.Unreadable || !strings.Contains(f.Requests[0].URI, "nonsense") {
		t.Fatalf("%v %+v", err, f.Requests)
	}
}

// The person is told again when an incident turns out worse, also after they
// marked it as handled, and is not told the same thing twice.
func TestWorseIsToldAgain(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var told []Alert
	dir := t.TempDir()
	e := open(t, dir, func(a *Alert) { mu.Lock(); told = append(told, *a); mu.Unlock() })
	defer func() { e.Close() }()
	log := filepath.Join(t.TempDir(), "a.log")
	send := func(n int, uri string, status int) {
		for i := range n {
			write(t, log, os.O_APPEND, strings.Replace(logLine(time.Now(), bad, "-", "GET", uri, status), " 1000 ", fmt.Sprintf(" %d ", 1000+i), 1))
		}
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(told) }
	send(12, "/phpinfo.php", 404)
	if _, err := e.AddSource("Live", []string{log}, parse.Options{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first alert", func() bool { return count() == 1 })
	e.Ack("all", true)
	send(40, union, 200)
	waitFor(t, "the second", func() bool { return count() >= 2 })
	send(3, union, 200)
	time.Sleep(2500 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	last := told[len(told)-1]
	if len(told) > 3 || told[0].Update || !last.Update || last.ID != told[0].ID || last.Severity != "critical" || last.Grade <= told[0].Grade || last.Acked {
		for _, a := range told {
			t.Errorf("%s %s update %v grade %d handled %v", a.Severity, a.Title, a.Update, a.Grade, a.Acked)
		}
	}
	if a := e.Alerts("", 0, 1<<60); len(a) != 1 || a[0].Acked {
		t.Errorf("not opened again: %+v", a)
	}
	e.Ack("all", true)
	time.Sleep(1500 * time.Millisecond)
	if a := e.Alerts("", 0, 1<<60); !a[0].Acked {
		t.Error("opened again without a reason")
	}
	e.Close()
	e = open(t, dir, nil)
	waitFor(t, "the alert after a restart", func() bool { return len(e.Alerts("", 0, 1<<60)) > 0 })
	if a := e.Alerts("", 0, 1<<60); len(a) != 1 || !a[0].Acked {
		t.Errorf("handled alert forgotten at a restart: %+v", a)
	}
}
