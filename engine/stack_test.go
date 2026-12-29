package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

type hit struct {
	path          string
	status, bytes int
}

// site writes 3000 ordinary requests by 100 visitors, then a scanner's.
func site(pages []hit, scan []hit) string { return siteOver(10*time.Second, pages, scan) }

func siteOver(step time.Duration, pages []hit, scan []hit) string {
	var b strings.Builder
	t0 := time.Now().Add(-3600 * step).Truncate(time.Minute)
	put := func(at time.Time, ip string, h hit) {
		size := fmt.Sprint(h.bytes)
		if h.bytes < 0 {
			size = "-"
		}
		fmt.Fprintf(&b, "%s - - [%s] \"GET %s HTTP/1.1\" %d %s \"-\" \"Mozilla/5.0 Chrome/143.0\"\n", ip, at.Format("02/Jan/2006:15:04:05 -0700"), h.path, h.status, size)
	}
	for i := range 3000 {
		put(t0.Add(time.Duration(i)*step), fmt.Sprintf("240.1.%d.7", i%100), pages[i%len(pages)])
	}
	for i, h := range scan {
		put(t0.Add(3240*step+time.Duration(i)*5*time.Second), "203.0.113.5", h)
	}
	return b.String()
}

func TestTechnologyMismatch(t *testing.T) {
	scan := func(status, bytes int, paths ...string) (l []hit) {
		for _, p := range paths {
			l = append(l, hit{p, status, bytes})
		}
		return
	}
	php := []string{"/index.php", "/a.php", "/b.php", "/user/c.php", "/index.php/news", "/old.php5", "/x.phtml", "/wp-includes/z.php", "/wp-content/q.php"}
	net := []string{"/default.aspx", "/a.aspx", "/b.ashx", "/trace2.axd", "/x.asmx", "/y.asp", "/z.aspx", "/q.aspx", "/r.svc"}
	cases := []struct {
		name  string
		pages []hit
		scan  []hit
		uses  string
		want  int // requests marked
	}{
		{"php on asp.net", []hit{{"/", 200, 900}, {"/shop.aspx", 200, 5000}, {"/logo.png", 200, 70}}, scan(404, 100, php...), "ASP.NET or classic ASP", 9},
		{"php on asp.net, sizes not logged", []hit{{"/", 200, -1}, {"/shop.aspx", 200, -1}}, scan(404, -1, php...), "ASP.NET or classic ASP", 9},
		{"asp.net on php", []hit{{"/", 200, 900}, {"/shop.php", 200, 5000}}, scan(404, 100, net...), "PHP", 9},
		{"own technology", []hit{{"/", 200, 900}, {"/shop.php", 200, 5000}}, scan(404, 100, "/a.php", "/b.php"), "PHP", 0},
		{"wordpress proves php", []hit{{"/", 200, 900}, {"/wp-content/themes/a.css", 200, 5000}}, scan(404, 100, "/a.php", "/b.php"), "WordPress, PHP", 0},
		{"wordpress on plain php", []hit{{"/", 200, 900}, {"/shop.php", 200, 5000}}, scan(404, 100, "/wp-login.php", "/a.php"), "PHP", 1},
		{"plain pages only", []hit{{"/", 200, 900}, {"/about", 200, 500}}, scan(404, 100, "/a.php", "/b.jsp", "/cgi-bin/x", "/c"), "", 3},
		{"browser application answers everything", []hit{{"/", 200, 900}, {"/app.js", 200, 80000}, {"/m.php", 200, 900}}, scan(200, 900, "/a.php", "/b.jsp"), "", 2},
		{"old site redirects", []hit{{"/", 200, 900}, {"/old.php", 301, 100}}, scan(301, 100, "/a.php"), "", 0},
	}
	for _, c := range cases {
		e := imported(t, site(c.pages, c.scan))
		if got := strings.Join(e.State().Sources[0].Uses, ", "); got != c.uses {
			t.Errorf("%s: uses %q, want %q", c.name, got, c.uses)
		}
		f, err := e.Search(Filter{Threat: "technology", IP: "203.0.113.5", To: time.Now().UnixMilli()})
		if err != nil || int(f.Matched) != c.want {
			t.Errorf("%s: %d marked, want %d (%v)", c.name, f.Matched, c.want, err)
		}
		if c.want == 9 {
			ok := false
			for _, a := range alerts(e) {
				ok = ok || a.Client == "203.0.113.5" && a.signals == nil && strings.Contains(a.Title+strings.Join(a.Evidence, " "), "this site does not use")
			}
			if !ok {
				t.Errorf("%s: no alert: %+v", c.name, alerts(e))
			}
			if ok != (c.name != "") && !ok {
				t.Logf("%s: no recommendation below 10 requests", c.name)
			}
		}
	}
}

// A file on the sensitive list that every visitor loads is part of the site,
// but a leaked secret stays an attack however many fetch it.
func TestHabitualFiles(t *testing.T) {
	e := imported(t, siteOver(2*time.Minute, []hit{{"/", 200, 900}, {"/jenkins/job", 200, 5000}, {"/.env", 200, 300}}, []hit{{"/jenkins/job", 200, 5000}, {"/.env", 200, 300}}))
	f, _ := e.Search(Filter{Threat: "probe", IP: "203.0.113.5", To: time.Now().UnixMilli()})
	if f.Matched != 1 || f.Requests[0].URI != "/.env" {
		t.Fatalf("%+v", f.Requests)
	}
	if !slices.ContainsFunc(alerts(e), func(a Alert) bool { return a.Kind == "habit" && a.Path == "/jenkins/job" }) {
		t.Error("nobody was told that /jenkins/job counts as ordinary now")
	}
	// One afternoon is not enough, and one network never is.
	e = imported(t, site([]hit{{"/", 200, 900}, {"/jenkins/job", 200, 5000}}, []hit{{"/jenkins/job", 200, 5000}}))
	if f, _ := e.Search(Filter{Threat: "probe", IP: "203.0.113.5", To: time.Now().UnixMilli()}); f.Matched != 1 {
		t.Error("learned within hours")
	}
}
