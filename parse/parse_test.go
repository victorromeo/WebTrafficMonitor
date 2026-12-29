package parse

import (
	"strings"
	"testing"
	"time"
)

func one(t *testing.T, o Options, lines ...string) Record {
	t.Helper()
	p, err := Detect(lines, o)
	if err != nil || p == nil {
		t.Fatalf("no parser for %q: %v", lines, err)
	}
	var r Record
	if !p.Parse(lines[len(lines)-1], &r) {
		t.Fatalf("%s could not parse %q", p.Name(), lines[len(lines)-1])
	}
	Classify(&r)
	return r
}

func TestFormats(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC).UnixMilli()
	cases := []struct {
		name   string
		o      Options
		lines  []string
		ip     string
		path   string
		status int
		bytes  int64
		lat    int64
		host   string
	}{
		{"common", Options{}, []string{`10.0.0.1 - bob smith [04/Mar/2026:05:06:07 +0000] "GET /a?b=1 HTTP/1.1" 200 12`}, "10.0.0.1", "/a", 200, 12, -1, ""},
		{"combined offset", Options{}, []string{`2001:db8::1 - - [04/Mar/2026:16:06:07 +1100] "GET /a HTTP/2.0" 304 - "-" "Mozilla \"x\" y"`}, "2001:db8::1", "/a", 304, 0, -1, ""},
		{"nginx main + request time", Options{}, []string{`10.0.0.1 - - [04/Mar/2026:05:06:07 +0000] "GET /a HTTP/1.1" 200 12 "-" "Mozilla" "8.8.8.8, 10.1.1.1" 0.250`}, "10.0.0.1", "/a", 200, 12, 250000, ""},
		{"forwarded", Options{Forwarded: true}, []string{`10.0.0.1 - - [04/Mar/2026:05:06:07 +0000] "GET /a HTTP/1.1" 200 12 "-" "Mozilla" "8.8.8.8, 10.1.1.1"`}, "8.8.8.8", "/a", 200, 12, -1, ""},
		{"vhost", Options{}, []string{`www.example.com:443 10.0.0.1 - - [04/Mar/2026:05:06:07 +0000] "GET /a HTTP/1.1" 200 12 "-" "Mozilla"`}, "10.0.0.1", "/a", 200, 12, -1, "www.example.com"},
		{"traefik", Options{}, []string{`10.0.0.1 - - [04/Mar/2026:05:06:07 +0000] "GET /a HTTP/1.1" 200 12 "-" "Mozilla" 7 "web@docker" "http://172.17.0.2:80" 34ms`}, "10.0.0.1", "/a", 200, 12, 34000, ""},
		{"traefik json", Options{}, []string{`{"ClientHost":"10.0.0.1","DownstreamContentSize":12,"DownstreamStatus":200,"Duration":34000000,"RequestHost":"x.com","RequestMethod":"GET","RequestPath":"/a?q=1","time":"2026-03-04T05:06:07Z"}`}, "10.0.0.1", "/a", 200, 12, 34000, "x.com"},
		{"caddy", Options{}, []string{`{"level":"info","ts":1772600767,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"10.0.0.1","remote_port":"1","client_ip":"10.0.0.1","proto":"HTTP/2.0","method":"GET","host":"x.com","uri":"/a?b","headers":{"User-Agent":["Mozilla"]}},"duration":0.034,"size":12,"status":200}`}, "10.0.0.1", "/a", 200, 12, 34000, "x.com"},
		{"nginx json", Options{}, []string{`{"time_iso8601":"2026-03-04T05:06:07+00:00","remote_addr":"10.0.0.1","request":"GET /a HTTP/1.1","status":"200","body_bytes_sent":"12","request_time":"0.034"}`}, "10.0.0.1", "/a", 200, 12, 34000, ""},
		{"iis", Options{}, []string{"#Software: Microsoft Internet Information Services 10.0", "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken", `2026-03-04 05:06:07 10.9.9.9 GET /a b=1 443 - 10.0.0.1 Mozilla/5.0+(X) - 200 0 0 34`}, "10.0.0.1", "/a", 200, 0, 34000, ""},
		{"haproxy", Options{}, []string{`Mar  4 05:06:07 lb haproxy[14389]: 10.0.0.1:33317 [04/Mar/2026:05:06:07.000] http-in static/srv1 10/0/30/69/34 200 12 - - ---- 1/1/1/1/0 0/0 {1wt.eu} {} "GET /a HTTP/1.1"`}, "10.0.0.1", "/a", 200, 12, 34000, ""},
		{"custom nginx", Options{Format: `$host $remote_addr [$time_local] "$request" $status $body_bytes_sent $request_time "$http_user_agent"`}, []string{`x.com 10.0.0.1 [04/Mar/2026:05:06:07 +0000] "GET /a HTTP/1.1" 200 12 0.034 "Mozilla"`}, "10.0.0.1", "/a", 200, 12, 34000, "x.com"},
		{"custom apache", Options{Format: `%h %l %u %t \"%r\" %>s %b %D`}, []string{`10.0.0.1 - - [04/Mar/2026:05:06:07 +0000] "GET /a HTTP/1.1" 200 12 34000`}, "10.0.0.1", "/a", 200, 12, 34000, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := one(t, c.o, c.lines...)
			want := at
			if c.name == "haproxy" { // no zone in the format: local time
				want = time.Date(2026, 3, 4, 5, 6, 7, 0, time.Local).UnixMilli()
			}
			if r.Time != want || r.IP != c.ip || r.Path != c.path || r.Status != c.status || r.Bytes != c.bytes || r.LatencyUS != c.lat || r.Host != c.host {
				t.Errorf("got %+v", r)
			}
		})
	}
}

func TestCompileRejects(t *testing.T) {
	for _, f := range []string{"$remote_addr $status", "%h %t", "$remote_addr$status [$time_local]", "nonsense"} {
		if _, err := Compile(f, nil); err == nil {
			t.Errorf("%q should be rejected", f)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		uri, ua string
		want    Threat
	}{
		{"/search?q=1%27%20UNION%20SELECT%201", "Mozilla/5.0 Chrome/1", SQLi},
		{"/search?q=%2527%2520or%25201=1", "Mozilla/5.0 Chrome/1", SQLi},
		{"/p?x=%3Cscript%3Ealert(1)", "Mozilla/5.0 Chrome/1", XSS},
		{"/static/..%2f..%2fetc/passwd", "Mozilla/5.0 Chrome/1", Traversal},
		{"/.env", "Mozilla/5.0 Chrome/1", Probe},
		{"/", "sqlmap/1.7", Tool},
		{"/x?a=${jndi:ldap://e/a}", "Mozilla/5.0 Chrome/1", RCE},
		{"/blog/select-a-union-rep?utm_source=a&utm_medium=b", "Mozilla/5.0 Chrome/1", 0},
		{"/products/scripts.js?v=1.2", "Mozilla/5.0 Chrome/1", 0},
		{"/files/report..final.pdf", "Mozilla/5.0 Chrome/1", 0},
	}
	for _, c := range cases {
		r := Record{Method: "GET", UA: c.ua, Status: 200}
		splitURI(&r, c.uri)
		Classify(&r)
		if r.Threat&Attack != c.want {
			t.Errorf("%s: got %b want %b", c.uri, r.Threat&Attack, c.want)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(`10.0.0.1 - - [04/Mar/2026:05:06:07 +0000] "GET /a HTTP/1.1" 200 12 "-" "Mozilla"`)
	f.Add(`{"request":{"method":"GET"},"ts":1}`)
	f.Add(`a haproxy[1]: 1.1.1.1:1 [04/Mar/2026:05:06:07.000] a b/c 1/1/1/1/1 200 1 - - ---- 1/1/1/1/0 0/0 "GET / HTTP/1.1"`)
	cu, _ := Compile(`$remote_addr [$time_local] "$request" $status`, Options{Forwarded: true}.proxies())
	w := NewW3C("#Fields: date time c-ip sc-status cs-uri-stem")
	f.Fuzz(func(t *testing.T, s string) {
		if strings.Contains(s, "\n") {
			return
		}
		for _, p := range []Parser{clf{}, clf{vhost: true, proxies: Options{Forwarded: true}.proxies()}, clf{traefik: true}, jsonLog{Options{Forwarded: true}.proxies()}, haproxy{}, cu, w} {
			var r Record
			if p.Parse(s, &r) {
				Classify(&r)
				Agent(r.UA)
			}
		}
	})
}
