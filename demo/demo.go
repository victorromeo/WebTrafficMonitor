// Package demo writes a believable access log, incidents included, so the
// monitor can be tried without touching a real server. Visitors use the
// reserved 240.0.0.0/4 addresses and attackers the documentation ranges, so
// nobody real appears in it.
package demo

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"webtrafficmonitor/asm"
	"webtrafficmonitor/geo"
)

type visitor struct{ ip, ua string }

type gen struct {
	r        *rand.Rand
	visitors []visitor
	staff    []visitor
	lines    []line
}

type line struct {
	t time.Time
	s string
}

var agents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Safari/605.1.15",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0",
	"Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36",
}

// Countries gives the made-up addresses made-up countries.
func Countries() *geo.DB {
	var b strings.Builder
	for i, c := range []string{"AU", "AU", "AU", "AU", "AU", "AU", "NZ", "NZ", "GB", "US", "US", "SG", "IN", "DE", "CA"} {
		fmt.Fprintf(&b, "%d.0.0.0,%d.255.255.255,%s\n", 240+i, 240+i, c)
	}
	b.WriteString("192.0.2.0,192.0.2.255,NL\n198.51.100.0,198.51.100.255,FR\n203.0.113.0,203.0.113.255,US\n")
	d, err := geo.Read(strings.NewReader(b.String()), "simulated", time.Now())
	if err != nil {
		panic(err) // the text above is fixed
	}
	d.Provider = "demo"
	return d
}

// Whitelisted is an address the demo puts on the whitelist.
const Whitelisted = "198.51.100.10"

// Blacklisted is an address the demo puts on the blacklist.
const Blacklisted = "198.51.100.66"

const googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

var (
	words = []string{"boots", "tent", "rain+jacket", "head+torch", "sleeping+bag", "camp+stove", "map", "water+filter", "gloves", "rope"}
	posts = []string{"packing-light", "winter-camping", "boot-care", "first-overnight-hike", "reading-a-map"}
	refs  = []string{"https://www.google.com/", "https://www.google.com/", "https://duckduckgo.com/", "https://www.reddit.com/r/hiking/", "https://www.bing.com/"}
	names = []string{"maria", "tom", "aisha", "lee", "ingrid", "sam", "noor"}
)

func newGen(seed uint64) *gen {
	g := &gen{r: rand.New(rand.NewPCG(seed, 7))}
	for range 6000 {
		g.visitors = append(g.visitors, visitor{fmt.Sprintf("%d.%d.%d.%d", 240+g.r.IntN(15), g.r.IntN(256), g.r.IntN(256), 1+g.r.IntN(254)), agents[g.r.IntN(len(agents))]})
	}
	for i := range names {
		g.staff = append(g.staff, visitor{fmt.Sprintf("%d.%d.%d.%d", 241+i, 20+i, 7, 10+i), agents[i%len(agents)]})
	}
	return g
}

type req struct {
	user, method, uri, ref, tls string
	status, bytes               int
	sec                         float64
}

func (g *gen) put(t time.Time, v visitor, q req) {
	or := func(s, d string) string {
		if s == "" {
			return d
		}
		return s
	}
	if q.status == 0 {
		q.status = 200
	}
	if q.bytes == 0 {
		q.bytes = 2000 + g.r.IntN(30000)
	}
	if q.sec == 0 {
		q.sec = 0.02 + g.r.ExpFloat64()*0.05
	}
	g.lines = append(g.lines, line{t, fmt.Sprintf("%s - %s [%s] \"%s %s HTTP/1.1\" %d %d \"%s\" \"%s\" %.3f tls=%s\n", v.ip, or(q.user, "-"), t.Format("02/Jan/2006:15:04:05 -0700"),
		or(q.method, "GET"), q.uri, q.status, q.bytes, or(q.ref, "-"), or(v.ua, "-"), q.sec, or(q.tls, "TLSv1.3"))})
}

// visit is one person looking around for a few minutes.
func (g *gen) visit(t time.Time, v visitor, ref string) {
	for p := 1 + g.r.IntN(5); p > 0; p-- {
		q := req{ref: ref}
		switch x := g.r.IntN(100); {
		case x < 30:
			q.uri = "/"
		case x < 52:
			q.uri = fmt.Sprintf("/product?id=%d", 1+int(math.Abs(g.r.NormFloat64())*60))
		case x < 68:
			q.uri = "/search?q=" + words[g.r.IntN(len(words))]
			if g.r.IntN(3) == 0 {
				q.uri += fmt.Sprintf("&page=%d", 2+g.r.IntN(4))
			}
			q.sec = 0.08 + g.r.ExpFloat64()*0.12
		case x < 86:
			q.uri = "/blog/" + posts[g.r.IntN(len(posts))]
		case x < 91:
			q.method, q.uri, q.status = "POST", "/cart", 303
		case x < 94:
			q.uri, q.sec = "/checkout", 0.2+g.r.ExpFloat64()*0.2
		case x < 96:
			q.method, q.uri, q.status = "POST", "/login", 302
		case x < 97:
			q.uri, q.status = "/old-page", 404
		default:
			q.uri = "/about.aspx"
		}
		if g.r.IntN(1500) == 0 {
			q.status = 500
		}
		g.put(t, v, q)
		for _, a := range []string{"/static/site.css", "/static/site.js", "/static/logo.svg"} {
			if g.r.IntN(3) > 0 {
				st := 200
				if g.r.IntN(2) == 0 {
					st = 304
				}
				g.put(t.Add(time.Second), v, req{uri: a, status: st, bytes: 9000})
			}
		}
		ref = "https://shop.example/"
		t = t.Add(time.Duration(5+g.r.IntN(60)) * time.Second)
	}
}

// normal writes one minute of ordinary traffic.
func (g *gen) normal(t time.Time) {
	h := float64(t.Hour()) + float64(t.Minute())/60
	level := 7 + 6*math.Sin((h-9)/24*2*math.Pi)
	if d := t.Weekday(); d == time.Saturday || d == time.Sunday {
		level *= 0.75
	}
	n := int(level + g.r.NormFloat64()*math.Sqrt(level)*0.6)
	for range n {
		ref := ""
		if g.r.IntN(2) == 0 {
			ref = refs[g.r.IntN(len(refs))]
		}
		g.visit(t.Add(time.Duration(g.r.IntN(60))*time.Second), g.visitors[g.r.IntN(len(g.visitors))], ref)
	}
	if t.Minute()%4 == 0 {
		g.put(t.Add(7*time.Second), visitor{"240.66.1.9", googlebot}, req{uri: "/blog/" + posts[g.r.IntN(len(posts))]})
	}
	if t.Hour() >= 7 && t.Hour() < 19 && t.Minute()%5 == 0 {
		i := g.r.IntN(len(g.staff))
		g.put(t.Add(9*time.Second), g.staff[i], req{user: names[i], uri: "/admin/orders"})
		g.put(t.Add(20*time.Second), g.staff[i], req{user: names[i], uri: "/admin/orders?page=2"})
	}
	if g.r.IntN(200) == 0 { // the background noise every site gets
		v := visitor{fmt.Sprintf("192.0.2.%d", 1+g.r.IntN(250)), "Mozilla/5.0 zgrab/0.x"}
		for i, p := range []string{"/.env", "/wp-login.php", "/.git/config"} {
			g.put(t.Add(time.Duration(i)*time.Second), v, req{uri: p, status: 404, bytes: 150})
		}
	}
}

type incident struct {
	ago, dur time.Duration
	// run writes one minute of the incident. It returns false if ordinary
	// traffic should not be written for that minute.
	run func(g *gen, t time.Time, i int) bool
}

func every(g *gen, n int, fn func(i int, at time.Duration)) {
	for i := range n {
		fn(i, time.Duration(i)*time.Minute/time.Duration(n))
	}
}

var incidents = []incident{
	{70 * time.Hour, 6 * time.Minute, func(g *gen, t time.Time, _ int) bool { // scanner
		v := visitor{"203.0.113.77", "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:Port Check)"}
		every(g, 80, func(i int, at time.Duration) {
			g.put(t.Add(at), v, req{uri: fmt.Sprintf("/%s%d.php", []string{"admin", "test", "backup", "old"}[i%4], g.r.IntN(900)), status: 404, bytes: 150})
		})
		return true
	}},
	{44 * time.Hour, 3 * time.Minute, func(g *gen, t time.Time, m int) bool { // attacks meant for other kinds of site
		v := visitor{"203.0.113.118", agents[0]}
		for i, p := range []string{"/index.php", "/wp-admin/setup.php", "/blog/wp-includes/a.php", "/login.jsp", "/struts/start.action", "/cgi-bin/status.cgi", "/user.php"} {
			g.put(t.Add(time.Duration(i*8)*time.Second), v, req{uri: p, status: 404, bytes: 150})
		}
		return true
	}},
	{50 * time.Hour, 9 * time.Minute, func(g *gen, t time.Time, m int) bool { // SQL injection
		v := visitor{"203.0.113.45", agents[0]}
		every(g, 25, func(i int, at time.Duration) {
			g.put(t.Add(at), v, req{uri: fmt.Sprintf("/product?id=%d%%27%%20UNION%%20SELECT%%20%d,user,3--", i, m), status: []int{200, 500, 200, 403}[i%4], bytes: 3000 + i*17})
		})
		return true
	}},
	{31 * time.Hour, 12 * time.Minute, func(g *gen, t time.Time, _ int) bool { // failing checkout
		every(g, 14, func(i int, at time.Duration) {
			g.put(t.Add(at), g.visitors[g.r.IntN(6000)], req{uri: "/checkout", status: 502, bytes: 300, sec: 4 + g.r.Float64()*3})
		})
		return true
	}},
	{26 * time.Hour, 25 * time.Minute, func(g *gen, t time.Time, _ int) bool { // a post goes viral
		for range 110 {
			g.put(t.Add(time.Duration(g.r.IntN(60))*time.Second), g.visitors[g.r.IntN(6000)], req{uri: "/blog/winter-camping", ref: "https://news.example/item?id=1"})
		}
		return true
	}},
	{20 * time.Hour, 25 * time.Minute, func(g *gen, t time.Time, _ int) bool { // password guessing
		v := visitor{"198.51.100.23", "python-requests/2.32"}
		every(g, 18, func(_ int, at time.Duration) {
			g.put(t.Add(at), v, req{method: "POST", uri: "/login", status: 401, bytes: 420})
		})
		return true
	}},
	{14 * time.Hour, 20 * time.Minute, func(g *gen, t time.Time, m int) bool { // one range, each address slow
		every(g, 12, func(i int, at time.Duration) {
			g.put(t.Add(at), visitor{fmt.Sprintf("192.0.2.%d", 100+(m*12+i)%30), agents[i%4]}, req{method: "POST", uri: "/login", status: 401, bytes: 420})
		})
		return true
	}},
	{10 * time.Hour, 6 * time.Minute, func(g *gen, t time.Time, m int) bool { // odd queries no signature knows
		v := visitor{"203.0.113.140", agents[3]}
		odd := []string{"/product?id=all", "/product?id=7&debug=true", "/search?q=tent&template=admin", "/product?id={{7*7}}", "/search?q=map&page=last", "/product?id[]=1&id[]=2"}
		every(g, 6, func(i int, at time.Duration) { g.put(t.Add(at), v, req{uri: odd[i], status: 200}) })
		return true
	}},
	{8 * time.Hour, 4 * time.Minute, func(g *gen, t time.Time, _ int) bool { // method sweep
		v := visitor{"203.0.113.201", "curl/8.11"}
		for i, m := range []string{"PUT", "DELETE", "TRACE", "PROPFIND", "PATCH"} {
			g.put(t.Add(time.Duration(i*9)*time.Second), v, req{method: m, uri: "/product", status: 405, bytes: 160})
		}
		return true
	}},
	{7 * time.Hour, 3 * time.Minute, func(g *gen, t time.Time, m int) bool { // sign-in lost on an admin page
		g.put(t.Add(5*time.Second), visitor{"198.51.100.88", agents[1]}, req{uri: "/admin/orders"})
		return true
	}},
	{12 * time.Hour, 4 * time.Minute, func(g *gen, t time.Time, m int) bool { // known from the demo's blacklist
		g.put(t.Add(14*time.Second), visitor{Blacklisted, agents[1]}, req{uri: []string{"/", "/search?q=map", "/product?id=12", "/blog/boot-care"}[m]})
		return true
	}},
	{9 * time.Hour, 5 * time.Minute, func(g *gen, t time.Time, m int) bool { // the owner's own scanner, whitelisted
		every(g, 30, func(i int, at time.Duration) {
			g.put(t.Add(at), visitor{Whitelisted, "Mozilla/5.0 (compatible; own-security-scan)"}, req{uri: []string{"/.env", "/product?id=1%27%20OR%201=1--", "/backup.zip", "/login.jsp", "/../../etc/passwd"}[i%5], status: 404, bytes: 150})
		})
		return true
	}},
	{6 * time.Hour, 10 * time.Minute, func(g *gen, t time.Time, m int) bool { // two unrelated addresses, one actor
		for i := range 2 {
			u := fmt.Sprintf("/product?id=%d", 5000+m*7+i*31)
			at := t.Add(time.Duration(4+i*28) * time.Second)
			g.put(at, visitor{"198.51.100.140", agents[0]}, req{uri: u})
			g.put(at.Add(11*time.Second), visitor{"203.0.113.9", agents[3]}, req{uri: u})
		}
		return true
	}},
	{5 * time.Hour, 2 * time.Minute, func(g *gen, t time.Time, _ int) bool { // outdated encryption
		for i := range 4 {
			g.put(t.Add(time.Duration(i*12)*time.Second), visitor{"198.51.100.61", "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"}, req{uri: "/", tls: "TLSv1"})
		}
		return true
	}},
	{3 * time.Hour, 8 * time.Minute, func(*gen, time.Time, int) bool { return false }}, // outage
	{95 * time.Minute, 6 * time.Minute, func(g *gen, t time.Time, _ int) bool { // large downloads
		every(g, 10, func(_ int, at time.Duration) {
			g.put(t.Add(at), visitor{"198.51.100.200", "Wget/1.24"}, req{uri: "/media/catalogue.zip", bytes: 48_000_000, sec: 6})
		})
		return true
	}},
}

func flood(g *gen, t time.Time) {
	every(g, 1500, func(_ int, at time.Duration) {
		g.put(t.Add(at), visitor{"203.0.113.250", "Go-http-client/2.0"}, req{uri: "/search?q=tent", status: 200, sec: 0.5 + g.r.Float64()})
	})
}

func (g *gen) write(w io.Writer, before time.Time) error {
	sort.SliceStable(g.lines, func(i, j int) bool { return g.lines[i].t.Before(g.lines[j].t) })
	n := sort.Search(len(g.lines), func(i int) bool { return !g.lines[i].t.Before(before) })
	for _, l := range g.lines[:n] {
		if _, err := io.WriteString(w, l.s); err != nil {
			return err
		}
	}
	g.lines = append(g.lines[:0], g.lines[n:]...)
	return nil
}

func (g *gen) history(w io.Writer, days int, now time.Time) error {
	bw := bufio.NewWriterSize(w, 1<<20)
	for t := now.AddDate(0, 0, -days).Truncate(time.Minute); t.Before(now); t = t.Add(time.Minute) {
		quiet := false
		for _, x := range incidents {
			start := now.Add(-x.ago).Truncate(time.Minute)
			if i := t.Sub(start); i >= 0 && i < x.dur {
				quiet = !x.run(g, t, int(i/time.Minute)) || quiet
			}
		}
		if quiet { // nothing at all reaches the log
			g.lines = g.lines[:0]
			continue
		}
		g.normal(t)
		if err := g.write(bw, t.Add(time.Minute)); err != nil {
			return err
		}
	}
	if err := g.write(bw, now); err != nil {
		return err
	}
	return bw.Flush()
}

// History writes days of traffic that ends at now.
func History(w io.Writer, days int, now time.Time) error { return newGen(42).history(w, days, now) }

// Run writes a log with some history, calls ready, then keeps adding live
// traffic until ctx ends. Every five minutes a client floods the site.
func Run(ctx context.Context, path string, days int, ready func()) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	g := newGen(42)
	start := time.Now()
	if err := g.history(f, days, start); err != nil {
		return err
	}
	ready()
	next := start.Truncate(time.Minute).Add(time.Minute)
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for n := 1; ; {
		select {
		case <-ctx.Done():
			return nil
		case now := <-tick.C:
			if now.Add(10 * time.Second).After(next) {
				g.normal(next)
				if n%5 == 2 {
					flood(g, next)
				}
				n++
				next = next.Add(time.Minute)
			}
			if err := g.write(f, now); err != nil {
				return err
			}
		}
	}
}

// signed is a translation file of System.Text.Json by the .NET Foundation
// (MIT licence). It holds no code.
//
//go:embed signed.dll
var signed []byte

// unsigned returns the file without either of its signatures, and altered
// with a changed byte.
func variants() (unsigned, altered string) {
	at := int(binary.LittleEndian.Uint32(signed[60:])) + 24 + 96 + 32
	if binary.LittleEndian.Uint16(signed[at-128:]) == 0x20b {
		at += 16
	}
	b := bytes.Clone(signed)
	table := binary.LittleEndian.Uint32(b[at:])
	b[table-600] ^= 1
	altered = string(b)
	b = bytes.Clone(signed[:table])
	copy(b[at:], make([]byte, 8))
	if f, err := asm.StrongNameAt(b); err == nil {
		clear(b[f.At : f.At+f.Len])
	}
	return string(b), altered
}

// Configs writes a few configuration files and changes some of them a little
// later, as an intruder or a colleague might.
func Configs(ctx context.Context, dir string) error {
	put := func(name, text string) error {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		return os.WriteFile(p, []byte(text), 0o600)
	}
	nginx := "server {\n    listen 443 ssl;\n    server_name shop.example;\n    location / { proxy_pass http://127.0.0.1:5000; }\n}\n"
	unsigned, altered := variants()
	for n, t := range map[string]string{"site/bin/System.Text.Json.resources.dll": string(signed), "site/bin/Shop.Web.dll": unsigned,
		"nginx/nginx.conf": "worker_processes auto;\n", "nginx/sites-enabled/shop": nginx,
		"site/web.config": "<configuration/>\n", "site/appsettings.json": "{\"Logging\": \"Warning\"}\n"} {
		if err := put(n, t); err != nil {
			return err
		}
	}
	go func() {
		for i, step := range []func(){
			func() { put("nginx/sites-enabled/shop", strings.Replace(nginx, "5000", "5001", 1)) },
			func() {
				put("site/appsettings.json", "{\"Logging\": \"None\"}\n")
				put("site/sub/web.config", "<configuration/>\n")
				put("site/bin/System.Text.Json.resources.dll", altered)
			},
		} {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(40+80*i) * time.Second):
				step()
			}
		}
	}()
	return nil
}
