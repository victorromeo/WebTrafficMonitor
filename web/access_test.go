package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"webtrafficmonitor/parse"

	"webtrafficmonitor/engine"
)

type visit struct {
	method, path, addr, pw, body string
	cookies                      []*http.Cookie
}

func (v visit) to(h http.Handler) *httptest.ResponseRecorder {
	if v.method == "" {
		v.method = "GET"
	}
	if v.path == "" {
		v.path = "/api/state"
	}
	r := httptest.NewRequest(v.method, "http://localhost:8686"+v.path, strings.NewReader(v.body))
	r.Header.Set("X-WTM", "1")
	if v.addr != "" {
		r.RemoteAddr = v.addr + ":5000"
	}
	if v.pw != "" {
		r.SetBasicAuth("me", v.pw)
	}
	for _, c := range v.cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func opened(t *testing.T) *engine.Engine {
	t.Helper()
	e, err := engine.Open(t.TempDir(), nil, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}

func TestAccessKey(t *testing.T) {
	h := Handler(opened(t), Options{Key: "the-long-key", Once: "one-time", Secret: "s"})
	if c := (visit{}).to(h).Code; c != 401 {
		t.Fatal("open to every user of the computer:", c)
	}
	for _, k := range []string{"wrong", ""} {
		if c := (visit{path: "/?key=" + k}).to(h).Code; c != 401 {
			t.Fatalf("key %q: %d", k, c)
		}
	}
	w := visit{path: "/?key=the-long-key"}.to(h)
	if w.Code != 303 || w.Header().Get("Location") != "/" || len(w.Result().Cookies()) != 1 {
		t.Fatal(w.Code, w.Header())
	}
	ck := w.Result().Cookies()
	if c := ck[0]; !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Error(c)
	}
	if c := (visit{cookies: ck}).to(h).Code; c != 200 {
		t.Fatal("cookie:", c)
	}
	// It lasts over a restart, but not when the key is replaced.
	if c := (visit{cookies: ck}).to(Handler(opened(t), Options{Key: "the-long-key", Secret: "s"})).Code; c != 200 {
		t.Error("after a restart:", c)
	}
	if c := (visit{cookies: ck}).to(Handler(opened(t), Options{Key: "another-key", Secret: "x"})).Code; c != 401 {
		t.Error("with another key:", c)
	}
	forged := *ck[0]
	forged.Value = strings.Replace(forged.Value, "2.", "1.", 1)
	if c := (visit{cookies: []*http.Cookie{&forged}}).to(h).Code; c != 401 {
		t.Error("forged cookie:", c)
	}
	if c := (visit{path: "/?key=one-time"}).to(h).Code; c != 303 {
		t.Error("first use:", c)
	}
	if c := (visit{path: "/?key=one-time"}).to(h).Code; c != 401 {
		t.Error("second use:", c)
	}
	if c := (visit{pw: "the-long-key"}).to(h).Code; c != 200 {
		t.Error("typed in:", c)
	}

	dir := t.TempDir()
	a, err := AccessKey(dir)
	b, err2 := AccessKey(dir)
	if err != nil || err2 != nil || a != b || len(a) < 40 {
		t.Fatal(a, b, err, err2)
	}
	if fi, _ := os.Stat(filepath.Join(dir, KeyName)); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Error(fi.Mode())
	}
}

func TestGuessing(t *testing.T) {
	e := opened(t)
	h := Handler(e, Options{Password: "correct horse battery"})
	for i := range 5 {
		if c := (visit{addr: "203.0.113.1", pw: "wrong"}).to(h).Code; c != 401 {
			t.Fatal(i, c)
		}
	}
	w := visit{addr: "203.0.113.1", pw: "correct horse battery"}.to(h)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Error("not slowed down:", w.Code)
	}
	ok := visit{addr: "203.0.113.2", pw: "correct horse battery"}.to(h)
	if ok.Code != 200 {
		t.Error("another address:", ok.Code)
	}
	if c := (visit{addr: "203.0.113.1", cookies: ok.Result().Cookies()}).to(h).Code; c != 200 {
		t.Error("someone who signed in before was locked out:", c)
	}
	// Addresses of one IPv6 network count together, and so do all addresses.
	for i := range 6 {
		visit{addr: "[2001:db8:1:2::" + string(rune('1'+i)) + "]", pw: "wrong"}.to(h)
	}
	if c := (visit{addr: "[2001:db8:1:2::99]", pw: "wrong"}).to(h).Code; c != 429 {
		t.Error("IPv6 network:", c)
	}
	for i := range 90 {
		visit{addr: "198.51.100." + string(rune('0'+i/10)) + string(rune('0'+i%10)), pw: "wrong"}.to(h)
	}
	// Then someone new has to wait for the answer, but is not locked out.
	at := time.Now()
	if c := (visit{addr: "203.0.113.2", pw: "correct horse battery"}).to(h).Code; c != 200 || time.Since(at) > time.Second {
		t.Error("someone who signed in before:", c, time.Since(at))
	}
	if c := (visit{addr: "192.0.2.1", pw: "correct horse battery"}).to(h).Code; c != 200 || time.Since(at) < 2*time.Second {
		t.Error("someone new, among many guesses:", c, time.Since(at))
	}
	var wg sync.WaitGroup
	var refused atomic.Int32
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if (visit{addr: fmt.Sprintf("192.0.3.%d", i), pw: "wrong"}).to(h).Code == 429 {
				refused.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := refused.Load(); n < 25 {
		t.Error("guesses at the same time that were refused:", n)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if l := e.ConfigAlerts(0, 1<<62); len(l) == 1 && strings.Contains(l[0].Title, "failed sign-ins") {
			break
		} else if time.Now().After(end) {
			t.Fatalf("nobody was told: %+v", l)
		}
	}

	l := limiter{now: func() time.Time { return time.Unix(1e9, 0) }}
	for range 40 {
		l.fail("x")
	}
	if w := l.wait("x"); w != 15*time.Minute {
		t.Error("longest wait:", w)
	}
}

// Behind a proxy that was named, visitors are told apart and the cookie only
// travels encrypted. Nobody else can say who they are.
func TestDashboardBehindProxy(t *testing.T) {
	nets, _ := parse.ParseProxies("10.0.0.2")
	h := Handler(opened(t), Options{Password: "correct horse battery", Proxies: parse.NewProxies(nets)})
	try := func(remote, claim, pw string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://mon.example/api/state", nil)
		r.RemoteAddr = remote + ":1234"
		r.Header.Set("X-Forwarded-For", claim)
		r.Header.Set("X-Forwarded-Proto", "https")
		r.SetBasicAuth("u", pw)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for range 6 {
		try("10.0.0.2", "192.0.2.99, 203.0.113.1", "wrong")
	}
	if c := try("10.0.0.2", "203.0.113.1", "correct horse battery").Code; c != 429 {
		t.Error("the one who guessed:", c)
	}
	w := try("10.0.0.2", "203.0.113.2", "correct horse battery")
	if w.Code != 200 || !w.Result().Cookies()[0].Secure {
		t.Error("another visitor:", w.Code, w.Header())
	}
	for i := range 6 {
		try("198.51.100.7", fmt.Sprintf("192.0.2.%d", i), "wrong")
	}
	if c := try("198.51.100.7", "192.0.2.50", "correct horse battery").Code; c != 429 {
		t.Error("made-up addresses:", c)
	}
	if w := try("198.51.100.8", "", "correct horse battery"); w.Result().Cookies()[0].Secure {
		t.Error("believed a stranger about encryption")
	}
}

func TestViewer(t *testing.T) {
	h := Handler(opened(t), Options{Password: "correct horse battery", Viewer: "only looking around"})
	w := visit{pw: "only looking around"}.to(h)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"viewing":true`) {
		t.Fatal(w.Code, w.Body)
	}
	for _, p := range []string{"/api/ack", "/api/settings", "/api/sources", "/api/import", "/api/lists", "/api/configs", "/api/silence", "/api/countries", "/api/advice", "/api/lists/file"} {
		if c := (visit{method: "POST", path: p, body: "{}", cookies: w.Result().Cookies()}).to(h).Code; c != 403 {
			t.Errorf("%s: %d", p, c)
		}
	}
	if w := (visit{pw: "correct horse battery"}).to(h); !strings.Contains(w.Body.String(), `"viewing":false`) {
		t.Error("owner:", w.Body)
	}
}

func TestFolders(t *testing.T) {
	top := t.TempDir()
	logs, other := filepath.Join(top, "logs"), filepath.Join(top, "other")
	for _, d := range []string{logs, other, filepath.Join(top, "logs2")} {
		os.MkdirAll(d, 0o700)
	}
	noLinks := os.Symlink(other, filepath.Join(logs, "away")) != nil // on Windows it needs a permission
	s := &server{o: Options{Folders: []string{logs}}}
	for p, want := range map[string]bool{
		logs + "/a.log": true, logs + "/*.log": true, logs + "/sub/a.log": true, logs: true,
		other + "/a.log": false, logs + "2/a.log": false, logs + "/../other/a.log": false, logs + "*/a.log": false, logs + "/*/../../other/a": false, "/etc/shadow": false, logs + "/away/a.log": noLinks,
	} {
		if got := s.allowed(filepath.FromSlash(p)) == nil; got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
	if (&server{}).allowed("/etc/passwd") != nil {
		t.Error("limited on one's own computer")
	}
}
