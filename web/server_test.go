package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"webtrafficmonitor/engine"
)

func TestGuard(t *testing.T) {
	e, err := engine.Open(t.TempDir(), nil, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	open, locked := Handler(e, Options{}), Handler(e, Options{Password: "correct horse"})
	cases := []struct {
		name         string
		h            http.Handler
		method, host string
		head         map[string]string
		want         int
	}{
		{"local", open, "GET", "127.0.0.1:8686", nil, 200},
		{"local v6", open, "GET", "[::1]:8686", nil, 200},
		{"rebinding", open, "GET", "evil.example", nil, 403},
		{"cross-site post", open, "POST", "localhost:8686", nil, 403},
		{"own post", open, "POST", "localhost:8686", map[string]string{"X-WTM": "1"}, 200},
		{"no password", locked, "GET", "monitor.lan", nil, 401},
		{"wrong password", locked, "GET", "monitor.lan", map[string]string{"Authorization": "Basic dTp4"}, 401},
		{"password", locked, "GET", "monitor.lan", map[string]string{"Authorization": "Basic dTpjb3JyZWN0IGhvcnNl"}, 200},
	}
	for _, c := range cases {
		path := "/api/state"
		if c.method == "POST" {
			path = "/api/ack"
		}
		r := httptest.NewRequest(c.method, path, strings.NewReader(`{"id":"x","on":true}`))
		r.Host = c.host
		for k, v := range c.head {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		c.h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
	}
}

// The page must work without any other host.
func TestNoExternalAssets(t *testing.T) {
	for _, n := range []string{"index.html", "app.css", "app.js"} {
		b, err := assets.ReadFile("ui/" + n)
		if err != nil {
			t.Fatal(err)
		}
		s := strings.ReplaceAll(string(b), "http://www.w3.org/2000/svg", "")
		if strings.Contains(s, "http://") || strings.Contains(s, "https://") || strings.Contains(s, "innerHTML") {
			t.Errorf("%s refers to another host or uses innerHTML", n)
		}
	}
}

func TestImportAndCSV(t *testing.T) {
	e, err := engine.Open(t.TempDir(), nil, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	srv := httptest.NewServer(Handler(e, Options{}))
	defer srv.Close()
	post := func(body string) (int, string) {
		r, _ := http.NewRequest("POST", srv.URL+"/api/import?source=S&file=a.log", strings.NewReader(body))
		r.Header.Set("X-WTM", "1")
		x, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Body.Close()
		b, _ := io.ReadAll(x.Body)
		return x.StatusCode, string(b)
	}
	if c, b := post("this is\nnot a log\n"); c != 400 || !strings.Contains(b, "not recognised") {
		t.Fatalf("%d %s", c, b)
	}
	line := `240.0.0.1 - - [` + time.Now().Add(-time.Hour).Format("02/Jan/2006:15:04:05 -0700") + `] "GET /x HTTP/1.1" 200 5 "-" "=cmd()"` + "\n"
	if c, b := post(line); c != 200 || !strings.Contains(b, `"added":1`) {
		t.Fatalf("%d %s", c, b)
	}
	x, err := http.Get(srv.URL + "/api/requests?format=csv")
	if err != nil {
		t.Fatal(err)
	}
	defer x.Body.Close()
	b, _ := io.ReadAll(x.Body)
	if !strings.Contains(string(b), ",'=cmd(),") {
		t.Fatalf("formula was not defused: %s", b)
	}
}

func TestLists(t *testing.T) {
	e, err := engine.Open(t.TempDir(), nil, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	h := Handler(e, Options{})
	send := func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
		r.Header.Set("X-WTM", "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, c := range []struct {
		body string
		want int
	}{
		{`{"list":"white","action":"add","entry":"10.0.0.5 # scanner"}`, 200},
		{`{"list":"black","action":"add","entry":"203.0.113.0/24"}`, 200},
		{`{"list":"black","action":"add","entry":"10.0.0.5"}`, 400},
		{`{"list":"white","action":"add","entry":"nonsense"}`, 400},
		{`{"list":"grey","action":"add","entry":"10.0.0.6"}`, 400},
		{`{"list":"white","action":"burn","entry":"10.0.0.6"}`, 400},
		{`{"list":"black","action":"removeFile","entry":"../settings.json"}`, 400},
		{`{"list":"black","action":"remove","entry":"203.0.113.0/24"}`, 200},
	} {
		if n, b := send("POST", "/api/lists", c.body); n != c.want {
			t.Errorf("%s: %d %s", c.body, n, b)
		}
	}
	// Saving settings from a page that was opened earlier must not undo them.
	s := e.Settings()
	s.TrustedIPs, s.Blacklist = []string{"6.6.6.6"}, []string{"7.7.7.7"}
	b, _ := json.Marshal(s)
	if n, x := send("POST", "/api/settings", string(b)); n != 200 {
		t.Fatal(n, x)
	}
	if s = e.Settings(); len(s.TrustedIPs) != 1 || s.TrustedIPs[0] != "10.0.0.5 # scanner" || len(s.Blacklist) != 0 {
		t.Errorf("%v %v", s.TrustedIPs, s.Blacklist)
	}
	if n, x := send("GET", "/api/lists", ""); n != 200 || strings.Count(x, `"list-changed"`) != 3 {
		t.Error(n, x)
	}
}
