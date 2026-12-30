// Package web serves the dashboard. Every asset is built into the program;
// the page never loads anything from another host.
package web

import (
	"cmp"
	"context"
	"embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"webtrafficmonitor/engine"
	"webtrafficmonitor/geo"
	"webtrafficmonitor/parse"
)

//go:embed ui
var assets embed.FS

// Options configure the dashboard.
type Options struct {
	Password string // required for any address other than this machine
	Viewer   string // a second password, which can look but not change
	Key      string // stands in for a password on this machine; both empty: open to all its users
	Once     string // a key that works once, for the browser opened at the start
	Secret   string // protects the cookie; random if empty
	TLS      bool
	Proxies  *parse.Proxies // in front of the dashboard; their word is taken for who visits and how
	Folders  []string       // the only folders the dashboard may read from; nil: any
	Hook     bool           // whether an alert command is set
	Demo     bool
	Version  string
}

type server struct {
	e      *engine.Engine
	o      Options
	tries  limiter
	slow   chan struct{} // the few attempts that wait while everyone is guessing
	pause  time.Duration
	start  time.Time
	onceMu sync.Mutex
}

// Handler returns the dashboard and its API.
func Handler(e *engine.Engine, o Options) http.Handler {
	s := &server{e: e, o: o, start: time.Now(), slow: make(chan struct{}, slowPlaces), pause: 2 * time.Second}
	s.tries.now = time.Now
	if s.o.Secret == "" {
		s.o.Secret = RandomKey()
	}
	ui, _ := fs.Sub(assets, "ui")
	m := http.NewServeMux()
	m.Handle("GET /", http.FileServerFS(ui))
	m.HandleFunc("GET /api/state", s.state)
	m.HandleFunc("GET /api/summary", s.summary)
	m.HandleFunc("GET /api/alerts", s.alerts)
	m.HandleFunc("GET /api/advice", s.advice)
	m.HandleFunc("GET /api/requests", s.requests)
	m.HandleFunc("GET /api/stream", s.stream)
	m.HandleFunc("POST /api/ack", s.ack)
	m.HandleFunc("POST /api/advice", s.actAdvice)
	m.HandleFunc("POST /api/settings", s.settings)
	m.HandleFunc("POST /api/sources", s.sources)
	m.HandleFunc("POST /api/import", s.imports)
	m.HandleFunc("GET /api/choices", s.choices)
	m.HandleFunc("GET /api/configs", s.configs)
	m.HandleFunc("POST /api/configs", s.configs)
	m.HandleFunc("POST /api/countries", s.countries)
	m.HandleFunc("GET /api/lists", s.lists)
	m.HandleFunc("POST /api/lists", s.lists)
	m.HandleFunc("POST /api/lists/file", s.listFile)
	m.HandleFunc("POST /api/silence", s.silence)
	return s.guard(m)
}

// guard keeps other web sites and other machines away from the API.
func (s *server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if s.o.Password == "" {
			// Without a password only names for this machine are accepted, which
			// also stops a web site from reaching us through DNS rebinding.
			host := r.Host
			if n, _, err := net.SplitHostPort(host); err == nil {
				host = n
			}
			ip := net.ParseIP(strings.Trim(host, "[]"))
			if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
				http.Error(w, "open this page as http://localhost", http.StatusForbidden)
				return
			}
		}
		role := s.enter(w, r)
		if role == nobody {
			return
		}
		// Browsers do not let another site send this header.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-WTM") != "1" {
			http.Error(w, "missing X-WTM header", http.StatusForbidden)
			return
		}
		if role == viewer {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				io.WriteString(w, `{"error":"You signed in with the password for viewing only, so nothing can be changed."}`)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), viewing{}, true))
		}
		next.ServeHTTP(w, r)
	})
}

type viewing struct{} // marks the requests of a viewer

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		v = map[string]string{"error": err.Error()}
	}
	json.NewEncoder(w).Encode(v)
}

func body(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := d.Decode(v); err != nil {
		reply(w, nil, fmt.Errorf("could not read the request: %w", err))
		return false
	}
	return true
}

func num(r *http.Request, k string) int64 {
	n, _ := strconv.ParseInt(r.URL.Query().Get(k), 10, 64)
	return n
}

// span reads the time range: "from" and "to", or the last "last" ms.
func (s *server) span(r *http.Request) (from, to int64) {
	id := r.URL.Query().Get("source")
	first, newest, live := s.e.DataRange(id)
	from, to = num(r, "from"), num(r, "to")
	end := newest + 60_000
	if live {
		end = max(end, time.Now().UnixMilli())
	}
	if last := num(r, "last"); last > 0 {
		return max(end-last, 0), end
	}
	if from <= 0 {
		from = first
	}
	if to <= 0 || to > end {
		to = end
	}
	if to <= from {
		to = from + 60_000
	}
	return
}

type stateReply struct {
	engine.State
	First   int64  `json:"first"`
	Newest  int64  `json:"newest"`
	Live    bool   `json:"live"`
	Demo    bool   `json:"demo"`
	Version string `json:"version"`
	Viewing bool   `json:"viewing"` // nothing can be changed
}

func (s *server) getState(r *http.Request) stateReply {
	f, t, l := s.e.DataRange("")
	return stateReply{s.e.State(), f, t, l, s.o.Demo, s.o.Version, r.Context().Value(viewing{}) != nil}
}

func (s *server) state(w http.ResponseWriter, r *http.Request) { reply(w, s.getState(r), nil) }

func (s *server) summary(w http.ResponseWriter, r *http.Request) {
	f, t := s.span(r)
	id := r.URL.Query().Get("source")
	reply(w, struct {
		engine.Summary
		Alerts []engine.Alert `json:"alerts"`
	}{s.e.Summarise(id, f, t), merge(s.e.Alerts(id, f, t), s.e.ConfigAlerts(f, t))}, nil)
}

func merge(a, b []engine.Alert) []engine.Alert {
	a = append(a, b...)
	slices.SortStableFunc(a, func(x, y engine.Alert) int { return cmp.Compare(y.Start, x.Start) })
	return a
}

func (s *server) configs(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		reply(w, s.e.Configs(), nil)
		return
	}
	var q struct {
		Action, Path string
		App          bool
		Own          []string
	}
	if !body(w, r, &q) {
		return
	}
	var err error
	switch q.Action {
	case "watch", "unwatch":
		if q.Action == "watch" {
			err = s.allowed(q.Path)
		}
		if err != nil {
			break
		}
		if q.App {
			err = s.e.WatchApp(q.Path, q.Action == "watch")
		} else {
			err = s.e.WatchConfig(q.Path, q.Action == "watch")
		}
	case "own":
		err = s.e.SetOwnPrograms(q.Own)
	case "check":
		s.e.ScanConfigs()
	default:
		err = errors.New("unknown action")
	}
	reply(w, s.e.Configs(), err)
}

func (s *server) alerts(w http.ResponseWriter, r *http.Request) {
	f, t := s.span(r)
	l := s.e.Alerts(r.URL.Query().Get("source"), f, t)
	// Files change now, also when the newest log is old.
	if last := num(r, "last"); last > 0 {
		t = time.Now().UnixMilli() + 1
		f = t - last
	} else if num(r, "from") > 0 {
		f, t = num(r, "from"), num(r, "to")
	} else {
		f, t = 0, time.Now().UnixMilli()+1
	}
	reply(w, merge(l, s.e.ConfigAlerts(f, t)), nil)
}

func (s *server) advice(w http.ResponseWriter, r *http.Request) {
	reply(w, s.e.Recommend(r.URL.Query().Get("source"), s.o.Hook), nil)
}

func (s *server) actAdvice(w http.ResponseWriter, r *http.Request) {
	var q struct{ ID, Action string }
	if !body(w, r, &q) {
		return
	}
	var err error
	switch q.Action {
	case "apply":
		err = s.e.ApplyAdvice(q.ID, s.o.Hook)
	case "dismiss":
		x := s.e.Settings()
		x.Dismissed = append(append([]string{}, x.Dismissed...), q.ID)
		err = s.e.SetSettings(x)
	case "restore":
		x := s.e.Settings()
		x.Dismissed = nil
		err = s.e.SetSettings(x)
	default:
		err = errors.New("unknown action")
	}
	reply(w, map[string]bool{"ok": true}, err)
}

func (s *server) filter(r *http.Request) engine.Filter {
	q := r.URL.Query()
	f, t := s.span(r)
	return engine.Filter{Source: q.Get("source"), IP: strings.TrimSpace(q.Get("ip")), Path: q.Get("path"), Text: q.Get("q"), Method: q.Get("method"), Status: q.Get("status"), Threat: q.Get("threat"), Country: strings.TrimSpace(q.Get("country")), From: f, To: t, Limit: int(num(r, "limit")), Level: q.Get("level"), After: q.Get("after")}
}

func (s *server) requests(w http.ResponseWriter, r *http.Request) {
	f := s.filter(r)
	if r.URL.Query().Get("format") != "csv" {
		x, err := s.e.Search(f)
		reply(w, x, err)
		return
	}
	f.Limit = 100_000
	x, err := s.e.Search(f)
	if err != nil {
		reply(w, nil, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="requests.csv"`)
	c := csv.NewWriter(w)
	c.Write([]string{"time", "source", "client", "country", "user", "method", "host", "uri", "status", "bytes", "ms", "encryption", "referrer", "user_agent", "suspicious", "why", "rating"})
	for _, q := range x.Requests {
		ms := ""
		if q.MS >= 0 {
			ms = strconv.FormatFloat(q.MS, 'f', 1, 64)
		}
		row := []string{time.UnixMilli(q.T).Format(time.RFC3339), q.Source, q.IP, q.Country, q.User, q.Method, q.Host, q.URI, strconv.Itoa(q.Status), strconv.FormatInt(q.Bytes, 10), ms, q.TLS, q.Ref, q.UA, strings.Join(q.Threat, "; "), q.Note, engine.Levels[q.Level]}
		for i, v := range row { // spreadsheets run cells that start like this
			if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
				row[i] = "'" + v
			}
		}
		c.Write(row)
	}
	c.Flush()
}

// stream pushes live traffic once a second.
func (s *server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		reply(w, nil, errors.New("streaming is not supported"))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	c, off := s.e.Subscribe()
	defer off()
	id := r.URL.Query().Get("source")
	seq := int64(0)
	for {
		p, l := s.e.LiveSince(id, seq)
		if len(l) > 0 {
			seq = l[0].Seq
		}
		type row struct {
			T       int64  `json:"t"`
			IP      string `json:"ip"`
			Country string `json:"country"`
			Method  string `json:"method"`
			Path    string `json:"path"`
			Status  int    `json:"status"`
			Level   int    `json:"level"`
		}
		rows := make([]row, len(l))
		for i, x := range l {
			rows[i] = row{x.Time, x.IP, s.e.CountryOf(x.IP), x.Method, x.Path, x.Status, x.Level}
		}
		b, _ := json.Marshal(map[string]any{"state": s.getState(r), "pulse": p, "requests": rows})
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return
		}
		fl.Flush()
		select {
		case <-r.Context().Done():
			return
		case <-c:
		case <-time.After(15 * time.Second):
		}
	}
}

func (s *server) ack(w http.ResponseWriter, r *http.Request) {
	var q struct {
		ID string
		On bool
	}
	if body(w, r, &q) {
		s.e.Ack(q.ID, q.On)
		reply(w, map[string]bool{"ok": true}, nil)
	}
}

func (s *server) settings(w http.ResponseWriter, r *http.Request) {
	x := s.e.Settings()
	x.Rules, x.Stack, x.Tuning, x.LoginPages = nil, nil, nil, nil // lists are replaced, not merged
	kept := x                                                     // some lists are changed on a page of their own
	// Decoding writes into the slices it is given, and these are the live ones.
	x.ConfigPaths, x.AppPaths, x.OwnPrograms, x.Blacklist, x.TrustedIPs, x.Silences = nil, nil, nil, nil, nil, nil
	x.Dismissed = slices.Clone(x.Dismissed)
	if body(w, r, &x) {
		x.ConfigPaths, x.AppPaths, x.OwnPrograms, x.Blacklist, x.TrustedIPs, x.Silences = kept.ConfigPaths, kept.AppPaths, kept.OwnPrograms, kept.Blacklist, kept.TrustedIPs, kept.Silences
		err := s.e.SetSettings(x)
		reply(w, s.e.Settings(), err)
	}
}

func (s *server) sources(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Action, ID, Name, Path, Format string
		Forwarded                      bool
		Proxies                        string
	}
	if !body(w, r, &q) {
		return
	}
	proxies, err := parse.ParseProxies(q.Proxies)
	if err != nil {
		reply(w, nil, err)
		return
	}
	switch q.Action {
	case "follow":
		q.Path = strings.Trim(strings.TrimSpace(q.Path), `"`)
		if q.Path == "" {
			err = errors.New("enter the path of a log file")
		} else if !filepath.IsAbs(q.Path) {
			err = errors.New("enter the full path, starting from the root or drive")
		} else if err = s.allowed(q.Path); err == nil {
			_, err = s.e.AddSource(q.Name, []string{q.Path}, parse.Options{Format: q.Format, Forwarded: q.Forwarded, Proxies: proxies})
		}
	case "unfollow":
		err = s.e.Unfollow(q.ID)
	case "remove":
		err = s.e.Remove(q.ID)
	default:
		err = errors.New("unknown action")
	}
	reply(w, map[string]bool{"ok": true}, err)
}

func (s *server) imports(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	proxies, err := parse.ParseProxies(q.Get("proxies"))
	if err != nil {
		reply(w, nil, err)
		return
	}
	src, err := s.e.AddSource(q.Get("source"), nil, parse.Options{Format: q.Get("format"), Forwarded: q.Get("forwarded") == "true", Proxies: proxies})
	if err != nil {
		reply(w, nil, err)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	res, err := s.e.Import(ctx, src, []string{"upload:" + filepath.Base(q.Get("file"))}, func(string) (io.ReadCloser, error) { return r.Body, nil })
	if err == nil && res.Added == 0 && !res.Already {
		for _, x := range s.e.State().Sources { // do not leave an empty site behind
			if x.ID == src.ID && x.Oldest == 0 && len(x.Paths) == 0 && !x.Busy {
				s.e.Remove(x.ID)
			}
		}
		err = fmt.Errorf("no requests could be read from %s. The format was not recognised; give the log format under More options", filepath.Base(q.Get("file")))
	}
	reply(w, res, err)
}

// silence stops some rules for one address for a number of days, or with
// days 0 ends that.
func (s *server) silence(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Rules []string
		IP    string
		Days  int
	}
	if body(w, r, &q) {
		reply(w, map[string]bool{"ok": true}, s.e.SilenceRule(q.Rules, q.IP, q.Days))
	}
}

// choices are the fixed lists the page offers.
func (s *server) choices(w http.ResponseWriter, _ *http.Request) {
	type tech struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}
	t := []tech{}
	for _, x := range parse.Techs {
		t = append(t, tech{x.Key, x.Name})
	}
	reply(w, map[string]any{"countries": append(geo.Names(), geo.CountryName(geo.Private), geo.CountryName(geo.Unknown)), "techs": t, "rules": engine.Catalog}, nil)
}

// countries takes a newer country database from the browser.
func (s *server) countries(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("action") == "reset" {
		reply(w, map[string]bool{"ok": true}, s.e.BuiltInCountries())
		return
	}
	mod := time.Now()
	if ms := num(r, "modified"); ms > 0 {
		mod = time.UnixMilli(ms)
	}
	c, err := s.e.InstallCountries(http.MaxBytesReader(w, r.Body, 256<<20), q.Get("file"), mod)
	reply(w, c, err)
}

// lists shows and edits the whitelist and the blacklist.
func (s *server) lists(w http.ResponseWriter, r *http.Request) {
	var err error
	if r.Method != http.MethodGet {
		var q struct{ List, Action, Entry string }
		if !body(w, r, &q) {
			return
		}
		switch {
		case q.Action == "removeFile":
			err = s.e.RemoveList(q.Entry)
		case q.Action != "add" && q.Action != "remove":
			err = errors.New("unknown action")
		case q.List == "white":
			err = s.e.Whitelist(q.Entry, q.Action == "add")
		case q.List == "black":
			err = s.e.Blacklist(q.Entry, q.Action == "add")
		default:
			err = errors.New("unknown list")
		}
	}
	reply(w, s.e.Lists(), err)
}

func (s *server) listFile(w http.ResponseWriter, r *http.Request) {
	l, err := s.e.AddList(r.URL.Query().Get("file"), http.MaxBytesReader(w, r.Body, 256<<20))
	reply(w, l, err)
}
