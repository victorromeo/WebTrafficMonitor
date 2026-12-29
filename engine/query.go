package engine

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"webtrafficmonitor/geo"
	"webtrafficmonitor/parse"
)

// SourceInfo describes a source to the user interface.
type SourceInfo struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Paths    []string `json:"paths"`
	Files    int      `json:"files"`
	Format   string   `json:"format"`
	Detected string   `json:"detected"`
	Lines    int64    `json:"lines"`
	Skipped  int64    `json:"skipped"`
	BadLine  string   `json:"badLine"`
	Behind   bool     `json:"behind"`    // visitors' addresses come from X-Forwarded-For
	Proxies  []string `json:"proxies"`   // whose word is taken for them
	Ignored  int64    `json:"unproxied"` // requests where it was not
	Oldest   int64    `json:"oldest"`
	Newest   int64    `json:"newest"`
	Busy     bool     `json:"busy"`
	Problem  string   `json:"problem"`
	Uses     []string `json:"uses"`  // technologies the site serves
	Asked    []Row    `json:"asked"` // ones requested in vain
}

// State is the overall picture.
type State struct {
	Now      int64          `json:"now"`
	Sources  []SourceInfo   `json:"sources"`
	Settings Settings       `json:"settings"`
	Open     int            `json:"open"`    // unacknowledged alerts that are still going on
	Unacked  int            `json:"unacked"` // all unacknowledged alerts
	Counts   map[string]int `json:"counts"`  // unacknowledged alerts by severity
	Metrics  []string       `json:"metrics"`
	Geo      CountryInfo    `json:"geo"`
}

func (e *Engine) State() State {
	cfg := e.ConfigAlerts(0, 1<<62)
	e.mu.RLock()
	defer e.mu.RUnlock()
	st := State{Now: time.Now().UnixMilli(), Settings: e.set, Sources: []SourceInfo{}, Metrics: Metrics, Counts: map[string]int{"critical": 0, "warning": 0, "info": 0}, Geo: e.countryInfo()}
	for _, a := range cfg {
		if !a.Acked {
			st.Unacked++
			st.Counts[a.Severity]++
		}
	}
	for _, s := range e.sources {
		st.Sources = append(st.Sources, SourceInfo{s.ID, s.Name, append([]string{}, s.Paths...), s.files, s.Format, s.Detected, s.Lines, s.Skipped, s.BadLine, s.Forwarded, append([]string{}, s.Proxies...), s.Unproxied, s.oldest, s.newest, s.busy > 0, s.problem, s.Stack.uses(s.newest), askedRows(s.Stack.asked(s.newest, e.set.Stack))})
		for _, a := range s.alerts {
			if !a.Acked {
				st.Unacked++
				st.Counts[a.Severity]++
				if a.Open {
					st.Open++
				}
			}
		}
	}
	return st
}

func askedRows(l []techAsk) []Row {
	out := []Row{}
	for _, a := range l[:min(len(l), 6)] {
		out = append(out, Row{Name: parse.TechName(a.key), Req: uint32(min(a.n, 1<<31))})
	}
	return out
}

func (e *Engine) pick(id string) []*Source {
	if id == "" {
		return e.sources
	}
	if s := e.find(id); s != nil {
		return []*Source{s}
	}
	return nil
}

// Point is one step of the timeline.
type Point struct {
	T        int64           `json:"t"`
	Req      uint32          `json:"req"`
	Class    [6]uint32       `json:"class"`
	Bytes    int64           `json:"bytes"`
	Visitors int             `json:"visitors"`
	P50      float64         `json:"p50"`
	P95      float64         `json:"p95"`
	Attack   uint32          `json:"attack"`
	Odd      uint32          `json:"odd"`
	Login    uint32          `json:"login"`
	Exp      float64         `json:"exp"`
	Risk     [nLevels]uint32 `json:"risk"` // requests by level: OK, potential, suspicious, blacklisted, whitelisted
}

// Totals are the headline numbers of a period.
type Totals struct {
	Req      uint64  `json:"req"`
	Bytes    int64   `json:"bytes"`
	Visitors int     `json:"visitors"`
	E4       uint64  `json:"e4"`
	E5       uint64  `json:"e5"`
	Bots     uint64  `json:"bots"`
	Attack   uint64  `json:"attack"`
	Odd      uint64  `json:"odd"`
	P50      float64 `json:"p50"`
	P95      float64 `json:"p95"`
}

// Row is one line of a ranking.
type Row struct {
	Name     string  `json:"name"`
	Req      uint32  `json:"req"`
	E4       uint32  `json:"e4"`
	E5       uint32  `json:"e5"`
	Bytes    int64   `json:"bytes"`
	AvgMS    float64 `json:"avgMs"`
	Attack   uint32  `json:"attack"`
	Bot      bool    `json:"bot"`
	Level    int     `json:"level"`
	Country  string  `json:"country,omitempty"`
	Visitors int     `json:"visitors,omitempty"` // only for countries
}

// Summary is everything the overview shows.
type Summary struct {
	From      int64        `json:"from"`
	To        int64        `json:"to"`
	Step      int64        `json:"step"` // ms
	Points    []Point      `json:"points"`
	Totals    Totals       `json:"totals"`
	Before    *Totals      `json:"before"` // the period just before, when there is data
	Paths     []Row        `json:"paths"`
	Failing   []Row        `json:"failing"`
	Slow      []Row        `json:"slow"`
	Clients   []Row        `json:"clients"`
	Countries []Row        `json:"countries"`
	Agents    []Row        `json:"agents"`
	Refs      []Row        `json:"refs"`
	Codes     []Row        `json:"codes"`
	Methods   []Row        `json:"methods"`
	Hosts     []Row        `json:"hosts"`
	Threats   []Row        `json:"threats"`
	Heat      [7][24]int64 `json:"heat"` // average requests an hour, local time, Monday first
	HeatOK    bool         `json:"heatOk"`
}

var steps = []int64{1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440}

type acc struct {
	tot Totals
	lat [latBkts]uint32
	vis hll
}

func (a *acc) add(m *Minute) {
	a.tot.Req += uint64(m.Req)
	a.tot.Bytes += m.Bytes
	a.tot.E4 += uint64(m.Class[4])
	a.tot.E5 += uint64(m.Class[5])
	a.tot.Bots += uint64(m.Bots)
	a.tot.Attack += uint64(m.Attack)
	a.tot.Odd += uint64(m.Odd + m.AlienOnly)
	if m.Lat != nil {
		for i, v := range m.Lat {
			a.lat[i] += v
		}
	}
	m.visitorsInto(&a.vis)
}

func (a *acc) done() Totals {
	a.tot.Visitors = a.vis.count()
	a.tot.P50, a.tot.P95 = quantile(&a.lat, .5), quantile(&a.lat, .95)
	return a.tot
}

// each calls fn for the minutes in [from, to), in Unix minutes.
func (s *Source) each(from, to int64, fn func(t int64, m *Minute)) {
	keys := make([]int64, 0, len(s.hours))
	for k := range s.hours {
		if k*60 < to && k*60+60 > from {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		for i, m := range s.hours[k].Min {
			if t := k*60 + int64(i); m != nil && t >= from && t < to {
				fn(t, m)
			}
		}
	}
}

// gather adds up the detail of [from, to), using whole hours where possible.
func (s *Source) gather(t *maps, from, to int64) {
	for k, h := range s.hours {
		if k*60 >= from && k*60+60 <= to {
			if h.m != nil {
				t.mergeMaps(h.m)
			} else if h.D != nil {
				t.mergeDims(h.D)
			}
		} else if k*60 < to && k*60+60 > from {
			for i, m := range h.Min {
				if x := k*60 + int64(i); m != nil && x >= from && x < to {
					m.into(t)
				}
			}
		}
	}
}

// Summarise covers [from, to) in milliseconds; id "" means all sources.
func (e *Engine) Summarise(id string, from, to int64) Summary {
	f, t := from/minuteMS, (to+minuteMS-1)/minuteMS
	if t <= f {
		t = f + 1
	}
	step := steps[len(steps)-1]
	for _, x := range steps {
		if (t-f)/x <= 240 {
			step = x
			break
		}
	}
	for (t-f)/step > 1000 {
		step *= 2
	}
	_, off := time.UnixMilli(to).Zone()
	al := int64(off / 60) // align buckets to local time
	f = floorDiv(f+al, step)*step - al
	n := int((t - f + step - 1) / step)
	out := Summary{From: f * minuteMS, To: t * minuteMS, Step: step * minuteMS, Points: make([]Point, n)}
	pts := make([]acc, n)
	var all, prev acc
	m := newMaps(hourKeys)
	heatN := map[int64]bool{}

	e.mu.RLock()
	rt := e.rater()
	for _, s := range e.pick(id) {
		rt.risks(s, f, t, step, out.Points)
		quiet := func(m *Minute) *Minute { // whitelisted servers send nothing suspicious
			q := rt.trust.without(m)
			if q != m {
				c := *m
				c.Attack, c.Odd, c.AlienOnly = q.Attack, q.Odd, q.AlienOnly
				return &c
			}
			return m
		}
		s.each(f, t, func(x int64, mm *Minute) {
			mm = quiet(mm)
			i := (x - f) / step
			p := &out.Points[i]
			p.Req += mm.Req
			p.Bytes += mm.Bytes
			p.Attack += mm.Attack
			p.Odd += mm.Odd + mm.AlienOnly
			p.Login += mm.Login
			p.Exp += float64(mm.Exp)
			for c, v := range mm.Class {
				p.Class[c] += v
			}
			pts[i].add(mm)
			all.add(mm)
			lt := time.UnixMilli(x * minuteMS)
			out.Heat[(int(lt.Weekday())+6)%7][lt.Hour()] += int64(mm.Req)
			heatN[x/60] = true
		})
		s.each(f-(t-f), f, func(_ int64, mm *Minute) { prev.add(quiet(mm)) })
		s.gather(m, f, t)
	}
	top := m.topIPs(50, func(s *IPStat) uint32 { return s.Req })
	levels := map[string]int{}
	for i := range top {
		levels[top[i].K] = rt.worst(&top[i].IPStat, top[i].K, f*minuteMS, t*minuteMS)
	}
	e.mu.RUnlock()

	for i := range out.Points {
		p := &out.Points[i]
		p.T = (f + int64(i)*step) * minuteMS
		d := pts[i].done()
		p.Visitors, p.P50, p.P95 = d.Visitors, d.P50, d.P95
	}
	out.Totals = all.done()
	if prev.tot.Req > 0 {
		b := prev.done()
		out.Before = &b
	}
	if (t-f) >= 2*day && len(heatN) >= 24 {
		out.HeatOK = true
		var cnt [7][24]int64
		for h := range heatN {
			lt := time.Unix(h*3600, 0)
			cnt[(int(lt.Weekday())+6)%7][lt.Hour()]++
		}
		for i := range cnt {
			for j, c := range cnt[i] {
				if c > 0 {
					out.Heat[i][j] /= c
				} else {
					out.Heat[i][j] = -1
				}
			}
		}
	}

	pr := func(a []PathRow) []Row {
		o := []Row{}
		for _, p := range a {
			r := Row{Name: p.K, Req: p.Req, E4: p.E4, E5: p.E5, Bytes: p.Bytes}
			if p.LatN > 0 {
				r.AvgMS = float64(p.LatUS) / float64(p.LatN) / 1000
			}
			o = append(o, r)
		}
		return o
	}
	kv := func(k []KV) []Row {
		o := []Row{}
		for _, x := range k {
			o = append(o, Row{Name: x.K, Req: x.N})
		}
		return o
	}
	out.Paths = pr(m.topPaths(50, func(s *PathStat) uint32 { return s.Req }))
	out.Failing = pr(m.topPaths(50, func(s *PathStat) uint32 { return s.E5 }))
	least := uint32(max(5, all.tot.Req/10000))
	out.Slow = pr(m.topPaths(50, func(s *PathStat) uint32 {
		if s.LatN < least {
			return 0
		}
		return uint32(min(s.LatUS/int64(s.LatN)/100, 1<<31))
	}))
	out.Countries = e.byCountry(m)
	out.Clients = []Row{}
	for _, c := range top {
		out.Clients = append(out.Clients, Row{Name: c.K, Req: c.Req, E4: c.E4, E5: c.E5, Bytes: c.Bytes, Attack: c.Attacks(), Bot: c.Bot, Level: levels[c.K], Country: place(e.country(c.K))})
	}
	out.Agents, out.Refs, out.Codes = kv(topKV(m.agents, 50)), kv(topKV(m.refs, 50)), kv(topKV(m.codes, 50))
	out.Methods, out.Hosts = kv(topKV(m.meths, 20)), kv(topKV(m.hosts, 50))
	var th [nThreat]uint32
	for ip, s := range m.ips {
		if rt.trust.has(ip) {
			continue
		}
		for i, v := range s.Threat {
			th[i] += v
		}
	}
	out.Threats = []Row{}
	for i, v := range th {
		if v > 0 {
			out.Threats = append(out.Threats, Row{Name: parse.ThreatNames[i].Name, Req: v})
		}
	}
	slices.SortFunc(out.Threats, func(a, b Row) int { return cmp.Compare(b.Req, a.Req) })
	return out
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

// Alerts lists incidents that overlap [from, to), newest first.
func (e *Engine) Alerts(id string, from, to int64) []Alert {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := []Alert{}
	for _, s := range e.pick(id) {
		for _, a := range s.alerts {
			if a.Start < to && a.Last+minuteMS > from {
				c := *a
				c.signals = nil
				c.Evidence = append([]string{}, a.Evidence...)
				c.Places = e.places(a)
				out = append(out, c)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start > out[j].Start })
	return out
}

// Ack marks alerts as dealt with, or not. The id "all" means every alert.
func (e *Engine) Ack(id string, on bool) {
	cfg := e.ConfigAlerts(0, 1<<62)
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range cfg {
		if a.ID == id || id == "all" {
			if on {
				e.acks[a.ID] = grade(&a)
			} else {
				delete(e.acks, a.ID)
			}
		}
	}
	for _, s := range e.sources {
		for _, a := range s.alerts {
			if a.ID == id || id == "all" {
				a.Acked = on
				if on {
					e.acks[a.ID] = grade(a)
				} else {
					delete(e.acks, a.ID)
				}
			}
		}
	}
}

// LiveSince returns per-second traffic for the last two minutes and the
// requests that arrived after seq.
func (e *Engine) LiveSince(id string, seq int64) ([]Pulse, []Live) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	now := time.Now().Unix()
	p := make([]Pulse, 120)
	for i := range p {
		t := now - 120 + int64(i)
		p[i].T = t * 1000
		for _, s := range e.pick(id) {
			if u := s.pulse[t]; u != nil {
				p[i].Req += u.Req
				p[i].Err += u.Err
			}
		}
	}
	l := []Live{}
	var rt *rater
	for i := len(e.recent) - 1; i >= 0 && len(l) < 40 && e.recent[i].Seq > seq; i-- {
		if id == "" || e.recent[i].Source == id {
			x := e.recent[i]
			if rt == nil {
				rt = e.rater()
			}
			x.Level = rt.level(x.IP, x.Threat, x.Time)
			l = append(l, x)
		}
	}
	return p, l
}

// Filter selects stored requests.
type Filter struct {
	Source, IP, Path, Text, Method, Status, Threat string
	From, To                                       int64
	Limit                                          int
	Level                                          string // "", ok, potential, suspicious, blacklisted, whitelisted or risky
	Country                                        string // code or name
	After                                          string // Found.Next of the page before
	where                                          func(string) bool
	net                                            ipSet
}

// Request is a stored request as the interface shows it.
type Request struct {
	Source  string   `json:"source"`
	T       int64    `json:"t"`
	IP      string   `json:"ip"`
	Country string   `json:"country"`
	Host    string   `json:"host"`
	Method  string   `json:"method"`
	URI     string   `json:"uri"`
	Status  int      `json:"status"`
	Bytes   int64    `json:"bytes"`
	MS      float64  `json:"ms"` // -1 when unknown
	Ref     string   `json:"ref"`
	UA      string   `json:"ua"`
	User    string   `json:"user"`
	TLS     string   `json:"tls"`
	Level   int      `json:"level"`
	List    string   `json:"list,omitempty"` // the blacklist it is on
	Threat  []string `json:"threat"`
	Note    string   `json:"note"`
}

// Found is a page of matching requests, newest first.
type Found struct {
	Requests []Request      `json:"requests"`
	Matched  int64          `json:"matched"`
	Levels   [nLevels]int64 `json:"levels"`  // of the matching requests, before the level filter
	Partial  bool           `json:"partial"` // stopped early; there may be more
	From     int64          `json:"from"`    // how far back the search got
	Next     string         `json:"next"`    // where the next page starts, empty at the end
}

// spot is a request's place in the list: newest first, then by source, then
// in the order it was stored. Stored hours only grow at their end, so a place
// stays valid while new requests come in.
type spot struct {
	t   int64
	src string
	ord int64
}

func (a spot) compare(b spot) int {
	return cmp.Or(cmp.Compare(b.t, a.t), cmp.Compare(a.src, b.src), cmp.Compare(a.ord, b.ord))
}

func (a spot) String() string { return fmt.Sprintf("%d_%d_%s", a.t, a.ord, a.src) }

func parseSpot(s string) (m spot, err error) {
	p := strings.SplitN(s, "_", 3)
	if len(p) == 3 {
		m.src = p[2]
		if m.t, err = strconv.ParseInt(p[0], 10, 64); err == nil {
			m.ord, err = strconv.ParseInt(p[1], 10, 64)
		}
	}
	if len(p) != 3 || err != nil {
		return m, fmt.Errorf("%q is not a place in the list", s)
	}
	return m, nil
}

type listed struct {
	spot
	q Request
}

func toRequest(src, country string, r *parse.Record) Request {
	q := Request{src, r.Time, r.IP, country, r.Host, r.Method, fullURI(r), r.Status, r.Bytes, -1, r.Referer, r.UA, r.User, [...]string{"", "none", "TLS 1.1 or older", "TLS 1.2", "TLS 1.3"}[min(r.TLS, 4)], 0, "", []string{}, r.Note}
	if p := strings.SplitN(r.Change, "|", 3); len(p) == 3 {
		q.Note = strings.TrimPrefix(q.Note+"; "+p[2], "; ")
	}
	if r.LatencyUS >= 0 {
		q.MS = float64(r.LatencyUS) / 1000
	}
	for _, t := range parse.ThreatNames {
		if r.Threat&t.T != 0 {
			q.Threat = append(q.Threat, t.Name)
		} else if r.Threat&(t.T<<parse.Spared) != 0 {
			q.Threat = append(q.Threat, t.Name+" (ignored)")
		}
	}
	return q
}

func (f *Filter) match(r *parse.Record) bool {
	if r.Time < f.From || r.Time >= f.To || f.IP != "" && r.IP != f.IP && !f.net.has(r.IP) || f.Path != "" && r.Path != f.Path || f.Method != "" && r.Method != f.Method {
		return false
	}
	if f.Status != "" {
		c := codeStr[r.Status]
		if len(f.Status) == 3 && strings.HasSuffix(f.Status, "xx") {
			if c[0] != f.Status[0] {
				return false
			}
		} else if c != f.Status {
			return false
		}
	}
	switch f.Threat {
	case "":
	case "any":
		if r.Threat&(flaggable|flaggable<<parse.Spared) == 0 {
			return false
		}
	case "login":
		if r.Threat&parse.Login == 0 {
			return false
		}
	default:
		ok := false
		for _, t := range parse.ThreatNames {
			ok = ok || (t.Key == f.Threat || t.Name == f.Threat) && r.Threat&(t.T|t.T<<parse.Spared) != 0
		}
		if !ok {
			return false
		}
	}
	if f.where != nil && !f.where(r.IP) {
		return false
	}
	if f.Text != "" {
		t := f.Text
		return containsFold(r.Path, t) || containsFold(r.Query, t) || containsFold(r.UA, t) || containsFold(r.Referer, t) || containsFold(r.Host, t) || strings.Contains(r.IP, t) || containsFold(r.User, t)
	}
	return true
}

// Levels names the request levels, in order.
var Levels = []string{"ok", "potential", "suspicious", "blacklisted", "whitelisted", "ignored"}

func (f *Filter) wants(l int) bool {
	return f.Level == "" || f.Level == Levels[l] || f.Level == "risky" && l > LevelOK && l < LevelWhitelisted || f.Level == "risky" && l == LevelIgnored
}

func containsFold(s, lower string) bool { return strings.Contains(strings.ToLower(s), lower) }

// Search reads stored requests hour by hour, newest first, and gives up
// after a few seconds so the interface stays responsive. The first page also
// counts what matches; the pages after it only read as far as they need.
func (e *Engine) Search(f Filter) (Found, error) {
	if f.Limit <= 0 || f.Limit > 100_000 {
		f.Limit = 200
	}
	var after spot
	first := f.After == ""
	if !first {
		var err error
		if after, err = parseSpot(f.After); err != nil {
			return Found{}, err
		}
		f.To = min(f.To, after.t+1)
	}
	f.Text = strings.ToLower(f.Text)
	if f.Level != "" && f.Level != "risky" && !slices.Contains(Levels, f.Level) {
		return Found{}, fmt.Errorf("%q is not a level: use ok, potential, suspicious, blacklisted, whitelisted, ignored or risky", f.Level)
	}
	if strings.Contains(f.IP, "/") {
		p, err := parsePrefix(f.IP)
		if err != nil {
			return Found{}, fmt.Errorf("%q is not an address range", f.IP)
		}
		f.net = ipSet{p}
	}
	if f.Country != "" {
		cc, ok := geo.Find(f.Country)
		if !ok {
			return Found{}, fmt.Errorf("%q is not a country name or two-letter code", f.Country)
		}
		db := e.geo.Load()
		f.where = func(ip string) bool { return db.Lookup(ip) == cc }
	}
	type part struct {
		s    *Source
		path string
		n    int64
		pend []byte
	}
	by := map[int64][]part{}
	e.mu.RLock()
	srcs := e.pick(f.Source)
	if srcs == nil {
		e.mu.RUnlock()
		if f.Source == "" {
			return Found{Requests: []Request{}}, nil
		}
		return Found{}, errors.New("no such source")
	}
	for _, s := range srcs {
		for k, h := range s.hours {
			if k*hourMS < f.To && (k+1)*hourMS > f.From {
				by[k] = append(by[k], part{s, e.segPath(s, k), h.segLen, slices.Clone(h.pend)})
			}
		}
	}
	rt := e.rater()
	rt.free = true
	e.mu.RUnlock()
	keys := make([]int64, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	slices.Reverse(keys)
	out := Found{Requests: []Request{}, From: f.From}
	stop := time.Now().Add(6 * time.Second)
	var last spot
	for _, k := range keys {
		full := len(out.Requests) >= f.Limit
		if time.Now().After(stop) || full && (!first || out.Matched > int64(f.Limit)*50) {
			out.Partial = true
			out.From = (k + 1) * hourMS
			if !full { // go on with this hour, whatever was found before it
				last = spot{t: out.From - 1}
			}
			break
		}
		var got []listed
		room, floor := f.Limit-len(out.Requests), int64(math.MinInt64)
		for _, p := range by[k] {
			take := func(m spot, r *parse.Record) {
				if !first && (r.Time < floor || m.compare(after) <= 0) || !f.match(r) {
					return
				}
				l := rt.level(r.IP, r.Threat, r.Time)
				out.Levels[l]++
				if !f.wants(l) {
					return
				}
				out.Matched++
				if room == 0 || r.Time < floor {
					return
				}
				q := toRequest(p.s.Name, place(e.country(r.IP)), r)
				q.Level, q.List = l, rt.who(r.IP).black
				got = append(got, listed{m, q})
				// Keep memory bounded: only the newest can be shown.
				if len(got) > 2*room+2000 {
					inOrder(got)
					clear(got[room:])
					got = got[:room]
					floor = got[room-1].t
				}
			}
			// A request's place is its block's offset and its number in it.
			// What waits in memory becomes the next block of the file.
			read := func(at int64, b []byte) (timeRange, error) {
				t := timeRange{math.MaxInt64, math.MinInt64}
				for n := int64(0); len(b) > 0; n++ {
					var r parse.Record
					var err error
					if b, err = decodeRec(b, &r); err != nil {
						return t, err
					}
					t.from, t.to = min(t.from, r.Time), max(t.to, r.Time)
					take(spot{r.Time, p.s.ID, at<<24 | n}, &r)
				}
				return t, nil
			}
			read(p.n, p.pend)
			if p.n == 0 {
				continue
			}
			err := e.eachBlock(p.path, p.n, func(t timeRange) bool {
				return t.to >= f.From && t.from < f.To && (first || t.to >= floor)
			}, read)
			if err != nil {
				return out, fmt.Errorf("reading stored requests: %w", err)
			}
		}
		inOrder(got)
		if len(got) > room {
			got = got[:room]
		}
		for _, g := range got {
			out.Requests = append(out.Requests, g.q)
			last = g.spot
		}
	}
	if out.Partial || out.Matched > int64(len(out.Requests)) {
		out.Next = last.String()
	}
	return out, nil
}

// eachBlock reads the blocks of a segment, newest first. It passes over those
// whose times are known from before and not wanted.
func (e *Engine) eachBlock(path string, n int64, wanted func(timeRange) bool, read func(at int64, b []byte) (timeRange, error)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	l, err := blocks(f, n)
	if err != nil {
		return err
	}
	for _, b := range slices.Backward(l) {
		k := blockKey{path, b}
		if t, ok := e.times.get(k); ok && !wanted(t) {
			continue
		}
		d, err := readBlock(f, b)
		if err != nil {
			return err
		}
		t, err := read(b.at, d)
		if err != nil {
			return err
		}
		e.times.put(k, t)
	}
	return nil
}

func inOrder(a []listed) {
	slices.SortFunc(a, func(x, y listed) int { return x.compare(y.spot) })
}
