package engine

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"webtrafficmonitor/parse"
)

// Alert is one incident. It is updated while it lasts.
type Alert struct {
	ID         string   `json:"id"`
	Source     string   `json:"source"`
	SourceName string   `json:"sourceName"`
	Kind       string   `json:"kind"` // spike, drop, errors, slow, logins, client, exposure, query, methods, range, pair, security, rule
	Metric     string   `json:"metric"`
	Severity   string   `json:"severity"` // info, warning, critical
	Rules      []string `json:"rules"`    // the detection rules behind it
	Title      string   `json:"title"`
	Detail     string   `json:"detail"`
	Client     string   `json:"client,omitempty"`
	Path       string   `json:"path,omitempty"`
	Start      int64    `json:"start"` // ms
	Last       int64    `json:"last"`  // ms, the last minute it was seen
	Open       bool     `json:"open"`
	Peak       float64  `json:"peak"`
	Expected   float64  `json:"expected"`
	Evidence   []string `json:"evidence"`
	Advice     string   `json:"advice"`
	Acked      bool     `json:"acked"`
	Places     []Place  `json:"places,omitempty"`
	Clients    []string `json:"clients,omitempty"` // every address, when there are many
	Grade      int      `json:"grade"`             // rises when the incident gets worse
	Update     bool     `json:"update,omitempty"`  // passed on before; it got worse since

	key     string
	quiet   int
	judged  string // worst severity so far, for clients
	sign    int    // the worst sign of attack so far, for clients; higher is worse
	told    int    // the grade when it was passed on to notify, or 0
	event   bool   // made from an Event
	signals map[string]uint32
	slow    map[string]bool   // signals that took 24 hours to add up
	kinds   map[string]uint32 // for many clients together: what they did
	won     map[string]bool   // and which of that was answered with success
	gone    bool              // for a file: it was refused since
}

const (
	window   = 60 // minutes of recent history a spike is judged against
	warmup   = 15 // minutes needed before judging at all
	day      = 1440
	seasonal = 7 // days
	ipWindow = 5 // minutes over which one client's behaviour is added up
)

type metric struct {
	key, title, unit string
	kind             string
	recent           []float64 // up to window values, oldest first
	hist             []float32 // seasonal*day values, NaN when unknown; nil if unused
	prevHot          bool
	ratioFloor       float64 // smallest meaningful spread
	minAbs           float64
	minRatio         float64
	frozen           int
}

type ipWin struct {
	at    [ipWindow]int64
	st    [ipWindow]IPStat
	rate  float64 // slow average of requests a minute
	since int64
	last  int64
	proxy bool // everything came through it at first
}

// detector walks a source minute by minute. It holds no clock: live traffic
// and old logs go through exactly the same steps.
type detector struct {
	set     Settings
	trust   *trustSet
	next    int64 // the next minute to close
	first   int64
	metrics []*metric
	ips     map[string]*ipWin
	open    map[string]*Alert
	ruleRun []int
	zero    int
	lull    int     // longest quiet spell that turned out to be normal
	reqs    float64 // slow averages, for how many requests one visitor makes
	guests  float64
	spread  spread
	nets    map[string]*netWin
	slow    map[string]*slowWin
	same    sameSizes
	home    []int64 // recent sizes of the front page
}

// slowWin adds up the attacks of one client over 24 hours, for those who
// stay below every limit on purpose.
type slowWin struct {
	at   [24]int64 // hours
	n    [24]slowSum
	ok   [24]parse.Threat // what was answered with success
	told slowSum          // the total when it was last reported
}

// slowSum counts attacks by kind, and after them those that landed.
type slowSum [nAttack + nLand]uint32

// visitor is who attacks are counted against over a day. One IPv6 connection
// has a whole /64 to itself, and can use another address each time.
func visitor(ip string) string {
	if !strings.Contains(ip, ":") {
		return ip
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	p, _ := a.Prefix(64)
	return p.String()
}

func (w *slowWin) add(t int64, row *IPStat) {
	i := t / 60 % 24
	if w.at[i] != t/60 {
		w.at[i], w.n[i], w.ok[i] = t/60, slowSum{}, 0
	}
	for k := range nAttack {
		w.n[i][k] += row.Threat[k]
	}
	for k, n := range row.Landed {
		w.n[i][nAttack+k] += n
	}
	if !row.sameAnswers() {
		w.ok[i] |= row.OKWhat
	}
}

// reached lists the kinds of attack answered with success in 24 hours.
func (w *slowWin) reached(t int64) (what parse.Threat) {
	for i := range w.at {
		if t/60-w.at[i] < 24 {
			what |= w.ok[i]
		}
	}
	return
}

// sameAnswers says whether attacks on different pages all got the very same
// answer, which a site that answers everything with success gives. The same
// answer from one page says nothing: a blind SQL injection looks like that.
func (s *IPStat) sameAnswers() bool {
	return s.AttackOK >= 3 && !s.OKVaries && s.OKPages && s.landed() == 0
}

// landed counts attacks that were answered with success and need no second try.
func (s *IPStat) landed() uint32 {
	return s.Landed[landSQL] + s.Landed[landFile] + s.Landed[landCommand]
}

func (w *slowWin) total(t int64) (sum slowSum) {
	for i := range w.at {
		if t/60-w.at[i] < 24 {
			for k, n := range w.n[i] {
				sum[k] += n
			}
		}
	}
	return
}

const maxSlow = 50_000

// slowSums counts what a client did in the last 24 hours, minute t included.
func (d *detector) slowSums(t int64, row *IPRow, partial bool) (*slowWin, slowSum) {
	who := visitor(row.K)
	w := d.slow[who]
	if row.Attacks() == 0 {
		return nil, slowSum{} // nothing new to report
	}
	if w == nil {
		if len(d.slow) >= maxSlow {
			for k, x := range d.slow {
				sum, n := x.total(t), uint32(0)
				for _, v := range sum {
					n += v
				}
				if n <= 2 {
					delete(d.slow, k)
				}
			}
			if len(d.slow) >= maxSlow { // make room by dropping who was quiet longest
				last := make(map[string]int64, len(d.slow))
				for k, x := range d.slow {
					last[k] = slices.Max(x.at[:])
				}
				forgetOldest(last)
				for k := range d.slow {
					if _, ok := last[k]; !ok && len(d.slow) > maxSlow/2 {
						delete(d.slow, k)
					}
				}
			}
		}
		w = &slowWin{}
		d.slow[who] = w
	}
	if !partial {
		w.add(t, &row.IPStat)
		return w, w.total(t)
	}
	x := *w // this minute will come again when it is complete
	x.add(t, &row.IPStat)
	return w, x.total(t)
}

func newDetector(set Settings, first int64) *detector {
	d := &detector{set: set, trust: set.trusted(), next: first, first: first, ips: map[string]*ipWin{}, open: map[string]*Alert{}, ruleRun: make([]int, len(set.Rules)), nets: map[string]*netWin{}, slow: map[string]*slowWin{}, same: sameSizes{}}
	hist := func() []float32 {
		h := make([]float32, seasonal*day)
		for i := range h {
			h[i] = float32(math.NaN())
		}
		return h
	}
	mr := float64(set.MinRequests)
	d.metrics = []*metric{
		{key: "requests", title: "Traffic spike", unit: "requests/min", kind: "spike", minAbs: mr, ratioFloor: 1, hist: hist()},
		{key: "visitors", title: "Visitor spike", unit: "visitors/min", kind: "spike", minAbs: max(20, mr/3), ratioFloor: 1, hist: hist()},
		{key: "bytes", title: "Bandwidth spike", unit: "MB/min", kind: "spike", minAbs: 20, ratioFloor: 1, hist: hist()},
		{key: "error4_pct", title: "Jump in rejected requests (4xx)", unit: "% of requests", kind: "errors", minAbs: 15, ratioFloor: 4},
		{key: "error5_pct", title: "Jump in server errors (5xx)", unit: "% of requests", kind: "errors", minAbs: 3, ratioFloor: 1},
		{key: "p95_ms", title: "Responses slowed down", unit: "ms (95th percentile)", kind: "slow", minAbs: 500, ratioFloor: 50},
		{key: "logins", title: "Surge of login attempts", unit: "attempts/min", kind: "logins", minAbs: 30, ratioFloor: 1},
		{key: "odd_queries", title: "Unusual queries from many requests", unit: "unusual queries/min", kind: "query", minAbs: 20, ratioFloor: 1},
		{key: "wrong_tech", title: "Many requests for technology this site does not use", unit: "mismatches/min", kind: "technology", minAbs: 20, ratioFloor: 1},
	}
	d.metrics = append(d.metrics, &metric{key: "attacks", title: "Surge of attack requests", unit: "attack requests/min", kind: "attacks", minAbs: 10, ratioFloor: 1})
	d.metrics = append(d.metrics, &metric{key: "nonget_pct", title: "Shift in request methods", unit: "% of requests are not GET", kind: "methods", minAbs: 20, ratioFloor: 4})
	for _, m := range d.metrics {
		if v := set.tuning(m.key).Min; v > 0 {
			m.minAbs = v
		}
	}
	return d
}

func value(m *Minute, key string) (v float64, ok bool) {
	if m == nil {
		switch key {
		case "requests", "visitors", "bytes", "logins", "attacks", "odd_queries", "wrong_tech":
			return 0, true
		}
		return 0, false
	}
	switch key {
	case "requests":
		return float64(m.Req), true
	case "visitors":
		return float64(m.Uniq), true
	case "bytes":
		return float64(m.Bytes) / 1e6, true
	case "error4_pct":
		return 100 * float64(m.Class[4]) / float64(m.Req), m.Req >= 20
	case "nonget_pct":
		return 100 * float64(m.NonGet) / float64(m.Req), m.Req >= 30
	case "error5_pct":
		return 100 * float64(m.Class[5]) / float64(m.Req), m.Req >= 20
	case "p95_ms":
		if m.LatN < 20 {
			return 0, false
		}
		return quantile(m.Lat, 0.95), true
	case "logins":
		return float64(m.Login), true
	case "attacks":
		return float64(m.Attack), true
	case "odd_queries":
		return float64(m.Odd), true
	case "wrong_tech":
		return float64(m.Alien), true
	}
	return 0, false
}

func median(a []float64) float64 {
	if len(a) == 0 {
		return 0
	}
	b := slices.Clone(a)
	slices.Sort(b)
	n := len(b)
	if n%2 == 1 {
		return b[n/2]
	}
	return (b[n/2-1] + b[n/2]) / 2
}

// expect returns the expected value, its spread and the highest normal value.
func (m *metric) expect(t int64) (exp, low, spread, top float64, ok bool) {
	if len(m.recent) < warmup {
		return
	}
	med := median(m.recent)
	dev := make([]float64, len(m.recent))
	for i, v := range m.recent {
		dev[i] = math.Abs(v - med)
	}
	mad := 1.4826 * median(dev)
	top = slices.Max(m.recent)
	exp, low = med, med
	if m.hist != nil {
		// The same time on earlier days, so the daily rush is not a surprise.
		var s []float64
		days := 0
		for d := int64(1); d < seasonal; d++ {
			n := 0
			for o := int64(-10); o <= 10; o++ {
				x := t - d*day + o
				if v := m.hist[((x%(seasonal*day))+seasonal*day)%(seasonal*day)]; v == v {
					s = append(s, float64(v))
					n++
				}
			}
			if n > 10 {
				days++
			}
		}
		if days >= 2 {
			sm := median(s)
			exp, low = max(exp, sm), min(low, sm)
			slices.Sort(s)
			top = max(top, s[len(s)*9/10])
		}
	}
	spread = max(mad, m.ratioFloor, 0.1*exp)
	switch m.key {
	case "requests", "visitors", "logins", "attacks", "odd_queries", "wrong_tech":
		spread = max(spread, math.Sqrt(exp))
	}
	return exp, low, spread, top, true
}

func (m *metric) push(t int64, v float64, known bool) {
	if m.hist != nil {
		i := ((t % (seasonal * day)) + seasonal*day) % (seasonal * day)
		if known {
			m.hist[i] = float32(v)
		} else {
			m.hist[i] = float32(math.NaN())
		}
	}
	if known {
		if len(m.recent) == window {
			copy(m.recent, m.recent[1:])
			m.recent = m.recent[:window-1]
		}
		m.recent = append(m.recent, v)
	}
}

func (d *detector) factors() (z, ratio float64) { return factorsOf(d.set.Sensitivity) }

func factorsOf(sensitivity string) (z, ratio float64) {
	switch sensitivity {
	case "low":
		return 9, 3
	case "high":
		return 4, 1.5
	}
	return 6, 2
}

func alertID(source, key string, t int64) string {
	return fmt.Sprintf("%016x", hash64(fmt.Sprintf("%s|%s|%d", source, key, t)))
}

func (e *Engine) raise(s *Source, d *detector, key string, t int64, a Alert) *Alert {
	if !d.set.tune(&a) || a.Client != "" && len(a.Rules) > 0 && !slices.ContainsFunc(a.Rules, func(r string) bool { return !d.set.silenced(r, a.Client, t*minuteMS) }) {
		return &a // switched off: the caller fills it in, and nobody sees it
	}
	x := d.open[key]
	if x == nil {
		a.key, a.Source, a.SourceName, a.Open = key, s.ID, s.Name, true
		a.Start, a.Last = t*minuteMS, t*minuteMS
		a.ID = alertID(s.ID, key, t)
		_, a.Acked = e.acks[a.ID]
		if a.Evidence == nil {
			a.Evidence = []string{}
		}
		x = &a
		d.open[key] = x
		s.alerts = append(s.alerts, x)
		return x
	}
	x.Last, x.quiet = t*minuteMS, 0
	x.Severity = worse(x.Severity, a.Severity)
	if a.Kind == "drop" && a.Peak < x.Peak || a.Kind != "drop" && a.Peak > x.Peak {
		x.Peak, x.Title, x.Detail = a.Peak, a.Title, a.Detail
		if len(a.Evidence) > 0 {
			x.Evidence = a.Evidence
		}
	}
	return x
}

func num(v float64) string {
	switch {
	case v >= 1e6:
		return fmt.Sprintf("%.1fM", v/1e6)
	case v >= 1e4:
		return fmt.Sprintf("%.0fK", v/1e3)
	case v >= 100 || v == math.Trunc(v):
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%.1f", v)
}

func pct(a, b uint32) string { return fmt.Sprintf("%.0f%%", 100*float64(a)/float64(max(b, 1))) }

// evidence names who and what made up a minute.
func (e *Engine) evidence(m *Minute, key string, trust *trustSet) []string {
	if m == nil {
		return nil
	}
	t := newMaps(minKeys)
	m.into(t)
	for ip := range t.ips {
		if trust.has(ip) {
			delete(t.ips, ip)
		}
	}
	var out []string
	score := func(s *PathStat) uint32 { return s.Req }
	word := "of requests"
	total := m.Req
	switch key {
	case "error5_pct":
		score, word, total = func(s *PathStat) uint32 { return s.E5 }, "of the server errors", m.Class[5]
	case "error4_pct":
		score, word, total = func(s *PathStat) uint32 { return s.E4 }, "of the rejected requests", m.Class[4]
	case "p95_ms":
		var worst PathRow
		for k, p := range t.paths {
			if p.LatN >= 5 && p.LatUS > worst.LatUS {
				worst = PathRow{k, *p}
			}
		}
		if worst.LatN > 0 {
			out = append(out, fmt.Sprintf("%s averaged %s ms over %d requests", worst.K, num(float64(worst.LatUS)/float64(worst.LatN)/1000), worst.LatN))
		}
		return out
	}
	if key == "nonget_pct" {
		out = append(out, "Methods in that minute: "+methodMix(t.meths, m.Req))
	}
	if key == "wrong_tech" {
		for _, r := range t.topIPs(3, func(s *IPStat) uint32 { return s.Threat[oddTech] }) {
			out = append(out, fmt.Sprintf("%s sent %d, asking for %s, such as %s", r.K, r.Threat[oddTech], r.Asked, r.AskedFor))
		}
		return out
	}
	if key == "attacks" {
		kinds, n := map[string]uint32{}, 0
		for _, c := range t.ips {
			if c.Attacks() > 0 {
				n++
			}
			for i := range nAttack {
				if c.Threat[i] > 0 {
					kinds[lowerFirst(parse.ThreatNames[i].Name)] += c.Threat[i]
				}
			}
		}
		var l []string
		for _, kv := range topKV(kinds, 4) {
			l = append(l, fmt.Sprintf("%s %d", kv.K, kv.N))
		}
		if n > 0 {
			out = append(out, fmt.Sprintf("From %d different addresses: %s", n, strings.Join(l, ", ")))
		}
		for _, r := range t.topIPs(2, (*IPStat).Attacks) {
			out = append(out, fmt.Sprintf("%s sent %d, such as %s", r.K, r.Attacks(), r.Sample))
		}
		return out
	}
	if key == "odd_queries" {
		for _, r := range t.topIPs(2, func(s *IPStat) uint32 { return s.Threat[oddQuery] }) {
			out = append(out, fmt.Sprintf("%s sent %d, such as %s", r.K, r.Threat[oddQuery], r.OddNote))
		}
		return out
	}
	if key == "bytes" {
		for k, p := range t.paths {
			if p.Bytes*3 > m.Bytes {
				out = append(out, fmt.Sprintf("%s accounted for %s", k, size(p.Bytes)))
			}
		}
		for k, c := range t.ips {
			if c.Bytes*3 > m.Bytes {
				out = append(out, fmt.Sprintf("%s downloaded %s", k, size(c.Bytes)))
			}
		}
		return out
	}
	if p := t.topPaths(1, score); len(p) > 0 {
		out = append(out, fmt.Sprintf("%s received %s %s", p[0].K, pct(score(&p[0].PathStat), total), word))
	}
	if key == "error4_pct" || key == "logins" {
		if p := t.topIPs(1, func(s *IPStat) uint32 {
			if key == "logins" {
				return s.Login
			}
			return s.E4
		}); len(p) > 0 {
			out = append(out, fmt.Sprintf("%s was the most active client behind it", p[0].K))
		}
	} else if p := t.topIPs(1, func(s *IPStat) uint32 { return s.Req }); len(p) > 0 && key != "error5_pct" {
		out = append(out, fmt.Sprintf("%s sent %s of requests, out of %d clients", p[0].K, pct(p[0].Req, m.Req), m.Uniq))
	}
	if key == "requests" || key == "visitors" || key == "logins" {
		if c := e.mainCountry(t); c != "" {
			out = append(out, c)
		}
	}
	if m.Req > 0 && key == "requests" {
		out = append(out, fmt.Sprintf("%s of requests came from bots or scripts", pct(m.Bots, m.Req)))
	}
	return out
}

var advice = map[string]string{
	"requests":    "Check whether the busiest page or client is expected, for example a campaign or a crawler. If not, rate-limit the client or cache the page.",
	"visitors":    "Many separate clients arriving together is either publicity or a distributed flood. Look at referrers and browsers to tell them apart.",
	"bytes":       "Look for large downloads by one client, or a page that suddenly serves much bigger files.",
	"error4_pct":  "One client causing most of these points to scanning. Many clients points to a broken link or a bad release.",
	"error5_pct":  "Check the application and server error logs for the pages listed, and any release made just before this started.",
	"p95_ms":      "Compare with traffic at the same time. If traffic is normal, look at the slow page's database or upstream service.",
	"odd_queries": "Look at the requests below. If they come from your own new release, this stops by itself once several visitors use it. If not, someone is testing how your pages handle unexpected input.",
	"attacks":     "Someone is spreading an attack over several addresses, so that each one stays inconspicuous. Look at the requests below, check the ones that were answered with success, and rate-limit or filter the pages they aim at.",
	"wrong_tech":  "Someone is trying attacks meant for other kinds of site, from several addresses. Refuse those addresses early; Recommendations has the lines.",
	"nonget_pct":  "Many more forms, API writes or HEAD requests than usual. Check whether one client or page is behind it: spam bots and password guessing both look like this.",
	"logins":      "If many clients are involved this is likely password stuffing. Turn on rate limiting and multi-factor sign-in.",
}

// step examines minute t. A partial step looks at a minute that is still
// filling up: it can raise alerts early but never learns from the minute.
func (e *Engine) step(s *Source, d *detector, t int64, partial bool) {
	m := s.minute(t)
	q := d.trust.without(m) // measures leave whitelisted servers out
	zT, rT := d.factors()
	hit := map[string]bool{}
	e.stepClients(s, d, t, m, hit, partial)
	if m != nil && m.Unread > 0 {
		sev := "info"
		if m.Unread >= 10 {
			sev = "warning"
		}
		hit["unreadable"] = true
		e.raise(s, d, "unreadable", t, Alert{Rules: []string{"unreadable"}, Kind: "unreadable", Metric: "requests", Severity: sev, Title: "Log lines could not be read", Peak: float64(m.Unread),
			Detail:   fmt.Sprintf("Up to %s in one minute did not fit the log format, so the monitor cannot fully examine those requests.", count(m.Unread, "line")),
			Evidence: []string{"For example: " + m.UnreadEx},
			Advice:   "Look at the example. If your server always writes such lines, give the monitor your log format under Sources. If not, a visitor may be breaking them on purpose to stay unseen; search the requests for the method " + parse.Unreadable + "."})
	}

	for _, x := range d.metrics {
		v, known := value(q, x.key)
		exp, low, spread, top, ok := x.expect(t)
		if x.key == "requests" && ok {
			if m != nil {
				m.Exp = float32(exp)
			} else if h := s.hours[t/60]; h != nil && exp > 0 && !partial {
				h.Min[t%60] = &Minute{Exp: float32(exp)} // a silence, for the chart
			}
		}
		hot := false
		if known && ok && v >= x.minAbs {
			sp := spread
			if strings.HasSuffix(x.key, "_pct") { // small samples swing more
				p := min(max(exp/100, 0.01), 0.99)
				sp = max(sp, 100*math.Sqrt(p*(1-p)/float64(max(q.Req, 1))))
			}
			if x.key == "requests" || x.key == "bytes" { // visitors come in lumps of several requests
				lump := d.reqs / max(d.guests, 1)
				if x.key == "bytes" {
					lump *= max(exp, median(x.recent)) / max(median(d.metrics[0].recent), 1)
				}
				sp = max(sp, 1.5*math.Sqrt(max(exp, lump)*lump))
			}
			z := (v - exp) / sp
			zT, rT := zT, rT
			if own := d.set.tuning(x.key).Sensitivity; own != "" {
				zT, rT = factorsOf(own)
			}
			hot = z >= zT && v >= rT*exp && v > 1.2*top
			// A moderate rise has to last two minutes, a big one does not.
			if hot && !x.prevHot && z < 2*zT && d.open[x.key] == nil {
				if !partial {
					x.prevHot = true
				}
				hot = false
			} else if hot {
				if d.explained(q, x.key) {
					continue // already reported as one client's doing
				}
				sev := "warning"
				if x.key == "nonget_pct" {
					sev = "info"
				}
				switch {
				case x.key == "error5_pct" && v >= 20, x.kind == "spike" && x.key != "bytes" && v >= 10*max(exp, 1) && v >= 5*x.minAbs, x.key == "logins" && v >= 200, x.key == "attacks" && v >= 100:
					sev = "critical"
				}
				det := strings.ReplaceAll(fmt.Sprintf("%s %s, when about %s is normal at this time.", num(v), x.unit, num(exp)), " %", "%")
				hit[x.key] = true
				a := e.raise(s, d, x.key, t, Alert{Rules: []string{x.key}, Kind: x.kind, Metric: x.key, Severity: sev, Title: x.title, Detail: det, Peak: v, Expected: exp, Advice: advice[x.key]})
				if a.Peak == v {
					a.Evidence = e.evidence(q, x.key, d.trust)
				}
				if x.prevHot && !partial && a.Start == t*minuteMS {
					a.Start = (t - 1) * minuteMS
				}
			} else if !partial {
				x.prevHot = false
			}
		} else if !partial {
			x.prevHot = false
		}
		if partial {
			continue
		}
		if x.key == "requests" && ok && d.set.DropAlerts {
			// Traffic falling away can mean an outage nobody else reports.
			if low >= 20 && v < 0.15*low {
				d.zero++
			} else {
				if d.open["drop"] == nil {
					d.lull = max(d.lull, d.zero)
				}
				d.zero = 0
			}
			if t%(6*60) == 0 && d.lull > 0 {
				d.lull--
			}
			// Quiet minutes are normal on a small site. A run of them only means
			// something if about 15 visitors should have come by, and if it is
			// well beyond the quiet spells this site usually has.
			if d.open["drop"] != nil && d.zero > 0 || d.zero >= 3 && float64(d.zero)*median(d.metrics[1].recent) >= 15 && d.zero >= 2*d.lull+2 {
				title := "Traffic dropped sharply"
				if v == 0 {
					title = "Traffic stopped"
				}
				hit["drop"] = true
				a := e.raise(s, d, "drop", t, Alert{Rules: []string{"drop"}, Kind: "drop", Metric: "requests", Severity: "critical", Title: title, Peak: v, Expected: exp,
					Detail: fmt.Sprintf("%s requests/min, when about %s is normal at this time.", num(v), num(exp)),
					Advice: "Check that the site is reachable, that DNS and certificates are valid, and that the server is still writing this log."})
				if a.Start == t*minuteMS {
					a.Start = (t - int64(d.zero) + 1) * minuteMS
				}
			}
		}
		// An incident must not become the new normal, unless it lasts hours.
		if (d.open[x.key] != nil || hot || x.prevHot || x.key == "requests" && d.zero > 0) && x.frozen < 120 {
			x.frozen++
			if x.hist != nil {
				x.hist[((t%(seasonal*day))+seasonal*day)%(seasonal*day)] = float32(math.NaN())
			}
		} else {
			x.push(t, v, known)
			if d.open[x.key] == nil {
				x.frozen = 0
			}
		}
	}

	e.stepChanges(s, d, t, m, hit)
	e.stepRanges(s, d, t, m, hit, partial)
	e.stepSpread(s, d, t, m, hit, partial)

	for i, r := range d.set.Rules {
		v, known := value(q, r.Metric)
		if r.Metric == "bytes" {
			v = math.Round(v*10) / 10
		}
		bad := known && (r.Op == ">" && v > r.Value || r.Op == "<" && v < r.Value)
		if partial {
			continue
		}
		if !bad {
			d.ruleRun[i] = 0
			continue
		}
		if d.ruleRun[i]++; d.ruleRun[i] >= r.Minutes {
			k := fmt.Sprintf("rule:%d", i)
			hit[k] = true
			e.raise(s, d, k, t, Alert{Kind: "rule", Metric: r.Metric, Severity: r.Severity, Title: r.Name, Peak: v, Expected: r.Value, Evidence: e.evidence(q, r.Metric, d.trust),
				Detail: fmt.Sprintf("Your rule %s %s %s held for %d min; latest value %s.", metricName(r.Metric), r.Op, num(r.Value), r.Minutes, num(v)),
				Advice: "This is one of your own rules. Change it in Settings if it is too noisy."})
		}
	}

	if partial {
		return
	}
	for k, a := range d.open {
		if hit[k] {
			continue
		}
		wait := 5
		if strings.HasPrefix(k, "exposure:") && !a.gone {
			wait = day // one alert a day for a file that stays open
		}
		if strings.HasPrefix(k, "security:access:") {
			wait = day // the page stays marked as protected, so this can last
		} else if k == "blacklist" || k == "unreadable" || k == "spread" {
			wait = 60 // these come back all day; one alert is enough
		}
		if a.quiet++; a.quiet >= wait {
			a.Open = false
			delete(d.open, k)
		}
	}
	if q != nil && q.Uniq > 0 && d.open["requests"] == nil {
		d.reqs += (float64(q.Req) - d.reqs) / 300
		d.guests += (float64(q.Uniq) - d.guests) / 300
	}
	d.next = t + 1
}

func metricName(k string) string {
	return map[string]string{"requests": "requests/min", "visitors": "visitors/min", "bytes": "MB/min", "error4_pct": "4xx %", "error5_pct": "5xx %",
		"p95_ms": "95th percentile ms", "logins": "login attempts/min", "attacks": "attack requests/min", "odd_queries": "unusual queries/min", "wrong_tech": "technology mismatches/min", "nonget_pct": "non-GET %"}[k]
}

func (e *Engine) stepClients(s *Source, d *detector, t int64, m *Minute, hit map[string]bool, partial bool) {
	if m == nil {
		return
	}
	for _, row := range m.ipRows() {
		if d.trust.has(row.K) {
			continue
		}
		if list := e.black.Load().find(row.K); list != "" {
			e.blacklisted(s, d, t, row, list, hit)
		}
		w := d.ips[row.K]
		if w == nil {
			w = &ipWin{since: t}
			d.ips[row.K] = w
		}
		w.last = t
		i := t % ipWindow
		w.at[i], w.st[i] = t, row.IPStat
		var sum IPStat
		for j := range w.at {
			if w.at[j] > t-ipWindow && w.at[j] <= t {
				sum.merge(&w.st[j])
			}
		}
		slow, day := d.slowSums(t, &row, partial)
		e.judge(s, d, t, m, row, w, &sum, slow, day, hit)
		if !partial {
			if w.rate == 0 {
				w.rate = float64(row.Req)
			}
			// Above the limit, heavy use takes hours to become normal, so
			// nobody gets there by climbing slowly.
			pace := 30.
			if row.Req > uint32(d.set.FloodPerMin) && t-d.first >= 60 {
				pace = 720
			}
			w.rate += (float64(row.Req) - w.rate) / pace
		}
	}
	if !partial && t%10 == 0 {
		for k, w := range d.ips {
			if t-w.last > 60 {
				delete(d.ips, k)
			}
		}
	}
	if !partial && t%360 == 0 {
		for k, w := range d.slow {
			if slices.Max(w.at[:]) < t/60-24 {
				delete(d.slow, k)
			}
		}
	}
	if a := d.open["distributed"]; a != nil && hit["distributed"] && len(a.Clients) != len(a.signals) {
		who := make([]string, 0, len(a.signals))
		for ip := range a.signals {
			who = append(who, ip)
		}
		slices.Sort(who)
		a.Clients, a.Evidence = who, []string{}
		for i := 0; i < len(who) && i < 100; i += 10 {
			a.Evidence = append(a.Evidence, "Addresses: "+strings.Join(who[i:min(i+10, len(who))], ", "))
		}
		if len(who) > 100 {
			a.Evidence = append(a.Evidence, fmt.Sprintf("and %d more; the alert file has them all", len(who)-100))
		}
	}
	e.exposed(s, d, t, m, hit)
}

// exposed reports sensitive files that were actually served. Some sites
// answer every address with success and the same page. Only answers that are
// that very page are passed over, whoever asks and however often.
func (e *Engine) exposed(s *Source, d *detector, t int64, m *Minute, hit map[string]bool) {
	var rows []PathRow
	look := func(k string, p *PathStat) {
		if k == "/" {
			for _, n := range p.OKSizes {
				if n > 0 && !slices.Contains(d.home, n) {
					d.home = append(d.home[max(0, len(d.home)-19):], n)
				}
			}
		} else if a := d.open["exposure:"+k]; a != nil && p.ProbeOK == 0 && p.E4 > 0 {
			a.gone = true // if it comes back, that is news
		} else if p.ProbeOK > 0 {
			for _, n := range p.OKSizes {
				if n >= 0 || n == sizeNone {
					d.same.note(n, k)
				}
			}
			if secretFile(k) {
				rows = append(rows, PathRow{k, *p})
			}
		}
	}
	if m.m != nil {
		for k, p := range m.m.paths {
			look(k, p)
		}
	} else if m.D != nil {
		for i := range m.D.Paths {
			look(m.D.Paths[i].K, &m.D.Paths[i].PathStat)
		}
	}
	slices.SortFunc(rows, func(a, b PathRow) int { return strings.Compare(a.K, b.K) })
	for _, p := range rows {
		if !slices.ContainsFunc(p.OKSizes, func(n int64) bool {
			switch n {
			case sizePart:
				return true
			case sizeHead:
				return !d.same.any()
			case sizeNone:
				return !d.same.has(n)
			}
			return !d.same.has(n) && (n == 0 || !slices.Contains(d.home, n))
		}) {
			continue
		}
		k := "exposure:" + p.K
		hit[k] = true
		title, advice := "Sensitive file may be public", "Open this address yourself. If it shows real content, block it, then change any password or key it contains."
		if parse.WebShell(parse.Plain(p.K)) {
			title, advice = "Possible web shell answered", "This is a name intruders give to a tool they leave on a server. Check at once whether the file exists and who put it there. If you did not, treat the server as broken into."
		}
		a := e.raise(s, d, k, t, Alert{Rules: []string{"exposure"}, Kind: "exposure", Metric: "attacks", Severity: "critical", Path: p.K, Title: title, Peak: float64(p.ProbeOK),
			Detail:   fmt.Sprintf("%s was requested and the server answered with success.", p.K),
			Evidence: []string{fmt.Sprintf("%d successful downloads in one minute, %s sent", p.ProbeOK, size(p.Bytes))},
			Advice:   advice})
		a.gone = false
	}
}

// secretFile is the part of the probe list that is always bad to serve.
func secretFile(path string) bool {
	p := parse.Plain(path)
	for _, x := range []string{"/.env", "/.git", "/.svn/", "/.aws/", "/.ssh/", "/.htpasswd", "/wp-config", "/config.php.", "/id_rsa", "/web.config", "/docker-compose.y", "/actuator/env", "/actuator/heapdump", ".sql", ".bak", "/backup.", "/database.zip", "/dump.gz", "/www.zip", "/site.zip",
		"/id_dsa", "/id_ecdsa", "/id_ed25519", "/.npmrc", "/.pypirc", "/.netrc", "/.pgpass", "/.my.cnf", "/.dockercfg", "/.docker/", "/.kube/", "/.azure/", "/.config/gcloud", "/.boto", "/.s3cfg", "/credentials.", "/service-account.json", "/serviceaccountkey.json", "/secrets.", "/privkey", "/private.key", "/server.key", "/.bash_history", "/.mysql_history",
		"/appsettings.", "/connectionstrings.config", "/web-inf/", "/application.properties", "/application.yml", "/config/database.yml", "/config/master.key", "/secret_token.rb", "/local_settings.py", "/settings.py", "/parameters.yml", "/app/etc/", "/sftp-config.json", "/.ftpconfig", ".tfstate", ".tfvars", ".sqlite", ".mdb", ".kdbx", ".pfx", ".p12", ".jks", ".ppk", ".dump", "/heapdump", "/laravel.log", "/wwwroot.zip", "/public_html.zip", "/htdocs.zip"} {
		if strings.Contains(p, x) {
			return true
		}
	}
	return parse.WebShell(p)
}

func size(b int64) string {
	switch {
	case b >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(b)/1e9)
	case b >= 1e6:
		return fmt.Sprintf("%.1f MB", float64(b)/1e6)
	case b >= 1e3:
		return fmt.Sprintf("%.0f KB", float64(b)/1e3)
	}
	return fmt.Sprintf("%d bytes", b)
}

// judge combines everything one client did into a single incident.
func (e *Engine) judge(s *Source, d *detector, t int64, m *Minute, row IPRow, w *ipWin, sum *IPStat, slow *slowWin, day slowSum, hit map[string]bool) {
	set := &d.set
	sig, long := map[string]uint32{}, map[string]bool{}
	key := "client:" + row.K
	// Something that takes hours is told once, and again when there is a
	// multiple of it.
	news := func(i int, times uint32) bool {
		if day[i] < slow.told[i] {
			slow.told[i] = 0 // the last ones are more than 24 hours old
		}
		if d.open[key] == nil && slow.told[i] > 0 && day[i] < times*slow.told[i] {
			return false
		}
		slow.told[i] = max(day[i], 1)
		return true
	}
	off := func(rule string) bool { return set.tuning(rule).Off || set.silenced(rule, row.K, t*minuteMS) }
	for i, n := range parse.ThreatNames {
		lim := uint32(set.AttackHits)
		if n.T == parse.Probe || n.T == parse.Tool {
			lim = max(lim*4, 10) // everyone gets a few of these
		} else if n.T == parse.Odd {
			lim = uint32(set.OddQueries)
		} else if n.T == parse.Verb {
			lim = uint32(set.OddMethods)
		} else if n.T == parse.Alien {
			lim = uint32(set.WrongTech)
		}
		if n.T == parse.Shift || n.T == parse.Pair || off(n.Key) {
			continue // these have alerts of their own
		}
		if sum.Threat[i] >= lim {
			sig[n.Name] = sum.Threat[i]
			continue
		}
		if i >= nAttack || slow == nil {
			continue
		}
		if slices.ContainsFunc([]int{landSQL, landFile, landCommand, landHalf}, func(k int) bool { return landKinds[k] == n.T && row.Landed[k] > 0 && news(nAttack+k, 4) }) {
			sig[n.Name] = sum.Threat[i] // one is enough
			continue
		}
		lim = uint32(set.SlowHits)
		if n.T == parse.Probe || n.T == parse.Tool {
			lim *= 4
		}
		if day[i] < lim {
			slow.told[i] = 0
		} else if row.Threat[i] > 0 && news(i, 2) {
			sig[n.Name], long[n.Name] = day[i], true
		}
	}
	if sum.Login >= uint32(set.LoginAttempts) && !off("guessing") {
		sig["Password guessing"] = sum.Login
	}
	if sum.N404 >= uint32(set.NotFound) && sum.N404*2 > sum.Req && !off("scanning") {
		sig["Scanning for pages"] = sum.N404
	}
	if row.Req >= uint32(set.FloodPerMin) && !off("flood") {
		usual := t-w.since >= 30 && float64(row.Req) < 3*w.rate
		most := row.Req*100 >= m.Req*95 // everything comes through one address
		if most && t-d.first < 30 {
			w.proxy = true
		}
		// However steady, ten times the limit is never normal for a visitor.
		if !(w.proxy && most) && (!usual || row.Req >= 10*uint32(set.FloodPerMin)) {
			sig["Request flood"] = row.Req
		}
	}
	if len(sig) == 0 {
		return
	}
	if d.open[key] == nil {
		n, known := 0, map[string]bool{}
		for k, a := range d.open {
			if strings.HasPrefix(k, "client:") {
				n++
			} else if k == "distributed" {
				n += 10 // it goes on, even when the first ones have fallen silent
			} else {
				continue
			}
			for x := range a.won {
				known[x] = true
			}
		}
		fresh := false // whether it had success with something no other open alert tells of
		for x := range wins(sum, sig) {
			fresh = fresh || !known[x]
		}
		// A botnet should be one alert, not hundreds. But decoys must not hide
		// the one whose attack was answered with success.
		if n >= 10 && !fresh {
			hit["distributed"] = true
			a := e.raise(s, d, "distributed", t, Alert{Rules: []string{"distributed"}, Kind: "client", Metric: "attacks", Severity: "critical", Title: "Attack from many clients at once", Peak: 0,
				Advice: "Block by behaviour, not by address: rate-limit the targeted pages, or require a challenge in front of them."})
			if a.signals == nil {
				a.signals = map[string]uint32{}
			}
			a.signals[row.K] = 1
			a.Peak = float64(len(a.signals))
			if a.kinds == nil {
				a.kinds, a.won = map[string]uint32{}, map[string]bool{}
			}
			for k, v := range sig {
				a.kinds[k] += v
				a.sign = max(a.sign, len(signOrder)-signOrder[k])
			}
			for name := range wins(sum, sig) {
				a.won[name] = true
				a.sign = max(a.sign, 2*len(signOrder)-signOrder[name])
			}
			a.Detail = fmt.Sprintf("%d more clients misbehaved while at least 10 others were already being reported. What they did: %s.", len(a.signals), a.did())
			return
		}
	}
	hit[key] = true
	type kv struct {
		k string
		n uint32
	}
	order := signOrder
	a := e.raise(s, d, key, t, Alert{Kind: "client", Metric: "attacks", Severity: "info", Client: row.K})
	if a.signals == nil {
		a.signals = map[string]uint32{}
	}
	if a.slow == nil {
		a.slow = map[string]bool{}
	}
	if a.won == nil {
		a.won = map[string]bool{}
	}
	for name := range wins(sum, sig) {
		a.won[name] = true
	}
	for k, v := range sig {
		if v > a.signals[k] {
			a.signals[k], a.slow[k] = v, long[k]
		}
	}
	var l []kv
	for k, v := range a.signals {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool { return order[l[i].k] < order[l[j].k] })
	a.Title = l[0].k + " from " + row.K
	if len(l) > 1 {
		a.Title = fmt.Sprintf("%s and %s from %s", l[0].k, lowerFirst(l[1].k), row.K)
		if len(l) > 2 {
			a.Title = fmt.Sprintf("%s and %d other signs of attack from %s", l[0].k, len(l)-1, row.K)
		}
	}
	var parts []string
	for _, x := range l {
		per := "in 5 min"
		if x.k == "Request flood" {
			per = "in 1 min"
		} else if a.slow[x.k] {
			per = "in 24 hours"
			if v := visitor(row.K); v != row.K {
				per += " from " + v
			}
		}
		parts = append(parts, fmt.Sprintf("%s: %d %s", lowerFirst(x.k), x.n, per))
	}
	a.Detail = "At its worst, " + strings.Join(parts, "; ") + "."
	a.Peak = max(a.Peak, float64(l[0].n))
	if sum.Sample != "" && (len(a.Evidence) == 0 || sum.AttackOK > 0) {
		a.Evidence = []string{"Example: " + sum.Sample}
	}
	catchAll := sum.sameAnswers()
	if sum.AttackOK > 0 && !catchAll {
		a.Evidence = []string{a.Evidence[0], fmt.Sprintf("%d of its attack requests were answered with success, such as %s", sum.AttackOK, sum.OKSample)}
	}
	if sum.AttackOK == 0 && sum.Landed[landHalf] > 0 && len(a.Evidence) == 1 {
		a.Evidence = append(a.Evidence, fmt.Sprintf("%d got an error or a redirect as answer; the command can have run all the same", sum.Landed[landHalf]))
	}
	if a.signals["Unusual method"] > 0 && len(a.Evidence) < 3 && !slices.ContainsFunc(a.Evidence, func(s string) bool { return strings.HasPrefix(s, "Methods") }) {
		a.Evidence = append(a.Evidence, "Methods it tried: "+sum.Verbs)
	}
	if a.signals["Technology mismatch"] > 0 {
		text := "Asked for " + sum.Asked + ", which this site does not use"
		if u := s.Stack.uses(t * minuteMS); len(u) > 0 {
			text += "; it uses " + strings.Join(u, ", ")
		}
		text += ". For example " + sum.AskedFor
		if i := slices.IndexFunc(a.Evidence, func(s string) bool { return strings.HasPrefix(s, "Asked for") }); i >= 0 {
			if len(text) > len(a.Evidence[i]) {
				a.Evidence[i] = text
			}
		} else if len(a.Evidence) < 4 {
			a.Evidence = append(a.Evidence, text)
		}
	}
	if sum.OddNote != "" && a.signals["Unusual query"] > 0 && len(a.Evidence) < 3 && !slices.ContainsFunc(a.Evidence, func(s string) bool { return strings.HasPrefix(s, "Unusual") }) {
		a.Evidence = append(a.Evidence, "Unusual: "+sum.OddNote)
	}
	if len(a.Evidence) == 0 {
		a.Evidence = []string{fmt.Sprintf("%d requests in 5 minutes, %d refused, %d server errors", sum.Req, sum.E4, sum.E5)}
	}
	// Each sign is as serious as its rule says; the worst one counts.
	many := func(k string, limit int) bool { return a.signals[k] >= uint32(limit)*10 }
	won := parse.Threat(0) // what was answered with success, by something other than one page for everything
	if !catchAll {
		won = sum.OKWhat
	}
	if slow != nil {
		won |= slow.reached(t)
	}
	sev := ""
	a.Rules = a.Rules[:0]
	for _, x := range l {
		id := signRule(x.k)
		a.Rules = append(a.Rules, id)
		v := set.tuning(id).Severity
		if v == "" {
			v = "warning"
			switch {
			case x.k == "Technology mismatch":
				v = "info"
			case x.k == "Password guessing" && many(x.k, set.LoginAttempts), x.k == "Request flood" && many(x.k, set.FloodPerMin),
				x.k == "Command or code injection" && sum.Landed[landCommand]+day[nAttack+landCommand] > 0,
				x.k == "SQL injection" && (sum.Landed[landSQL]+day[nAttack+landSQL] > 0 || x.n >= 20 && won&parse.SQLi != 0),
				x.k == "Path traversal" && (sum.Landed[landFile]+day[nAttack+landFile] > 0 || x.n >= 20 && won&parse.Traversal != 0),
				x.k == "Cross-site scripting" && x.n >= 20 && won&parse.XSS != 0:
				v = "critical"
			}
		}
		sev = worse(sev, v)
	}
	if a.judged == "" || ranks[sev] > ranks[a.judged] {
		a.judged = sev
	}
	a.Severity = a.judged
	a.sign = max(a.sign, len(order)-order[l[0].k])
	switch l[0].k {
	case "Password guessing":
		a.Advice = "Block this address, limit login attempts, and check whether any of its logins succeeded."
	case "Unusual method":
		a.Advice = "Someone is testing which methods your server accepts. Allow only the ones your site uses; Recommendations has the lines."
	case "Technology mismatch":
		a.Advice = "This client is trying attacks for other kinds of site. It is likely harmless if all of them were refused, but block it before it finds one that fits."
	case "Unusual query":
		a.Advice = "Compare these with what the page expects. Reject unknown parameters and wrong value types in the application."
	case "Request flood":
		a.Advice = "If you do not recognise this client, block it or turn on rate limiting. If you do, silence this rule for it."
	default:
		a.Advice = "Block this address. Review the requests that were answered with success, because those reached your application."
	}
}

// wins are the reported attacks that were answered with success.
func wins(sum *IPStat, sig map[string]uint32) map[string]bool {
	out := map[string]bool{}
	for i, v := range sum.Landed[:landHalf] {
		if name := threatName(landKinds[i]); v > 0 && sig[name] > 0 {
			out[name] = true
		}
	}
	return out
}

// signOrder ranks what a client can do, the worst first.
var signOrder = map[string]int{"Command or code injection": 0, "SQL injection": 1, "Password guessing": 2, "Path traversal": 3, "Cross-site scripting": 4, "Request flood": 5, "Attack tool": 6, "Sensitive file probe": 7, "Unusual query": 8, "Unusual method": 9, "Technology mismatch": 10, "Scanning for pages": 11}

func threatName(t parse.Threat) string {
	for _, n := range parse.ThreatNames {
		if n.T == t {
			return n.Name
		}
	}
	return ""
}

// did lists what many clients did together, the worst first.
func (a *Alert) did() string {
	var l []string
	for k := range a.kinds {
		l = append(l, k)
	}
	slices.SortFunc(l, func(x, y string) int { return signOrder[x] - signOrder[y] })
	for i, k := range l {
		l[i] = lowerFirst(k)
		if a.won[k] {
			l[i] += " (some answered with success)"
		}
	}
	return strings.Join(l, ", ")
}

func signRule(name string) string {
	switch name {
	case "Password guessing":
		return "guessing"
	case "Scanning for pages":
		return "scanning"
	case "Request flood":
		return "flood"
	}
	for _, t := range parse.ThreatNames {
		if t.Name == name {
			return t.Key
		}
	}
	return ""
}

// blacklisted gathers visits by blacklisted addresses into one alert.
func (e *Engine) blacklisted(s *Source, d *detector, t int64, row IPRow, list string, hit map[string]bool) {
	served := row.Req - min(row.E4+row.E5, row.Req)
	sev := "warning"
	if served > 0 {
		sev = "critical"
	}
	hit["blacklist"] = true
	a := e.raise(s, d, "blacklist", t, Alert{Rules: []string{"blacklist"}, Kind: "blacklist", Metric: "requests", Severity: sev, Title: "Blacklisted address visited: " + row.K,
		Advice: "The monitor only watches; it does not block. Recommendations has the lines that keep these addresses out. If one of them is welcome, take it off the blacklist."})
	if a.signals == nil {
		a.signals = map[string]uint32{}
	}
	a.signals[row.K] += row.Req
	n := uint32(0)
	for _, v := range a.signals {
		n += v
	}
	a.Peak = float64(n)
	if len(a.signals) == 1 {
		a.Client = row.K
		a.Detail = fmt.Sprintf("%s is on %s and sent %s.", row.K, list, count(n, "request"))
	} else {
		a.Client = ""
		a.Title = fmt.Sprintf("%d blacklisted addresses visited", len(a.signals))
		a.Detail = fmt.Sprintf("Together they sent %s. The latest is on %s.", count(n, "request"), list)
	}
	if served > 0 {
		a.Detail += " At least one was served."
	}
	if a.Evidence = nil; len(a.signals) > 1 {
		for _, kv := range topKV(a.signals, 5) {
			a.Evidence = append(a.Evidence, "From "+kv.K+", "+count(kv.N, "request"))
		}
	} else {
		a.Evidence = []string{}
	}
}

// explained says whether a jump is the work of one client that already has
// an alert of its own, so that one attacker does not raise four alerts.
func (d *detector) explained(m *Minute, key string) bool {
	var total uint32
	var of func(*IPStat) uint32
	switch key {
	case "error4_pct":
		total, of = m.Class[4], func(s *IPStat) uint32 { return s.E4 }
	case "logins":
		total, of = m.Login, func(s *IPStat) uint32 { return s.Login }
	case "odd_queries":
		total, of = m.Odd, func(s *IPStat) uint32 { return s.Threat[oddQuery] }
	case "wrong_tech":
		total, of = m.Alien, func(s *IPStat) uint32 { return s.Threat[oddTech] }
	case "nonget_pct":
		total, of = m.NonGet, func(s *IPStat) uint32 { return s.Login + s.Threat[oddVerb] }
	case "attacks":
		if d.open["distributed"] != nil {
			return true
		}
		total, of = m.Attack, func(s *IPStat) uint32 { return min(s.Attacks(), s.Req) }
	case "requests":
		total, of = m.Req, func(s *IPStat) uint32 { return s.Req }
	default:
		return false
	}
	var n uint32
	for _, r := range m.ipRows() {
		if d.open["client:"+r.K] != nil {
			n += of(&r.IPStat)
		}
	}
	return n*10 >= total*7
}

func lowerFirst(s string) string {
	if len(s) > 1 && s[1] >= 'A' && s[1] <= 'Z' {
		return s // an abbreviation
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// closable returns the first minute that may still change.
func (s *Source) closable(now int64) int64 {
	n := s.newest / minuteMS
	if len(s.Paths) > 0 && now-s.newest < 6*hourMS {
		return max(n, (now-5000)/minuteMS) // the clock moves even when traffic stops
	}
	return n
}

// advance runs the detector up to the present.
func (e *Engine) advance(s *Source) {
	d := s.det
	end := s.closable(time.Now().UnixMilli())
	for d.next < end {
		// Skip long silences, such as between two unrelated log files.
		if d.next%60 == 0 && s.hours[d.next/60] == nil {
			empty := true
			for i := int64(1); i <= 3 && empty; i++ {
				empty = s.hours[d.next/60-i] == nil
			}
			if empty {
				n := int64(math.MaxInt64)
				for h := range s.hours {
					if h*60 > d.next {
						n = min(n, h*60)
					}
				}
				if n == math.MaxInt64 {
					n = end
				}
				d.next = max(min(n, end), d.next+1)
				for _, m := range d.metrics {
					m.recent, m.frozen, m.prevHot = nil, 0, false
				}
				d.zero = 0
				for k, a := range d.open {
					a.Open = false
					delete(d.open, k)
				}
				continue
			}
		}
		e.step(s, d, d.next, false)
	}
}

// detectAll re-examines the whole history of a source.
func (e *Engine) detectAll(s *Source) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s.busy > 0 || s.oldest == 0 {
		return
	}
	known := map[string]int{}
	for _, a := range s.alerts {
		k := a.key + fmt.Sprint(a.Start/hourMS)
		known[k] = max(known[k], a.told)
	}
	s.alerts, s.stale, s.lastRe, s.fresh = nil, false, time.Now(), true
	s.det = newDetector(e.set, s.oldest/minuteMS)
	e.advance(s)
	if len(s.Paths) == 0 { // nothing more is coming, so judge the last minute too
		e.step(s, s.det, s.det.next, true)
		for _, a := range s.det.open {
			a.Open = false
		}
	}
	for _, a := range s.alerts {
		a.told = known[a.key+fmt.Sprint(a.Start/hourMS)]
	}
	e.eventAlerts(s)
	e.tell(s)
}

// grade says how serious an alert is by now: first by its severity, then by
// the worst thing its client did.
func grade(a *Alert) int { return ranks[a.Severity]*100 + a.sign }

// tell passes on alerts about current traffic: once each, and again when one
// turns out to be more serious than it was. An alert that was marked as
// handled is opened again then, because nobody has seen the worse part.
func (e *Engine) tell(s *Source) {
	now := time.Now().UnixMilli()
	for _, a := range s.alerts {
		a.Grade = grade(a)
		if g, ok := e.acks[a.ID]; ok && a.Grade > g {
			delete(e.acks, a.ID)
			a.Acked = false
		}
		if a.Open && a.Grade > a.told && now-a.Last < 10*minuteMS && len(s.Paths) > 0 && e.notify != nil {
			c := *a
			c.signals, c.slow, c.kinds, c.won, c.Update = nil, nil, nil, nil, a.told > 0
			c.Evidence = slices.Clone(a.Evidence)
			c.Places = e.places(a)
			e.notify(&c)
		}
		if a.Open {
			a.told = max(a.told, a.Grade)
		}
	}
}

func (e *Engine) detectLive() {
	e.mu.RLock()
	var redo []*Source
	for _, s := range e.sources {
		if s.busy == 0 && (s.det == nil && s.oldest > 0 || s.stale && time.Since(s.lastRe) > time.Minute) {
			redo = append(redo, s)
		}
	}
	e.mu.RUnlock()
	for _, s := range redo {
		e.settle(s)
		e.detectAll(s)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.sources {
		if s.fresh && s.busy == 0 {
			e.eventAlerts(s)
		}
		if s.busy > 0 || s.det == nil || len(s.Paths) == 0 {
			continue
		}
		e.advance(s)
		if m := s.minute(s.det.next); m != nil {
			e.step(s, s.det, s.det.next, true)
		}
		e.tell(s)
	}
}
