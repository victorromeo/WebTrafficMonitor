// Package engine stores, analyses and queries web traffic. It makes no
// network connections.
package engine

import (
	"math"
	"math/bits"
	"slices"
	"sort"
	"strings"

	"webtrafficmonitor/parse"
)

const (
	minuteMS = 60_000
	hourMS   = 3_600_000
	nThreat  = 11
	hourKeys = 50_000 // map sizes; the rarest entries are dropped beyond this
	minKeys  = 15_000
	nAttack  = 6 // how many of the threat categories are attacks
	oddQuery = 6 // indexes of the others
	oddShift = 7
	oddVerb  = 8
	oddPair  = 9
	oddTech  = 10
	latBkts  = 64
	latRatio = 1.22
)

// Attacks that need no second try, by what they are.
const (
	landSQL = iota
	landFile
	landCommand
	landHalf // a command injection answered with an error or a redirect
	nLand
)

var landKinds = [nLand]parse.Threat{parse.SQLi, parse.Traversal, parse.RCE, parse.RCE}

// IPStat is what one client did in a period.
type IPStat struct {
	Req, E4, N404, E5, Login uint32
	NonGet                   uint32
	Bytes                    int64
	Threat                   [nThreat]uint32
	AttackOK                 uint32 // attack requests answered with 2xx
	OKSize                   int64  // size of the first such answer
	OKVaries                 bool   // whether later sizes differed
	Bot                      bool
	Sample                   string        // the first attack request
	OKSample                 string        // the first one answered with 2xx
	OKPage                   uint32        // the page of the first one
	OKPages                  bool          // whether others were about another page
	Landed                   [nLand]uint32 // attacks of which one is enough
	Spared                   uint32        // requests with findings on pages the user excepted
	OKWhat                   parse.Threat  // which kinds of attack were answered with 2xx
	Verbs                    string        // unusual methods it used
	Asked                    string        // technologies it asked for that the site does not use
	AskedFor                 string        // the first such path
	OddNote                  string        // the first unusual query and why
}

// Attacks is the number of attack category hits.
func (s *IPStat) Attacks() (n uint32) {
	for _, v := range s.Threat[:nAttack] { // the rest are unusual, but not attacks by themselves
		n += v
	}
	return
}

func (s *IPStat) merge(o *IPStat) {
	s.Req += o.Req
	s.E4 += o.E4
	s.N404 += o.N404
	s.E5 += o.E5
	s.Login += o.Login
	s.NonGet += o.NonGet
	s.Bytes += o.Bytes
	for i := range s.Threat {
		s.Threat[i] += o.Threat[i]
	}
	if o.AttackOK > 0 {
		if s.AttackOK == 0 {
			s.OKSize, s.OKVaries, s.OKSample, s.OKPage, s.OKPages = o.OKSize, o.OKVaries, o.OKSample, o.OKPage, o.OKPages
		} else {
			s.OKVaries = s.OKVaries || o.OKVaries || o.OKSize != s.OKSize
			s.OKPages = s.OKPages || o.OKPages || o.OKPage != s.OKPage
		}
		s.AttackOK += o.AttackOK
	}
	for i := range s.Landed {
		s.Landed[i] += o.Landed[i]
	}
	s.Spared += o.Spared
	s.OKWhat |= o.OKWhat
	s.Bot = s.Bot || o.Bot
	if s.Sample == "" {
		s.Sample = o.Sample
	}
	if s.OddNote == "" {
		s.OddNote = o.OddNote
	}
	if s.AskedFor == "" {
		s.AskedFor = o.AskedFor
	}
	s.Asked = joinNames(s.Asked, o.Asked)
	if s.Verbs == "" {
		s.Verbs = o.Verbs
	} else if o.Verbs != "" && len(s.Verbs) < 60 {
		for _, v := range strings.Split(o.Verbs, ", ") {
			if !strings.Contains(s.Verbs, v) {
				s.Verbs += ", " + v
			}
		}
	}
}

// PathStat is what happened to one URL path in a period.
type PathStat struct {
	Req, E4, E5 uint32
	Bytes       int64
	LatUS       int64
	LatN        uint32
	ProbeOK     uint32  // sensitive-file probes answered with 2xx
	OKSizes     []int64 // the different sizes of those answers, and of the front page; see okSize
	Secret      uint32  // requests with a password or token in the URL
	Login       uint32
}

func (s *PathStat) merge(o *PathStat) {
	s.Req += o.Req
	s.E4 += o.E4
	s.E5 += o.E5
	s.Bytes += o.Bytes
	s.LatUS += o.LatUS
	s.LatN += o.LatN
	s.ProbeOK += o.ProbeOK
	for _, n := range o.OKSizes {
		s.noteSize(n)
	}
	s.Secret += o.Secret
	s.Login += o.Login
}

const (
	sizeHead  = -1 // a HEAD request, which sends no content
	sizePart  = -2 // a part of the file, whose size the visitor chose
	sizeNone  = -3 // the log does not say
	manySizes = 6
)

// okSize is the size of a successful answer, as far as it says something
// about the page.
func okSize(r *parse.Record) int64 {
	switch {
	case r.Status == 206:
		return sizePart
	case r.Method == "HEAD":
		return sizeHead
	case r.Threat&parse.Unsized != 0:
		return sizeNone
	}
	return r.Bytes
}

func (s *PathStat) noteSize(n int64) {
	if len(s.OKSizes) < manySizes && !slices.Contains(s.OKSizes, n) {
		s.OKSizes = append(s.OKSizes[:len(s.OKSizes):len(s.OKSizes)], n)
	}
}

type (
	IPRow struct {
		K string
		IPStat
	}
	PathRow struct {
		K string
		PathStat
	}
	NetRow struct {
		K string
		NetStat
	}
	KV struct {
		K string
		N uint32
	}
)

// Dims is the compact, stored form of maps: the top entries of each kind.
type Dims struct {
	Nets                              []NetRow // only per minute
	NetsTypical                       uint32   // addresses in a typical busy range
	IPs                               []IPRow
	Paths                             []PathRow
	Agents, Refs, Codes, Meths, Hosts []KV
	Rest                              []KV // requests by country, of the clients not listed in IPs
}

type maps struct {
	max                               int
	ips                               map[string]*IPStat
	paths                             map[string]*PathStat
	agents, refs, codes, meths, hosts map[string]uint32
	nets                              map[string]*NetStat // nil in hour maps
	rest                              map[string]uint32
	how                               *sealing // which addresses to hold on to; nil in passing sums
}

func newMaps(max int) *maps {
	return &maps{max, map[string]*IPStat{}, map[string]*PathStat{}, map[string]uint32{}, map[string]uint32{}, map[string]uint32{}, map[string]uint32{}, map[string]uint32{}, nil, map[string]uint32{}, nil}
}

// joinNames adds the names in b that a does not have yet.
func joinNames(a, b string) string {
	if b == "" || a == b || len(a) > 100 {
		return a
	}
	for _, x := range strings.Split(b, ", ") {
		if !slices.Contains(strings.Split(a, ", "), x) {
			a = strings.TrimPrefix(a+", "+x, ", ")
		}
	}
	return a
}

func bump(m map[string]uint32, k string, n uint32) {
	if _, ok := m[k]; !ok {
		if len(m) >= minKeys {
			prune(m)
		}
		k = strings.Clone(k)
	}
	m[k] += n
}

func prune(m map[string]uint32) {
	for lim := uint32(1); len(m) > minKeys*3/4; lim *= 2 {
		for k, v := range m {
			if v <= lim {
				delete(m, k)
			}
		}
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

var codeStr = func() (a [1000]string) {
	for i := range a {
		a[i] = string([]byte{byte('0' + i/100), byte('0' + i/10%10), byte('0' + i%10)})
	}
	return
}()

func (m *maps) ip(k string) *IPStat {
	s := m.ips[k]
	if s == nil {
		if len(m.ips) >= m.max {
			for lim := uint32(1); len(m.ips) > m.max*3/4; lim *= 2 {
				for k, v := range m.ips {
					// Someone who sends requests from thousands of addresses must
					// not be able to push out the ones that matter.
					if v.Req <= lim && (lim > 1<<16 || v.Attacks() == 0 && (m.how == nil || !m.how.keep(k))) {
						delete(m.ips, k)
					}
				}
			}
		}
		s = &IPStat{}
		m.ips[strings.Clone(k)] = s
	}
	return s
}

func (m *maps) path(k string) *PathStat {
	s := m.paths[k]
	if s == nil {
		if len(m.paths) >= m.max {
			for lim := uint32(1); len(m.paths) > m.max*3/4; lim *= 2 {
				for k, v := range m.paths {
					if v.Req <= lim && (lim > 1<<16 || v.ProbeOK == 0) {
						delete(m.paths, k)
					}
				}
			}
		}
		s = &PathStat{}
		m.paths[strings.Clone(k)] = s
	}
	return s
}

func fullURI(r *parse.Record) string {
	if r.Query == "" {
		return r.Path
	}
	return r.Path + "?" + r.Query
}

func refHost(ref, self string) string {
	i := strings.Index(ref, "://")
	if i < 0 {
		return ""
	}
	h := ref[i+3:]
	if j := strings.IndexAny(h, "/?#"); j >= 0 {
		h = h[:j]
	}
	if h == self {
		return ""
	}
	return clip(h, 100)
}

func (m *maps) add(r *parse.Record, agent string) {
	s := m.ip(r.IP)
	s.Req++
	s.Bytes += r.Bytes
	switch {
	case r.Status >= 500:
		s.E5++
	case r.Status >= 400:
		s.E4++
		if r.Status == 404 {
			s.N404++
		}
	}
	if r.Method != "GET" {
		s.NonGet++
	}
	if r.Threat&parse.Login != 0 {
		s.Login++
	}
	s.Bot = r.Threat&parse.Bot != 0
	ok := r.Status >= 200 && r.Status < 300
	if r.Threat&parse.Verb != 0 {
		s.Threat[oddVerb]++
		if !strings.Contains(s.Verbs, r.Method) && len(s.Verbs) < 60 {
			s.Verbs = strings.TrimPrefix(s.Verbs+", "+clip(r.Method, 16), ", ")
		}
	}
	if r.Threat&parse.Pair != 0 {
		s.Threat[oddPair]++
	}
	if r.Threat&parse.Alien != 0 {
		s.Threat[oddTech]++
		s.Asked = joinNames(s.Asked, askedNames(r))
		if s.AskedFor == "" {
			s.AskedFor = strings.Clone(clip(r.Path, 120))
		}
	}
	if r.Threat&parse.Shift != 0 {
		s.Threat[oddShift]++
	}
	if r.Threat&parse.Odd != 0 {
		s.Threat[oddQuery]++
		if s.OddNote == "" {
			s.OddNote = clip(fullURI(r), 160) + " (" + r.Note + ")"
		}
	}
	if r.Threat>>parse.Spared&flaggable != 0 && r.Threat&flaggable == 0 {
		s.Spared++
	}
	if r.Threat&parse.Attack != 0 {
		for i := 0; i < nAttack; i++ {
			if r.Threat&(1<<i) != 0 {
				s.Threat[i]++
			}
		}
		if s.Sample == "" {
			s.Sample = strings.Clone(clip(fullURI(r), 200))
		}
		if r.Threat&parse.Half != 0 {
			s.Landed[landHalf]++
		}
		if ok {
			page := uint32(hash64(parse.PageName(r.Path)))
			if s.AttackOK == 0 {
				s.OKSize, s.OKSample, s.OKPage = r.Bytes, strings.Clone(clip(fullURI(r), 200)), page
			} else {
				s.OKVaries = s.OKVaries || s.OKSize != r.Bytes
				s.OKPages = s.OKPages || s.OKPage != page
			}
			if r.Threat&parse.Unsized != 0 {
				s.OKVaries = true // nobody can say that they were the same
			}
			s.AttackOK++
			s.OKWhat |= r.Threat & parse.Attack
			if r.Threat&parse.Landed != 0 {
				for i, k := range landKinds[:landHalf] {
					if r.Threat&k != 0 {
						s.Landed[i]++
					}
				}
			}
		}
	}
	if m.nets != nil {
		m.addNet(r)
	}
	p := m.path(clip(r.Path, 300))
	p.Req++
	p.Bytes += r.Bytes
	if r.Status >= 500 {
		p.E5++
	} else if r.Status >= 400 {
		p.E4++
	}
	if ok && r.Threat&parse.Probe != 0 && r.Method != "OPTIONS" {
		p.ProbeOK++
		p.noteSize(okSize(r))
	} else if r.Path == "/" && r.Query == "" && r.Method == "GET" && r.Status == 200 {
		p.noteSize(r.Bytes)
	}
	if r.Threat&parse.Secret != 0 {
		p.Secret++
	}
	if r.Threat&parse.Login != 0 {
		p.Login++
	}
	if r.LatencyUS >= 0 {
		p.LatUS += r.LatencyUS
		p.LatN++
	}
	bump(m.agents, agent, 1)
	if r.Referer != "" {
		if h := refHost(r.Referer, r.Host); h != "" {
			bump(m.refs, h, 1)
		}
	}
	bump(m.codes, codeStr[r.Status], 1)
	bump(m.meths, clip(r.Method, 16), 1)
	if r.Host != "" {
		bump(m.hosts, clip(r.Host, 100), 1)
	}
}

func (m *maps) mergeMaps(o *maps) {
	for k, v := range o.ips {
		m.ip(k).merge(v)
	}
	for k, v := range o.paths {
		m.path(k).merge(v)
	}
	for _, p := range [][2]map[string]uint32{{m.agents, o.agents}, {m.refs, o.refs}, {m.codes, o.codes}, {m.meths, o.meths}, {m.hosts, o.hosts}, {m.rest, o.rest}} {
		for k, v := range p[1] {
			bump(p[0], k, v)
		}
	}
}

func (m *maps) mergeDims(d *Dims) {
	for i := range d.IPs {
		m.ip(d.IPs[i].K).merge(&d.IPs[i].IPStat)
	}
	for i := range d.Paths {
		m.path(d.Paths[i].K).merge(&d.Paths[i].PathStat)
	}
	for _, p := range []struct {
		m map[string]uint32
		k []KV
	}{{m.agents, d.Agents}, {m.refs, d.Refs}, {m.codes, d.Codes}, {m.meths, d.Meths}, {m.hosts, d.Hosts}, {m.rest, d.Rest}} {
		for _, kv := range p.k {
			bump(p.m, kv.K, kv.N)
		}
	}
}

// topKV returns the n largest entries, ties broken by name.
func topKV(m map[string]uint32, n int) []KV {
	a := make([]KV, 0, len(m))
	for k, v := range m {
		a = append(a, KV{k, v})
	}
	slices.SortFunc(a, func(x, y KV) int {
		if x.N != y.N {
			return int(int64(y.N) - int64(x.N))
		}
		return strings.Compare(x.K, y.K)
	})
	if len(a) > n {
		a = slices.Clone(a[:n])
	}
	return a
}

func ipBadness(s *IPStat) uint32 {
	return s.Attacks()*3 + s.Threat[oddQuery]*3 + s.Threat[oddVerb]*3 + s.Threat[oddTech]*3 + s.Spared + s.Login*2 + s.N404 + s.E5
}

func (m *maps) topIPs(n int, score func(*IPStat) uint32) []IPRow {
	type e struct {
		k string
		s *IPStat
		v uint32
	}
	a := make([]e, 0, len(m.ips))
	for k, s := range m.ips {
		if v := score(s); v > 0 {
			a = append(a, e{k, s, v})
		}
	}
	sort.Slice(a, func(i, j int) bool {
		if a[i].v != a[j].v {
			return a[i].v > a[j].v
		}
		return a[i].k < a[j].k
	})
	if len(a) > n {
		a = a[:n]
	}
	out := make([]IPRow, len(a))
	for i, x := range a {
		out[i] = IPRow{x.k, *x.s}
	}
	return out
}

func (m *maps) topPaths(n int, score func(*PathStat) uint32) []PathRow {
	a := make([]PathRow, 0, len(m.paths))
	for k, s := range m.paths {
		if score(s) > 0 {
			a = append(a, PathRow{k, *s})
		}
	}
	sort.Slice(a, func(i, j int) bool {
		x, y := score(&a[i].PathStat), score(&a[j].PathStat)
		if x != y {
			return x > y
		}
		return a[i].K < a[j].K
	})
	if len(a) > n {
		a = slices.Clone(a[:n])
	}
	return a
}

// compact keeps the busiest entries plus the most suspicious ones, so a quiet
// attacker is not hidden by busy visitors.
func (m *maps) compact(n int, how *sealing) *Dims {
	d := &Dims{}
	d.IPs = m.topIPs(n, func(s *IPStat) uint32 { return s.Req })
	seen := map[string]bool{}
	for _, r := range d.IPs {
		seen[r.K] = true
	}
	for _, r := range m.topIPs(n, ipBadness) {
		if !seen[r.K] {
			d.IPs = append(d.IPs, r)
			seen[r.K] = true
		}
	}
	if how != nil && len(m.ips) > len(d.IPs) {
		extra := 0
		for k, s := range m.ips {
			if !seen[k] && how.listed(k) {
				d.IPs = append(d.IPs, IPRow{k, *s})
				seen[k] = true
			}
		}
		for k, s := range m.ips {
			if !seen[k] && extra < 500 && how.keep(k) {
				d.IPs = append(d.IPs, IPRow{k, *s})
				seen[k] = true
				extra++
			}
		}
		for k, s := range m.ips {
			if how.country != nil && !seen[k] {
				bump(m.rest, how.country(k), s.Req)
			}
		}
	}
	d.Rest = topKV(m.rest, 300)
	d.Paths = m.topPaths(n, func(s *PathStat) uint32 { return s.Req })
	clear(seen)
	for _, r := range d.Paths {
		seen[r.K] = true
	}
	for _, r := range m.topPaths(n/2, func(s *PathStat) uint32 { return s.E5*2 + s.ProbeOK*50 + s.Secret + s.Login }) {
		if !seen[r.K] {
			d.Paths = append(d.Paths, r)
			seen[r.K] = true
		}
	}
	for k, s := range m.paths { // secrets that were served are never left out
		if s.ProbeOK > 0 && !seen[k] && len(d.Paths) < 2*n+300 && secretFile(k) {
			d.Paths = append(d.Paths, PathRow{k, *s})
		}
	}
	if m.nets != nil {
		d.Nets, d.NetsTypical = m.topNets(40)
	}
	d.Agents = topKV(m.agents, n/2)
	d.Refs = topKV(m.refs, n/2)
	d.Codes = topKV(m.codes, 60)
	d.Meths = topKV(m.meths, 20)
	d.Hosts = topKV(m.hosts, n/2)
	return d
}

// ---- unique visitor sketch (HyperLogLog, 2048 registers, about 2% error) ----

func hash64(s string) uint64 { // FNV-1a with a finaliser; stable across runs
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(s[i])) * 1099511628211
	}
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	return h ^ h>>33
}

type hll [2048]uint8

func (h *hll) add(k string) {
	x := hash64(k)
	i, r := x>>53, uint8(bits.LeadingZeros64(x<<11|1)+1)
	if r > 31 {
		r = 31
	}
	if r > h[i] {
		h[i] = r
	}
}

func (h *hll) sparse() []uint16 {
	var out []uint16
	for i, r := range h {
		if r > 0 {
			out = append(out, uint16(i)<<5|uint16(r))
		}
	}
	return out
}

func (h *hll) mergeSparse(s []uint16) {
	for _, v := range s {
		if r := uint8(v & 31); r > h[v>>5] {
			h[v>>5] = r
		}
	}
}

func (h *hll) count() int {
	const m = 2048.0
	sum, zero := 0.0, 0
	for _, r := range h {
		sum += math.Ldexp(1, -int(r))
		if r == 0 {
			zero++
		}
	}
	e := 0.7213 / (1 + 1.079/m) * m * m / sum
	if e <= 2.5*m && zero > 0 {
		e = m * math.Log(m/float64(zero))
	}
	return int(e + 0.5)
}

// ---- response time histogram ----

func latBucket(us int64) int {
	ms := float64(us) / 1000
	if ms <= 1 {
		return 0
	}
	b := 1 + int(math.Log(ms)/math.Log(latRatio))
	return min(b, latBkts-1)
}

// quantile returns milliseconds.
func quantile(h *[latBkts]uint32, q float64) float64 {
	var n uint64
	for _, v := range h {
		n += uint64(v)
	}
	if n == 0 {
		return 0
	}
	want := q * float64(n)
	cum := 0.0
	for i, v := range h {
		if v == 0 {
			continue
		}
		if cum+float64(v) >= want {
			lo, hi := 0.0, 1.0
			if i > 0 {
				lo, hi = math.Pow(latRatio, float64(i-1)), math.Pow(latRatio, float64(i))
			}
			return lo + (hi-lo)*(want-cum)/float64(v)
		}
		cum += float64(v)
	}
	return math.Pow(latRatio, latBkts-1)
}

// ---- time buckets ----

// Minute holds one minute's totals. The dimension detail is in m while its
// hour is open, and in D once sealed.
type Minute struct {
	Req, Bots, Login, Attack, Odd, Uniq uint32
	Alien                               uint32 // technology mismatches
	AlienOnly                           uint32 // of those, the ones not already counted as attack or odd
	NonGet                              uint32
	Unread                              uint32 // lines that could not be read
	UnreadEx                            string // one of them
	Changes                             []Change
	Bytes                               int64
	Class                               [6]uint32 // by status/100; 0 is "no status"
	Lat                                 *[latBkts]uint32
	LatN                                uint32
	Exp                                 float32 // expected requests, set by the detector
	Visitors                            []uint16
	D                                   *Dims
	m                                   *maps
}

func (m *Minute) ipRows() []IPRow {
	if m.m != nil {
		rows := m.m.compact(40, m.m.how.passing()).IPs
		seen := make(map[string]bool, len(rows))
		for i := range rows {
			seen[rows[i].K] = true
		}
		for k, s := range m.m.ips { // however busy the minute, no attacker is left out
			if s.Attacks() > 0 && !seen[k] {
				rows = append(rows, IPRow{k, *s})
			}
		}
		return rows
	}
	if m.D != nil {
		return m.D.IPs
	}
	return nil
}

func (m *Minute) unread(n int, example string) {
	m.Unread += uint32(n)
	if m.UnreadEx == "" {
		m.UnreadEx = strings.Clone(clip(example, 200))
	}
}

func (m *Minute) into(t *maps) {
	if m.m != nil {
		t.mergeMaps(m.m)
	} else if m.D != nil {
		t.mergeDims(m.D)
	}
}

func (m *Minute) visitorsInto(h *hll) {
	h.mergeSparse(m.Visitors)
	if m.m != nil {
		for k := range m.m.ips {
			h.add(k)
		}
	}
}

func (m *Minute) compact(how *sealing) {
	if m == nil || m.m == nil {
		return
	}
	var u hll
	m.visitorsInto(&u)
	m.Visitors = u.sparse()
	m.D = m.m.compact(40, how)
	m.m = nil
}

// Hour is the unit of storage: a segment file of requests, and a rollup.
type Hour struct {
	Start  int64 // Unix hours
	Min    [60]*Minute
	D      *Dims
	m      *maps  // nil when sealed
	segLen int64  // committed bytes of the segment file
	pend   []byte // encoded requests not yet in the segment
	pendN  int
	touch  int64
	rough  bool // detail was rebuilt from the rollup; see settle
	last   int  // minutes before this one have been compacted
}

func (h *Hour) add(r *parse.Record, agent string, how *sealing) {
	i := (r.Time / minuteMS) % 60
	m := h.Min[i]
	if m == nil {
		m = &Minute{m: newMaps(minKeys)}
		m.m.how = how
		m.m.nets = map[string]*NetStat{}
		h.Min[i] = m
	}
	if m.m == nil { // a late line for a minute that was already compacted
		m.m = newMaps(minKeys)
		m.m.how = how
		if m.D == nil {
			m.D = &Dims{} // the detector made this minute to note a silence
		}
		m.m.mergeDims(m.D)
		m.m.nets = map[string]*NetStat{}
		for i := range m.D.Nets {
			x := m.D.Nets[i].NetStat
			m.m.nets[m.D.Nets[i].K] = &x
		}
		m.D = nil
	}
	if h.last < int(i) {
		for j := h.last; j < int(i)-10; j++ {
			h.Min[max(j, 0)].compact(how)
		}
		h.last = max(h.last, int(i)-10)
	}
	m.Req++
	m.Bytes += r.Bytes
	c := r.Status / 100
	if c > 5 {
		c = 0
	}
	m.Class[c]++
	if r.Threat&parse.Bot != 0 {
		m.Bots++
	}
	if r.Threat&parse.Login != 0 {
		m.Login++
	}
	if r.Threat&parse.Attack != 0 {
		m.Attack++
	}
	if r.Method == parse.Unreadable {
		m.unread(1, r.Query)
	}
	if r.Threat&parse.Odd != 0 {
		m.Odd++
	}
	if r.Threat&parse.Alien != 0 {
		m.Alien++
		if r.Threat&(parse.Attack|parse.Odd) == 0 {
			m.AlienOnly++
		}
	}
	if r.Method != "GET" {
		m.NonGet++
	}
	if r.Change != "" && r.Threat&(parse.Shift|parse.Pair) != 0 {
		m.noteChange(r)
	}
	if r.LatencyUS >= 0 {
		if m.Lat == nil {
			m.Lat = new([latBkts]uint32)
		}
		m.Lat[latBucket(r.LatencyUS)]++
		m.LatN++
	}
	m.m.add(r, agent)
	m.Uniq = max(m.Uniq, uint32(len(m.m.ips)))
	h.m.add(r, agent)
}

// compactHour turns the working maps into their stored form.
func (h *Hour) compactHour(how *sealing) {
	for _, m := range h.Min {
		m.compact(how)
	}
	h.D = h.m.compact(300, how)
	h.m = nil
}
