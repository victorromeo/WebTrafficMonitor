package engine

import (
	"net/netip"
	"slices"

	"webtrafficmonitor/parse"
)

// Every request has a level, worked out when it is shown.
const (
	LevelOK          = iota
	LevelPotential   // looks ordinary, but its address also sent suspicious traffic
	LevelSuspicious  // matched a detection itself, or was part of an attack
	LevelBlacklisted // its address is on a blacklist
	LevelWhitelisted // its address is on the whitelist, so it is ignored
	LevelIgnored     // it matched a detection that the settings switch off or except
	nLevels
)

// SeverityNames are the words shown for the severities.
var SeverityNames = map[string]string{"critical": "Critical", "warning": "Issue", "info": "Risk"}

// flaggable are the findings that make one request suspicious.
const flaggable = parse.Attack | parse.Odd | parse.Shift | parse.Verb | parse.Pair | parse.Alien

type mark struct {
	hour int64
	what parse.Threat
}

const (
	maxSuspects = 100_000
	maxMarks    = 200
)

// suspect remembers that an address sent something suspicious in an hour.
func (e *Engine) suspect(ip string, hour int64, what parse.Threat) {
	if what &= flaggable; what == 0 {
		return
	}
	l := e.suspects[ip]
	for i := len(l) - 1; i >= 0; i-- {
		if l[i].hour == hour {
			l[i].what |= what
			return
		}
	}
	if l == nil {
		if len(e.suspects) >= maxSuspects {
			e.forgetSuspects()
		}
		ip = string([]byte(ip)) // do not keep the whole log line alive
	} else if len(l) >= maxMarks {
		l = l[1:]
	}
	e.suspects[ip] = append(l, mark{hour, what})
}

// forgetSuspects makes room by dropping the addresses that have been quiet the
// longest, about a quarter of them.
func (e *Engine) forgetSuspects() {
	last := make(map[string]int64, len(e.suspects))
	for ip, l := range e.suspects {
		at := l[0].hour
		for _, m := range l {
			at = max(at, m.hour)
		}
		last[ip] = at
	}
	forgetOldest(last)
	// Many can share the oldest hour. Keep at least half of all.
	for ip := range e.suspects {
		if _, ok := last[ip]; !ok && len(e.suspects) > maxSuspects/2 {
			delete(e.suspects, ip)
		}
	}
}

func threatBits(s *IPStat) (t parse.Threat) {
	for i, n := range s.Threat {
		if n > 0 {
			t |= parse.ThreatNames[i].T
		}
	}
	if s.Spared > 0 {
		t |= 1 << parse.Spared
	}
	return
}

// findSuspects works them out again from the stored summaries.
func (e *Engine) findSuspects() {
	e.suspects = map[string][]mark{}
	for _, s := range e.sources {
		for k, h := range s.hours {
			if h.m != nil {
				for ip, x := range h.m.ips {
					e.suspect(ip, k, threatBits(x))
				}
			} else if h.D != nil {
				for i := range h.D.IPs {
					e.suspect(h.D.IPs[i].K, k, threatBits(&h.D.IPs[i].IPStat))
				}
			}
		}
	}
}

// sealing is what is needed to boil detail down without losing addresses
// that matter.
type sealing struct {
	country func(string) string
	keep    func(string) bool
	listed  func(string) bool // on the blacklist: always kept
}

// passing is for a minute that stays open, so nothing has to be counted
// for later.
func (s *sealing) passing() *sealing {
	if s == nil {
		return nil
	}
	return &sealing{nil, s.keep, s.listed}
}

func (e *Engine) sealing() *sealing {
	listed := func(ip string) bool { return e.black.Load().find(ip) != "" }
	return &sealing{e.country, func(ip string) bool { return e.suspects[ip] != nil || e.white.has(ip) || listed(ip) }, listed}
}

type charge struct {
	from, to int64 // ms
	net      netip.Prefix
}

type person struct {
	trusted bool
	black   string
	marks   []mark
	charges []charge
}

// rater rates requests. It is built for one query, with the lock held.
type rater struct {
	e      *Engine
	trust  *trustSet
	mask   parse.Threat
	reach  int64 // hours
	direct map[string][]charge
	nets   []charge
	seen   map[string]*person
	free   bool // the caller does not hold the lock
}

func (e *Engine) rater() *rater {
	r := &rater{e: e, trust: e.set.trusted(), reach: int64(e.set.SuspectHours), direct: map[string][]charge{}, seen: map[string]*person{}}
	for _, t := range parse.ThreatNames {
		if !e.set.tuning(ruleOf(t.Key)).Off {
			r.mask |= t.T
		}
	}
	r.mask &= flaggable
	// Floods and password guessing consist of requests that look ordinary
	// one by one, so the alerts count as well.
	for _, s := range e.sources {
		for _, a := range s.alerts {
			c := charge{from: a.Start, to: a.Last + minuteMS}
			if a.Kind == "client" && a.Client != "" {
				r.direct[a.Client] = append(r.direct[a.Client], c)
			} else if a.Kind == "range" && a.Severity == "critical" {
				if p, err := netip.ParsePrefix(a.Client); err == nil {
					c.net = p
					r.nets = append(r.nets, c)
				}
			}
		}
	}
	return r
}

func (r *rater) who(ip string) *person {
	p := r.seen[ip]
	if p == nil {
		p = &person{}
		if p.trusted = r.trust.has(ip); !p.trusted {
			if r.free {
				r.e.mu.RLock()
			}
			p.black, p.marks, p.charges = r.e.black.Load().find(ip), slices.Clone(r.e.suspects[ip]), r.direct[ip]
			if r.free {
				r.e.mu.RUnlock()
			}
			if len(r.nets) > 0 {
				if a, err := netip.ParseAddr(ip); err == nil {
					for _, c := range r.nets {
						if c.net.Contains(a) {
							p.charges = append(p.charges[:len(p.charges):len(p.charges)], c)
						}
					}
				}
			}
		}
		r.seen[ip] = p
	}
	return p
}

// level rates one request.
func (r *rater) level(ip string, what parse.Threat, at int64) int {
	p := r.who(ip)
	switch {
	case p.trusted:
		return LevelWhitelisted
	case p.black != "":
		return LevelBlacklisted
	case what&r.mask != 0:
		return LevelSuspicious
	}
	for _, c := range p.charges {
		if at >= c.from && at < c.to {
			return LevelSuspicious
		}
	}
	if r.ignored(what) {
		return LevelIgnored
	}
	if r.near(p, at) {
		return LevelPotential
	}
	return LevelOK
}

// ignored says whether something was found that the settings silence.
func (r *rater) ignored(what parse.Threat) bool {
	return what>>parse.Spared&flaggable != 0 || what&flaggable&^r.mask != 0
}

func (r *rater) near(p *person, at int64) bool {
	h := floorDiv(at, hourMS)
	for _, m := range p.marks {
		if m.what&r.mask != 0 && h-m.hour <= r.reach && m.hour-h <= r.reach {
			return true
		}
	}
	for _, c := range p.charges {
		if at >= c.from-r.reach*hourMS && at < c.to+r.reach*hourMS {
			return true
		}
	}
	return false
}

// worst is the highest level an address reaches in a period.
func (r *rater) worst(s *IPStat, ip string, from, to int64) int {
	p := r.who(ip)
	switch {
	case p.trusted:
		return LevelWhitelisted
	case p.black != "":
		return LevelBlacklisted
	case threatBits(s)&r.mask != 0:
		return LevelSuspicious
	}
	for _, c := range p.charges {
		if c.from < to && c.to > from {
			return LevelSuspicious
		}
	}
	if r.ignored(threatBits(s)) {
		return LevelIgnored
	}
	if len(p.marks) > 0 && (r.near(p, from) || r.near(p, to)) {
		return LevelPotential
	}
	return LevelOK
}

// split divides what one address did in a short period over the levels.
func (r *rater) split(row *IPRow, from, to int64, out *[nLevels]uint32) {
	l := r.level(row.K, 0, from)
	if to-from > minuteMS && l == LevelPotential {
		for _, c := range r.who(row.K).charges {
			if c.from < to && c.to > from {
				l = LevelSuspicious
			}
		}
	}
	if l == LevelOK || l == LevelPotential {
		n, off := uint32(0), row.Spared
		for i, t := range parse.ThreatNames {
			if t.T&r.mask != 0 {
				n += row.Threat[i]
			} else if t.T&flaggable != 0 {
				off += row.Threat[i]
			}
		}
		n = min(n, row.Req)
		off = min(off, row.Req-n)
		out[LevelSuspicious] += n
		out[LevelIgnored] += off
		out[l] += row.Req - n - off
		return
	}
	out[l] += row.Req
}

// risks adds the levels of [f, t) in minutes to the points of a summary.
func (r *rater) risks(s *Source, f, t, step int64, pts []Point) {
	part := func(at, end int64, req uint32, rows []IPRow) {
		var x [nLevels]uint32
		for i := range rows {
			r.split(&rows[i], at*minuteMS, end*minuteMS, &x)
		}
		p := &pts[(at-f)/step]
		rest := req
		for i := LevelPotential; i < nLevels; i++ {
			n := min(x[i], rest)
			p.Risk[i] += n
			rest -= n
		}
		p.Risk[0] += rest
	}
	for k, h := range s.hours {
		a, b := k*60, k*60+60
		if a >= t || b <= f {
			continue
		}
		if step >= 60 && a >= f && b <= t && h.D != nil {
			n := uint32(0)
			for _, m := range h.Min {
				if m != nil {
					n += m.Req
				}
			}
			part(a, b, n, h.D.IPs)
			continue
		}
		for i, m := range h.Min {
			if x := a + int64(i); m != nil && m.Req > 0 && x >= f && x < t {
				part(x, x+1, m.Req, m.ipRows())
			}
		}
	}
}
