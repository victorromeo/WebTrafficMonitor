package engine

import (
	"fmt"
	"slices"
	"strings"

	"webtrafficmonitor/parse"
)

// pairs links addresses from unrelated networks that act together. Two
// things give them away:
//   - one address keeps requesting the same rare pages that another asked for
//     moments earlier, pages that nobody else asks for;
//   - one account alternates between the two within minutes.
//
// It only remembers the recent past and starts afresh with the program.
type pairs struct {
	n        int64
	cur, old map[uint64]*rarePage
	leaders  map[string]*following
	clients  map[string]*recentClient
	accounts map[string]*hopping
}

type rarePage struct {
	first, last string // the first client, and the latest one
	at          int64  // when the latest one asked
	many        bool   // more than two clients have asked, so it is not rare
	second      string
}

type following struct {
	links     int
	slots     []int64
	followers map[string]int
	last      int64
	example   string
}

type recentClient struct {
	n    int
	last int64
}

type hopping struct {
	ip    string
	other string
	at    int64
	hops  []int64
}

const (
	pairLag    = 120_000 // ms between the two requests
	pairWindow = 10 * minuteMS
	pairLinks  = 5
	pairSlots  = 4 // separate moments, so one shared page load is not enough
	pairWarm   = 2000
	pageMemory = 100_000
)

var static = []string{".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".map", ".avif", ".mp4", ".txt", ".xml", ".json"}

func isStatic(p string) bool {
	i := strings.LastIndexByte(p, '.')
	return i >= 0 && len(p)-i <= 6 && slices.Contains(static, strings.ToLower(p[i:]))
}

func near(a, b, lim int64) bool { return a-b <= lim && b-a <= lim }

// check returns "pair|addresses|explanation" for a request that belongs to
// such a pair, or "".
func (ps *pairs) check(r *parse.Record) string {
	if ps.cur == nil {
		*ps = pairs{cur: map[uint64]*rarePage{}, leaders: map[string]*following{}, clients: map[string]*recentClient{}, accounts: map[string]*hopping{}}
	}
	ps.n++
	if ps.n%20_000 == 0 {
		ps.sweep(r.Time)
	}
	if r.User != "" && r.Status < 400 {
		if s := ps.account(r); s != "" {
			return s
		}
	}
	if isStatic(r.Path) {
		return ""
	}
	c := ps.clients[r.IP]
	if c == nil || !near(r.Time, c.last, pairWindow) {
		c = &recentClient{}
		ps.clients[strings.Clone(r.IP)] = c
	}
	c.n++
	c.last = r.Time

	fp := hash64(r.Path + "?" + r.Query)
	pg := ps.cur[fp]
	if pg == nil {
		if pg = ps.old[fp]; pg == nil {
			pg = &rarePage{first: strings.Clone(r.IP)}
			pg.last, pg.at = pg.first, r.Time
		}
		if len(ps.cur) >= pageMemory {
			ps.old, ps.cur = ps.cur, map[uint64]*rarePage{}
		}
		ps.cur[fp] = pg
		if pg.at == r.Time && pg.last == r.IP {
			return ""
		}
	}
	prev, at := pg.last, pg.at
	if r.IP != pg.first && r.IP != pg.second {
		if pg.second == "" {
			pg.second = strings.Clone(r.IP)
		} else {
			pg.many = true
		}
	}
	if prev != r.IP {
		pg.last = strings.Clone(r.IP)
	}
	pg.at = r.Time
	if pg.many || prev == r.IP || !near(r.Time, at, pairLag) || network(prev) == network(r.IP) {
		return ""
	}
	// Whoever was first in this pair stays the leader.
	lead, follow := prev, r.IP
	if f := ps.leaders[follow]; f != nil && f.followers[lead] > 0 {
		return ""
	}
	f := ps.leaders[lead]
	if f == nil || !near(r.Time, f.last, pairWindow) {
		f = &following{followers: map[string]int{}}
		ps.leaders[lead] = f
	}
	f.links++
	f.last = r.Time
	if len(f.followers) < 50 || f.followers[follow] > 0 {
		f.followers[strings.Clone(follow)]++
	}
	if slot := r.Time / 10_000; !slices.Contains(f.slots, slot) && len(f.slots) < 20 {
		f.slots = append(f.slots, slot)
	}
	if ps.n < pairWarm || f.links < pairLinks || len(f.slots) < pairSlots {
		return ""
	}
	// Most of what the followers do must be following.
	did := 0
	for ip := range f.followers {
		if x := ps.clients[ip]; x != nil {
			did += x.n
		}
	}
	if f.links*2 < did {
		return ""
	}
	who := follow
	if n := len(f.followers); n > 1 {
		who = fmt.Sprintf("%s and %d other addresses", follow, n-1)
	}
	return fmt.Sprintf("pair|%s|%s repeats requests that %s made up to 2 minutes earlier, for pages nobody else asks for (%d so far)", lead, who, lead, f.links)
}

func (ps *pairs) account(r *parse.Record) string {
	h := ps.accounts[r.User]
	if h == nil {
		if len(ps.accounts) > maxAccounts {
			ps.accounts = map[string]*hopping{}
		}
		h = &hopping{ip: strings.Clone(r.IP), at: r.Time}
		ps.accounts[strings.Clone(r.User)] = h
		return ""
	}
	if h.ip != r.IP && network(h.ip) != network(r.IP) {
		if near(r.Time, h.at, pairWindow/2) {
			h.hops = append(h.hops, r.Time)
		}
		h.other = h.ip
	}
	if h.ip != r.IP {
		h.ip = strings.Clone(r.IP)
	}
	h.at = r.Time
	h.hops = slices.DeleteFunc(h.hops, func(t int64) bool { return !near(r.Time, t, pairWindow) })
	// Moving from Wi-Fi to mobile is one or two hops. Going back and forth
	// is two places at once.
	if len(h.hops) < 4 || h.other == "" {
		return ""
	}
	a, b := h.ip, h.other
	if a > b {
		a, b = b, a
	}
	return fmt.Sprintf("pair|%s and %s|account %q is being used from %s and %s at the same time", a, b, clip(r.User, 40), a, b)
}

func (ps *pairs) sweep(now int64) {
	for k, f := range ps.leaders {
		if !near(now, f.last, pairWindow) {
			delete(ps.leaders, k)
		}
	}
	for k, c := range ps.clients {
		if !near(now, c.last, pairWindow) {
			delete(ps.clients, k)
		}
	}
}
