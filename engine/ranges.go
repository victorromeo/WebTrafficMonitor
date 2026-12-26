package engine

import (
	"cmp"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"strings"

	"webtrafficmonitor/parse"
)

// NetStat is what one network range did in a minute. Ranges are the first
// three numbers of an IPv4 address (a /24), or an IPv6 /48.
type NetStat struct {
	Seen [4]uint64 // which addresses; exact for IPv4, hashed for IPv6
	Req  uint32
	Bad  uint32 // refused, missing, login, attack or unusual requests
}

func ones(b *[4]uint64) (n int) {
	for _, x := range b {
		n += bits.OnesCount64(x)
	}
	return
}

// netOf returns an address's range and its place in it.
func netOf(ip string) (string, uint8, bool) {
	if i := strings.LastIndexByte(ip, '.'); i > 0 && strings.IndexByte(ip, ':') < 0 {
		n := 0
		for _, c := range ip[i+1:] {
			if c < '0' || c > '9' {
				return "", 0, false
			}
			n = n*10 + int(c-'0')
			if n > 255 {
				return "", 0, false
			}
		}
		return ip[:i], uint8(n), true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() {
		return "", 0, false
	}
	p, _ := a.Prefix(48)
	return p.String(), uint8(hash64(ip)), true
}

func cidr(key string) string {
	if strings.Contains(key, "/") {
		return key
	}
	return key + ".0/24"
}

func (m *maps) addNet(r *parse.Record) {
	k, i, ok := netOf(r.IP)
	if !ok {
		return
	}
	n := m.nets[k]
	if n == nil {
		if len(m.nets) >= minKeys {
			for k, v := range m.nets {
				if v.Bad == 0 && v.Req < 3 {
					delete(m.nets, k)
				}
			}
			if len(m.nets) >= minKeys {
				return
			}
		}
		n = &NetStat{}
		m.nets[strings.Clone(k)] = n
	}
	n.Seen[i>>6] |= 1 << (i & 63)
	n.Req++
	if r.Threat&(parse.Attack|parse.Odd|parse.Verb|parse.Alien|parse.Login) != 0 || r.Status == 401 || r.Status == 403 || r.Status == 404 || r.Status == 429 {
		n.Bad++
	}
}

// topNets keeps the ranges with the most addresses or the worst behaviour,
// and how many addresses the 95th percentile range had.
func (m *maps) topNets(n int) ([]NetRow, uint32) {
	a := make([]NetRow, 0, len(m.nets))
	for k, v := range m.nets {
		a = append(a, NetRow{k, *v})
	}
	if len(a) == 0 {
		return nil, 0
	}
	slices.SortFunc(a, func(x, y NetRow) int {
		return cmp.Or(cmp.Compare(ones(&y.Seen), ones(&x.Seen)), cmp.Compare(y.Bad, x.Bad), strings.Compare(x.K, y.K))
	})
	typ := uint32(ones(&a[len(a)/20].Seen))
	if len(a) < 20 {
		typ = 1 // too few ranges to say what is typical
	}
	if len(a) > n {
		rest := a[n:]
		slices.SortFunc(rest, func(x, y NetRow) int { return cmp.Or(cmp.Compare(y.Bad, x.Bad), strings.Compare(x.K, y.K)) })
		a = slices.Clone(append(a[:n:n], rest[:min(len(rest), n)]...))
	}
	return a, typ
}

const netWindow = 10 // minutes

type netWin struct {
	at    [netWindow]int64
	st    [netWindow]NetStat
	usual float64 // slow average of addresses seen in a window
	since int64
	last  int64
}

func (w *netWin) sum(t int64) (n int, req, bad uint32) {
	var all [4]uint64
	for j := range w.at {
		if w.at[j] > t-netWindow && w.at[j] <= t {
			for i, x := range w.st[j].Seen {
				all[i] |= x
			}
			req += w.st[j].Req
			bad += w.st[j].Bad
		}
	}
	return ones(&all), req, bad
}

// stepRanges looks for many addresses from one range acting together. Each
// of them can stay under every limit that applies to a single client.
func (e *Engine) stepRanges(s *Source, d *detector, t int64, m *Minute, hit map[string]bool, partial bool) {
	if m == nil {
		return
	}
	var nets []NetRow
	typ := uint32(0)
	if m.m != nil {
		nets, typ = m.m.topNets(40)
	} else if m.D != nil {
		nets, typ = m.D.Nets, m.D.NetsTypical
	}
	need := max(d.set.RangeClients, int(typ)*3)
	wide := map[string]bool{}
	quiet := d.trust.quietNets(m)
	for _, r := range nets {
		w := d.nets[r.K]
		if w == nil {
			w = &netWin{since: t}
			d.nets[r.K] = w
		}
		w.at[t%netWindow], w.st[t%netWindow], w.last = t, r.NetStat.minus(quiet[r.K]), t
		n, req, bad := w.sum(t)
		c := cidr(r.K)
		if first, err := netip.ParsePrefix(c); err != nil || d.trust.covers(first) {
			continue
		}
		hostile := bad >= 20 && bad*10 >= req*3
		// Familiar ranges, such as an office or a mobile provider, need to be
		// well above their own normal. New ones only count once there is
		// enough history to know they are new.
		familiar := t-w.since > 60 && float64(n) < 3*w.usual
		if n >= need && !familiar && (hostile || t-d.first > 6*60) {
			k := "range:" + r.K
			hit[k] = true
			a := Alert{Rules: []string{"range"}, Kind: "range", Metric: "clients", Severity: "info", Client: c, Title: fmt.Sprintf("%d addresses from the range %s", n, c), Peak: float64(n), Expected: w.usual,
				Detail: fmt.Sprintf("%d different addresses from this range sent %d requests in 10 minutes. A typical range has %d at a time.", n, req, max(typ, 1)),
				Advice: "Look at what they request. If it is one operator, block the whole range rather than each address."}
			if hostile {
				a.Severity = "critical"
				a.Title = "Coordinated attack from the range " + c
				a.Detail = fmt.Sprintf("%d different addresses from this range sent %d requests in 10 minutes, and %d of those were refused, login attempts or otherwise suspicious.", n, req, bad)
			}
			a.Evidence = rangeExamples(m, r.K)
			e.raise(s, d, k, t, a)
		} else if hostile && !strings.Contains(r.K, "/") {
			wide[r.K[:strings.LastIndexByte(r.K, '.')]] = true
		}
		if !partial {
			if w.usual == 0 {
				w.usual = float64(n)
			}
			if d.open["range:"+r.K] == nil {
				w.usual += (float64(n) - w.usual) / 60
			} else { // slower while an incident lasts
				w.usual += (float64(n) - w.usual) / 600
			}
		}
	}
	// The same behaviour spread over neighbouring ranges (an IPv4 /16).
	for p := range wide {
		n, parts := 0, 0
		var req, bad uint32
		for k, w := range d.nets {
			if strings.HasPrefix(k, p+".") && t-w.last < netWindow && d.open["range:"+k] == nil {
				if a, b, c := w.sum(t); c*10 >= b*3 {
					n, parts, req, bad = n+a, parts+1, req+b, bad+c
				}
			}
		}
		if c := p + ".0.0/16"; parts >= 4 && n >= 2*need {
			hit["range:"+p] = true
			e.raise(s, d, "range:"+p, t, Alert{Rules: []string{"range"}, Kind: "range", Metric: "clients", Severity: "critical", Client: c, Title: "Coordinated attack from the range " + c, Peak: float64(n),
				Detail: fmt.Sprintf("%d addresses in %d neighbouring ranges sent %d requests in 10 minutes, and %d of those were refused, login attempts or otherwise suspicious.", n, parts, req, bad),
				Advice: "This is a large range. Rate-limit the pages it targets, and look up its owner before blocking all of it."})
		}
	}
	if !partial && t%60 == 0 {
		for k, w := range d.nets {
			if t-w.last > 2*day {
				delete(d.nets, k)
			}
		}
	}
}

func rangeExamples(m *Minute, key string) []string {
	var l []string
	for _, r := range m.ipRows() {
		if k, _, ok := netOf(r.K); ok && k == key && len(l) < 3 {
			l = append(l, r.K)
		}
	}
	if len(l) == 0 {
		return nil
	}
	return []string{"For example " + strings.Join(l, ", ")}
}
