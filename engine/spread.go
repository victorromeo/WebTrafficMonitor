package engine

import (
	"fmt"
	"slices"

	"webtrafficmonitor/parse"
)

// An attacker who takes another address for every request stays below every
// limit that counts by address. spread adds up what the whole site receives,
// over an hour and over a day, leaving out clients that have an alert of
// their own.
type spread struct {
	at    [day]int64 // minutes
	n     [day]uint32
	who   map[string]int64 // visitors, and the minute they were last seen
	hours []uint32         // what earlier hours had, up to a week, incidents left out
	hour  int64            // the hour being added up
	sum   uint32
	hot   int // hours an incident has lasted
}

const (
	spreadMin  = 30 // attack requests in an hour
	spreadDays = 72 // hours until an incident counts as normal
	maxSpread  = 20_000
)

// serious are the attacks that count here. Probes for files and scanners that
// give their name reach every site all day.
const serious = parse.SQLi | parse.XSS | parse.Traversal | parse.RCE

func (x *spread) sums(t int64) (hour, dayLong uint32) {
	for i, at := range x.at {
		if at > t-day && at <= t {
			dayLong += x.n[i]
			if at > t-60 {
				hour += x.n[i]
			}
		}
	}
	return
}

// usual is the average of the earlier hours, once there is a day of them.
func (x *spread) usual() float64 {
	if len(x.hours) < 24 {
		return 0
	}
	n := 0.
	for _, v := range x.hours {
		n += float64(v)
	}
	return n / float64(len(x.hours))
}

func (e *Engine) stepSpread(s *Source, d *detector, t int64, m *Minute, hit map[string]bool, partial bool) {
	x := &d.spread
	if x.who == nil {
		x.who, x.hour = map[string]int64{}, t/60
	}
	if !partial && t/60 != x.hour { // close the hour, and any that were empty
		for h := x.hour; h < t/60 && h < x.hour+7*24; h++ {
			if d.open["spread"] != nil && x.hot < spreadDays {
				x.hot++
			} else {
				if len(x.hours) >= 7*24 {
					x.hours = slices.Delete(x.hours, 0, 1)
				}
				x.hours = append(x.hours, x.sum)
				if d.open["spread"] == nil {
					x.hot = 0
				}
			}
			x.sum = 0
		}
		x.hour = t / 60
		for k, at := range x.who {
			if at <= t-day {
				delete(x.who, k)
			}
		}
	}
	n, kinds, sample := uint32(0), map[string]uint32{}, ""
	if m != nil {
		many := d.open["distributed"]
		for _, r := range m.ipRows() {
			if d.trust.has(r.K) || d.open["client:"+r.K] != nil || many != nil && many.signals[r.K] > 0 {
				continue
			}
			k := uint32(0)
			for i := range nAttack {
				if v := r.Threat[i]; v > 0 && parse.ThreatNames[i].T&serious != 0 {
					k += v
					kinds[lowerFirst(parse.ThreatNames[i].Name)] += v
				}
			}
			if k == 0 {
				continue
			}
			n += k
			sample = r.Sample
			if v := visitor(r.K); len(x.who) < maxSpread || x.who[v] > 0 {
				x.who[v] = t
			}
		}
	}
	if n == 0 && d.open["spread"] == nil {
		return // what was not enough a minute ago is not enough now
	}
	i := t % day
	at, was := x.at[i], x.n[i]
	x.at[i], x.n[i] = t, n
	hour, long := x.sums(t)
	if partial { // this minute will come again when it is complete
		x.at[i], x.n[i] = at, was
	} else {
		x.sum += n
	}
	if n == 0 {
		return
	}
	tune := d.set.tuning("spread")
	least := spreadMin
	if tune.Min > 0 {
		least = max(int(tune.Min), 1)
	}
	_, ratio := d.factors()
	if tune.Sensitivity != "" {
		_, ratio = factorsOf(tune.Sensitivity)
	}
	usual := x.usual()
	span, got, normal := "an hour", hour, usual
	if float64(hour) < max(float64(least), 1.5*ratio*usual) {
		if float64(long) < max(5*float64(least), ratio*24*usual) {
			return
		}
		span, got, normal = "24 hours", long, 24*usual
	}
	if d.open["attacks"] != nil && d.open["spread"] == nil {
		return // the surge has an alert of its own
	}
	hit["spread"] = true
	a := e.raise(s, d, "spread", t, Alert{Rules: []string{"spread"}, Kind: "attacks", Metric: "attacks", Severity: "warning", Title: "Attack spread over many requests or addresses", Peak: float64(got), Expected: normal,
		Detail: fmt.Sprintf("%s attack requests in %s, each from a client that sent too few to be reported by itself. About %s is normal.", num(float64(got)), span, num(normal)),
		Advice: "Someone keeps changing address to stay inconspicuous. Look at the requests of this kind, check the ones that were answered with success, and rate-limit or filter the pages they aim at."})
	if a.kinds == nil {
		a.kinds = map[string]uint32{}
	}
	for k, v := range kinds {
		a.kinds[k] += v
	}
	var l string
	for i, kv := range topKV(a.kinds, 4) {
		if i > 0 {
			l += ", "
		}
		l += kv.K
	}
	a.Evidence = []string{fmt.Sprintf("From %s in 24 hours: %s", count(uint32(len(x.who)), "visitor"), l), "Most recent example: " + sample}
}
