package engine

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Silence stops one rule from raising alerts about one address for a while.
// It is the small alternative to the whitelist, which ignores everything an
// address does, for ever. The requests keep their rating.
type Silence struct {
	Rule  string `json:"rule"`
	IP    string `json:"ip"`
	From  int64  `json:"from"`  // ms
	Until int64  `json:"until"` // ms
}

const maxSilence = 90 * 24 * hourMS

func (s *Settings) silenced(rule, ip string, at int64) bool {
	return slices.ContainsFunc(s.Silences, func(x Silence) bool {
		return x.Rule == rule && x.IP == ip && at >= x.From && at < x.Until
	})
}

func (s *Settings) checkSilences() error {
	out := []Silence{}
	for _, x := range s.Silences {
		a, err := netip.ParseAddr(strings.TrimSpace(x.IP))
		if err != nil {
			return fmt.Errorf("silence: %q is not an address", x.IP)
		}
		x.IP = a.Unmap().String()
		if !slices.ContainsFunc(Catalog, func(r RuleInfo) bool { return r.ID == x.Rule && r.Client }) {
			return fmt.Errorf("silence: rule %q cannot be silenced for one address", x.Rule)
		}
		if x.Until <= x.From || x.Until-x.From > maxSilence {
			return errors.New("silence: the end must come after the start, and at most 90 days later")
		}
		out = append(out, x)
	}
	if len(out) > 500 {
		return errors.New("there can be at most 500 silences")
	}
	s.Silences = out
	return nil
}

// SilenceRule silences rules for one address for some days, or with days 0
// ends their silence.
func (e *Engine) SilenceRule(rules []string, ip string, days int) error {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return fmt.Errorf("%q is not an address", ip)
	}
	ip = a.Unmap().String()
	if days < 0 || days > 90 || len(rules) == 0 {
		return errors.New("choose a rule, and between 1 and 90 days")
	}
	now := time.Now().UnixMilli()
	s := e.Settings()
	var l []Silence
	for _, x := range s.Silences {
		over := x.Until < now-int64(s.RetentionDays)*24*hourMS // not needed for the history either
		if !over && !(x.IP == ip && x.Until > now && slices.Contains(rules, x.Rule)) {
			l = append(l, x)
		} else if !over && x.From < now-minuteMS { // the past keeps the choice made then
			x.Until = now
			l = append(l, x)
		}
	}
	if days > 0 {
		for _, r := range rules {
			l = append(l, Silence{r, ip, now, now + int64(days)*24*hourMS})
		}
	}
	s.Silences = l
	return e.SetSettings(s)
}
