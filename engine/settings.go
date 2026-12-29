package engine

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"webtrafficmonitor/parse"
)

// Rule is a user-defined threshold: Metric Op Value for Minutes in a row.
type Rule struct {
	Name     string  `json:"name"`
	Metric   string  `json:"metric"`
	Op       string  `json:"op"`
	Value    float64 `json:"value"`
	Minutes  int     `json:"minutes"`
	Severity string  `json:"severity"`
}

// Settings are everything that can be changed while running.
type Settings struct {
	Sensitivity   string            `json:"sensitivity"`   // low, medium, high
	MinRequests   int               `json:"minRequests"`   // spikes below this many requests a minute are ignored
	FloodPerMin   int               `json:"floodPerMin"`   // one client, requests a minute
	LoginAttempts int               `json:"loginAttempts"` // one client, in 5 minutes
	NotFound      int               `json:"notFound"`      // one client, 404s in 5 minutes
	AttackHits    int               `json:"attackHits"`    // one client, attack requests in 5 minutes
	SlowHits      int               `json:"slowHits"`      // one client, attack requests in 24 hours
	LoginPages    []string          `json:"loginPages"`    // sign-in pages with unusual names
	OddQueries    int               `json:"oddQueries"`    // one client, unusual queries in 5 minutes
	OddMethods    int               `json:"oddMethods"`    // one client, unusual methods in 5 minutes
	WrongTech     int               `json:"wrongTech"`     // one client, requests for technology the site does not use, in 5 minutes
	Stack         []string          `json:"stack"`         // technologies the user says are in use
	RangeClients  int               `json:"rangeClients"`  // addresses from one network range in 10 minutes
	DropAlerts    bool              `json:"dropAlerts"`
	TrustedIPs    []string          `json:"trustedIPs"` // the whitelist: address or range, then optionally # and a note
	Rules         []Rule            `json:"rules"`
	RetentionDays int               `json:"retentionDays"`
	Dismissed     []string          `json:"dismissed"`    // recommendation ids
	Tuning        map[string]Tuning `json:"tuning"`       // by rule
	Silences      []Silence         `json:"silences"`     // one rule for one address, for a while
	Blacklist     []string          `json:"blacklist"`    // address or range, then optionally # and a note
	SuspectHours  int               `json:"suspectHours"` // how long an address stays suspect around suspicious traffic
	AppPaths      []string          `json:"appPaths"`     // application folders whose program files are checked
	OwnPrograms   []string          `json:"ownPrograms"`  // file names expected to be unsigned, such as Shop.*.dll
	ConfigPaths   []string          `json:"configPaths"`  // configuration files, patterns and folders to watch
}

// DefaultSettings returns the starting configuration.
func DefaultSettings() Settings {
	return Settings{Sensitivity: "medium", MinRequests: 100, FloodPerMin: 300, LoginAttempts: 15, NotFound: 40, AttackHits: 3, SlowHits: 10, LoginPages: []string{}, OddQueries: 10, OddMethods: 8, WrongTech: 8, Stack: []string{}, RangeClients: 10, DropAlerts: true,
		TrustedIPs: []string{}, Rules: []Rule{}, RetentionDays: 30, Dismissed: []string{}, Tuning: map[string]Tuning{}, Silences: []Silence{}, Blacklist: []string{}, SuspectHours: 24, ConfigPaths: []string{}, AppPaths: []string{}, OwnPrograms: []string{}}
}

// Metrics that rules can use.
var Metrics = []string{"requests", "visitors", "bytes", "error4_pct", "error5_pct", "p95_ms", "logins", "attacks", "odd_queries", "wrong_tech", "nonget_pct"}

// Validate normalises s, or explains what is wrong with it.
func (s *Settings) Validate() error {
	if !slices.Contains([]string{"low", "medium", "high"}, s.Sensitivity) {
		return fmt.Errorf("sensitivity must be low, medium or high")
	}
	for _, x := range []struct {
		n    string
		v    int
		a, b int
	}{{"Smallest spike", s.MinRequests, 5, 1e6}, {"Flood limit", s.FloodPerMin, 10, 1e7}, {"Login attempts", s.LoginAttempts, 3, 1e6},
		{"Missing pages", s.NotFound, 5, 1e6}, {"Attack requests", s.AttackHits, 1, 1e6}, {"Attack requests in 24 hours", s.SlowHits, 1, 1e6}, {"Unusual queries", s.OddQueries, 1, 1e6}, {"Unusual methods", s.OddMethods, 1, 1e6}, {"Technology mismatches", s.WrongTech, 1, 1e6}, {"Addresses in one range", s.RangeClients, 3, 250}, {"Days to keep", s.RetentionDays, 1, 3650}, {"Hours an address stays suspect", s.SuspectHours, 0, 8760}} {
		if x.v < x.a || x.v > x.b {
			return fmt.Errorf("%s must be between %d and %d", x.n, x.a, x.b)
		}
	}
	var err error
	if s.TrustedIPs, err = cleanEntries("whitelist", s.TrustedIPs); err != nil {
		return err
	}
	if s.Blacklist, err = cleanEntries("blacklist", s.Blacklist); err != nil {
		return err
	}
	if s.LoginPages, err = cleanPages("Sign-in pages", s.LoginPages); err != nil {
		return err
	}
	if s.LoginPages == nil {
		s.LoginPages = []string{}
	}
	if s.Stack == nil {
		s.Stack = []string{}
	}
	for _, k := range s.Stack {
		if !slices.ContainsFunc(parse.Techs, func(t parse.Tech) bool { return t.Key == k }) {
			return fmt.Errorf("%q is not a known technology", k)
		}
	}
	if err := s.checkTuning(); err != nil {
		return err
	}
	if err := s.checkSilences(); err != nil {
		return err
	}
	if s.Rules == nil {
		s.Rules = []Rule{}
	}
	if s.Dismissed == nil {
		s.Dismissed = []string{}
	}
	if s.ConfigPaths == nil {
		s.ConfigPaths = []string{}
	}
	if s.AppPaths == nil {
		s.AppPaths = []string{}
	}
	names := []string{}
	for _, n := range s.OwnPrograms {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		if _, err := filepath.Match(n, "x"); err != nil || strings.ContainsAny(n, `/\`) {
			return fmt.Errorf("%q is not a file name", n)
		}
		if strings.Trim(n, "*?.") == "" || strings.EqualFold(strings.Trim(n, "*?."), "dll") || strings.EqualFold(strings.Trim(n, "*?."), "exe") {
			return fmt.Errorf("%q would match every file; start with your own product's name", n)
		}
		names = append(names, n)
	}
	s.OwnPrograms = names
	for i := range s.Rules {
		r := &s.Rules[i]
		if !slices.Contains(Metrics, r.Metric) {
			return fmt.Errorf("rule %d: unknown measure %q", i+1, r.Metric)
		}
		if r.Op != ">" && r.Op != "<" {
			return fmt.Errorf("rule %d: the comparison must be > or <", i+1)
		}
		if r.Minutes < 1 || r.Minutes > 60 {
			return fmt.Errorf("rule %d: minutes must be between 1 and 60", i+1)
		}
		if ranks[r.Severity] == 0 {
			r.Severity = "warning"
		}
		if r.Name = clip(strings.TrimSpace(r.Name), 80); r.Name == "" {
			r.Name = fmt.Sprintf("%s %s %g", r.Metric, r.Op, r.Value)
		}
	}
	return nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

type ipSet []netip.Prefix

func (s ipSet) has(ip string) bool {
	if len(s) == 0 {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range s {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
