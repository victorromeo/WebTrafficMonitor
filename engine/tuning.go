package engine

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"webtrafficmonitor/parse"
)

// Tuning is what the user changed about one detection rule. The zero value
// changes nothing.
type Tuning struct {
	Off         bool     `json:"off,omitempty"`
	Severity    string   `json:"severity,omitempty"`    // empty: judged by the monitor
	Sensitivity string   `json:"sensitivity,omitempty"` // for measures; empty: the general setting
	Min         float64  `json:"min,omitempty"`         // for measures: never report below this value
	Except      []string `json:"except,omitempty"`      // for requests: pages it does not apply to
}

// RuleInfo describes a detection rule to the user interface.
type RuleInfo struct {
	ID      string  `json:"id"`
	Group   string  `json:"group"`
	Name    string  `json:"name"`
	About   string  `json:"about"`
	Usual   string  `json:"usual"`   // severity when left to the monitor
	Limit   string  `json:"limit"`   // the setting that holds its limit
	Unit    string  `json:"unit"`    // what the limit or minimum counts
	Measure bool    `json:"measure"` // judged against what is normal
	Min     float64 `json:"min"`     // the built-in minimum
	Pages   bool    `json:"pages"`   // looks at single requests, so pages can be excepted
	Client  bool    `json:"client"`  // about one address, so it can be silenced for it
	Locked  bool    `json:"locked"`  // guards the monitor itself, so it cannot be changed
}

const (
	in5   = "from one address in 5 minutes"
	quiet = "a minute, at least"

	slowNote = "Also reported when they add up over 24 hours."
)

// Catalog lists every detection rule.
var Catalog = []RuleInfo{
	{ID: "requests", Group: "Traffic", Name: "Traffic spike", About: "Far more requests than normal for this time.", Usual: "Issue, critical from 10 times normal", Measure: true, Limit: "minRequests", Unit: "requests " + quiet},
	{ID: "visitors", Group: "Traffic", Name: "Visitor spike", About: "Far more separate addresses than normal.", Usual: "Issue, critical from 10 times normal", Measure: true, Min: 33, Unit: "visitors " + quiet},
	{ID: "bytes", Group: "Traffic", Name: "Bandwidth spike", About: "Much more data sent than normal.", Usual: "Issue", Measure: true, Min: 20, Unit: "MB " + quiet},
	{ID: "drop", Group: "Traffic", Name: "Traffic stopped", About: "A silence much longer than this site usually has.", Usual: "Critical"},
	{ID: "error4_pct", Group: "Traffic", Name: "Jump in rejected requests (4xx)", About: "A larger share of requests is refused or not found.", Usual: "Issue", Measure: true, Min: 15, Unit: "% of requests, at least"},
	{ID: "error5_pct", Group: "Traffic", Name: "Jump in server errors (5xx)", About: "A larger share of requests fails on the server.", Usual: "Issue, critical from 20%", Measure: true, Min: 3, Unit: "% of requests, at least"},
	{ID: "p95_ms", Group: "Traffic", Name: "Slow responses", About: "The slowest 5% of requests take much longer than normal.", Usual: "Issue", Measure: true, Min: 500, Unit: "ms, at least"},
	{ID: "nonget_pct", Group: "Traffic", Name: "Shift in request methods", About: "Many more forms, API writes or HEAD requests than normal.", Usual: "Risk", Measure: true, Min: 20, Unit: "% not GET, at least"},

	{ID: "blacklist", Group: "Attacks", Name: "Blacklisted address", About: "An address on your blacklist visits a site.", Usual: "Critical if it was served, otherwise issue"},
	{ID: "sqli", Group: "Attacks", Name: "SQL injection", About: "SQL or NoSQL commands in a request. " + slowNote, Usual: "Issue, critical if answered with success", Limit: "attackHits", Unit: in5, Pages: true, Client: true},
	{ID: "xss", Group: "Attacks", Name: "Cross-site scripting", About: "Scripts or HTML in a request. " + slowNote, Usual: "Issue, critical if 20 or more were sent and answered", Limit: "attackHits", Unit: in5, Pages: true, Client: true},
	{ID: "traversal", Group: "Attacks", Name: "Path traversal", About: "Attempts to reach files outside the site, or to make the server fetch internal addresses. " + slowNote, Usual: "Issue, critical if answered with success", Limit: "attackHits", Unit: in5, Pages: true, Client: true},
	{ID: "rce", Group: "Attacks", Name: "Command or code injection", About: "Commands, code or a known attack on a product. One that the server answered with success is enough for an alert.", Usual: "Issue, critical if one succeeded", Limit: "attackHits", Unit: in5, Pages: true, Client: true},
	{ID: "probe", Group: "Attacks", Name: "Sensitive file probe", About: "Requests for secrets, backups and admin tools. Four times the limit, and at least 12.", Usual: "Issue", Limit: "attackHits", Unit: in5, Pages: true, Client: true},
	{ID: "tool", Group: "Attacks", Name: "Attack tool", About: "A client that names itself as a scanner. Four times the limit, and at least 12.", Usual: "Issue", Limit: "attackHits", Unit: in5, Client: true},
	{ID: "exposure", Group: "Attacks", Name: "Sensitive file was served", About: "The server answered a request for a secret or backup with success.", Usual: "Critical"},
	{ID: "guessing", Group: "Attacks", Name: "Password guessing", About: "Many login attempts by one address.", Usual: "Issue, critical from 10 times the limit", Limit: "loginAttempts", Unit: in5, Client: true},
	{ID: "logins", Group: "Attacks", Name: "Surge of login attempts", About: "Many login attempts from many addresses.", Usual: "Issue, critical from 200 a minute", Measure: true, Min: 30, Unit: "attempts " + quiet},
	{ID: "attacks", Group: "Attacks", Name: "Surge of attack requests", About: "More attack requests than normal across the site, however few each address sends.", Usual: "Issue, critical from 100 a minute", Measure: true, Min: 10, Unit: "requests " + quiet},
	{ID: "spread", Group: "Attacks", Name: "Attack spread over many addresses", About: "Injection attempts that add up over an hour or a day, from clients that each send too few to be reported. Five times the minimum counts for a day.", Usual: "Issue", Measure: true, Min: spreadMin, Unit: "requests an hour, at least"},
	{ID: "unreadable", Group: "Attacks", Name: "Unreadable log lines", About: "Lines that do not fit the log format. A visitor may have broken them on purpose, to hide.", Usual: "Risk, issue from 10 a minute"},
	{ID: "flood", Group: "Attacks", Name: "Request flood", About: "One address sends too many requests. Steady heavy use counts as normal after a few hours, but never above 10 times the limit.", Usual: "Issue, critical from 10 times the limit", Limit: "floodPerMin", Unit: "from one address in 1 minute", Client: true},
	{ID: "scanning", Group: "Attacks", Name: "Scanning for pages", About: "One address mostly asks for pages that do not exist.", Usual: "Issue", Limit: "notFound", Unit: in5, Client: true},
	{ID: "distributed", Group: "Attacks", Name: "Attack from many clients at once", About: "More than 10 addresses misbehave at the same time.", Usual: "Critical"},

	{ID: "query", Group: "Unusual behaviour", Name: "Unusual query", About: "Parameters or values a page does not normally get.", Usual: "Issue", Limit: "oddQueries", Unit: in5, Pages: true, Client: true},
	{ID: "odd_queries", Group: "Unusual behaviour", Name: "Unusual queries from many addresses", About: "A rise in unusual queries across the site.", Usual: "Issue", Measure: true, Min: 20, Unit: "queries " + quiet},
	{ID: "method", Group: "Unusual behaviour", Name: "Unusual method", About: "Request methods the site or page does not use.", Usual: "Issue", Limit: "oddMethods", Unit: in5, Pages: true, Client: true},
	{ID: "technology", Group: "Unusual behaviour", Name: "Technology mismatch", About: "Pages of a kind this site does not have, such as .php on an ASP.NET site.", Usual: "Risk", Limit: "wrongTech", Unit: in5, Pages: true, Client: true},
	{ID: "wrong_tech", Group: "Unusual behaviour", Name: "Technology mismatches from many addresses", About: "A rise in such requests across the site.", Usual: "Issue", Measure: true, Min: 20, Unit: "requests " + quiet},
	{ID: "range", Group: "Unusual behaviour", Name: "Similar addresses", About: "Many addresses from one range at once.", Usual: "Risk, critical if they attack", Limit: "rangeClients", Unit: "addresses in one range in 10 minutes"},
	{ID: "pair", Group: "Unusual behaviour", Name: "Paired addresses", About: "An unrelated address repeats another's rare requests, or shares its account.", Usual: "Issue", Pages: true, Client: true},

	{ID: "access", Group: "Security of the site", Name: "Protected page opened without sign-in", About: "A page that normally refuses strangers answered one.", Usual: "Critical", Pages: true},
	{ID: "newmethod", Group: "Security of the site", Name: "Page accepted a new method", About: "A page answered a kind of request it never accepted before.", Usual: "Issue", Pages: true},
	{ID: "encryption", Group: "Security of the site", Name: "Weaker encryption", About: "Old TLS or no encryption, on a site that normally uses modern TLS.", Usual: "Risk"},
	{ID: "account", Group: "Security of the site", Name: "Account used from a new place", About: "A new network and a new browser at the same time.", Usual: "Issue", Client: true},

	{ID: "config", Group: "Files on the server", Name: "Configuration file changed", About: "A watched file changed, appeared or disappeared.", Usual: "Issue, critical if everyone can write to it"},
	{ID: "unsigned", Group: "Files on the server", Name: "Unsigned assembly", About: "A program file without any signature, or signed with a certificate its maker created.", Usual: "Risk on the first check, issue when new, critical when it replaces a signed file"},
	{ID: "replaced", Group: "Files on the server", Name: "Program file changed", About: "Any other new, changed or removed program file. Critical if another publisher signed it than before.", Usual: "Risk, critical when the signer changed"},
	{ID: "altered", Group: "Files on the server", Name: "Assembly altered after signing", About: "The signature no longer matches the file.", Usual: "Critical"},
	{ID: "lists", Group: "The monitor itself", Name: "Whitelist or blacklist changed", About: "An entry or list file was added, changed or removed.", Usual: "Risk, critical when your entries were changed outside the monitor", Locked: true},
	{ID: "settings", Group: "The monitor itself", Name: "Settings changed", About: "A limit, rule or other setting of the monitor was changed.", Usual: "Risk, critical when changed outside the monitor", Locked: true},
	{ID: "history", Group: "The monitor itself", Name: "Change history altered", About: "The hash chain is broken.", Usual: "Critical", Locked: true},
	{ID: "signin", Group: "The monitor itself", Name: "Failed sign-ins to the monitor", About: "Someone keeps trying passwords for this dashboard.", Usual: "Issue", Locked: true},
	{ID: "log", Group: "The monitor itself", Name: "Log missing, cut short or silent", About: "A followed log cannot be read, lost lines, or has been silent much longer than ever before.", Usual: "Issue", Locked: true},
	{ID: "habit", Group: "The monitor itself", Name: "Normal behaviour redefined", About: "The monitor learned that something it used to report is normal now.", Usual: "Risk, more for sensitive pages", Locked: true},
}

// ruleOf turns the key of a request finding into its rule.
func ruleOf(threat string) string {
	if threat == "security" {
		return "" // three rules share this one
	}
	return threat
}

func (s *Settings) tuning(rule string) Tuning { return s.Tuning[rule] }

var ranks = map[string]int{"info": 1, "warning": 2, "critical": 3}

// AtLeast compares severities.
func AtLeast(severity, floor string) bool { return ranks[severity] >= ranks[floor] }

func worse(a, b string) string {
	if ranks[b] > ranks[a] {
		return b
	}
	return a
}

// tune applies the user's choices to an alert. It returns false if every
// rule behind it is off.
func (s *Settings) tune(a *Alert) bool {
	if len(a.Rules) == 0 {
		return true
	}
	sev, on := "", false
	for _, r := range a.Rules {
		t := s.tuning(r)
		if t.Off {
			continue
		}
		on = true
		if t.Severity != "" {
			sev = worse(sev, t.Severity)
		} else {
			sev = worse(sev, a.Severity)
		}
	}
	if sev != "" {
		a.Severity = sev
	}
	return on
}

// everyPage says whether the pages left out of a rule are the whole site,
// which is the same as switching the rule off without a reminder.
func (t Tuning) everyPage() bool {
	for _, p := range []string{"/q", "/q7/w8", "/z3.php", "/k/v/m.html"} {
		if !t.excepted(p) {
			return false
		}
	}
	return true
}

// tooWideNow explains which rule leaves out every page and did not before.
func (s *Settings) tooWideNow(was *Settings) error {
	for _, r := range Catalog {
		if s.tuning(r.ID).everyPage() && !was.tuning(r.ID).everyPage() {
			return fmt.Errorf("%s: %s would leave out every page; switch the rule off instead, so that Recommendations can remind you", r.Name, strings.Join(s.tuning(r.ID).Except, ", "))
		}
	}
	return nil
}

// excepted says whether a page was taken out of a rule.
func (t *Tuning) excepted(p string) bool {
	return slices.ContainsFunc(t.Except, func(x string) bool { return pageMatches(x, p) })
}

// pageMatches compares a page with what the user wrote, such as /api/*.
func pageMatches(x, p string) bool {
	if x == p || strings.HasSuffix(x, "/*") && strings.HasPrefix(p, x[:len(x)-1]) {
		return true
	}
	ok, _ := path.Match(x, p)
	return ok
}

func cleanPages(what string, l []string) (out []string, err error) {
	for _, p := range l {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if p[0] != '/' {
			return nil, fmt.Errorf("%s: %q must start with /", what, p)
		}
		if _, err := path.Match(p, "/"); err != nil {
			return nil, fmt.Errorf("%s: %q is not a page or pattern", what, p)
		}
		out = append(out, p)
	}
	return out, nil
}

// spare sets findings aside on pages the user excepted from their rules. They
// raise nothing any more, but stay on record as ignored.
func (s *Settings) spare(r *parse.Record) {
	if len(s.Tuning) == 0 || r.Threat&flaggable == 0 {
		return
	}
	for _, n := range parse.ThreatNames {
		if r.Threat&n.T == 0 {
			continue
		}
		id := ruleOf(n.Key)
		if n.T == parse.Shift {
			id = shiftRule(r.Change)
		}
		if t := s.Tuning[id]; len(t.Except) > 0 && t.excepted(r.Path) {
			r.Threat = r.Threat&^n.T | n.T<<parse.Spared
		}
	}
}

func shiftRule(change string) string {
	k, _, _ := strings.Cut(change, "|")
	if k == "method" {
		return "newmethod"
	}
	return k
}

func (s *Settings) checkTuning() error {
	out := map[string]Tuning{}
	for id, t := range s.Tuning {
		i := slices.IndexFunc(Catalog, func(r RuleInfo) bool { return r.ID == id })
		if i < 0 {
			return fmt.Errorf("unknown detection rule %q", id)
		}
		r := Catalog[i]
		if r.Locked {
			continue
		}
		if t.Severity != "" && ranks[t.Severity] == 0 {
			return fmt.Errorf("%s: severity must be critical, warning or info", r.Name)
		}
		if !r.Measure {
			t.Sensitivity, t.Min = "", 0
		} else if t.Sensitivity != "" && !slices.Contains([]string{"low", "medium", "high"}, t.Sensitivity) {
			return fmt.Errorf("%s: sensitivity must be low, medium or high", r.Name)
		}
		if t.Min < 0 || t.Min != t.Min || t.Min > 1e12 {
			return fmt.Errorf("%s: the minimum must be a positive number", r.Name)
		}
		if !r.Pages {
			t.Except = nil
		}
		ex, err := cleanPages(r.Name, t.Except)
		if err != nil {
			return err
		}
		t.Except = ex
		if t.Off || t.Severity != "" || t.Sensitivity != "" || t.Min > 0 || len(ex) > 0 {
			out[id] = t
		}
	}
	s.Tuning = out
	return nil
}
