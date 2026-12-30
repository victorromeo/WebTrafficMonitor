package engine

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"webtrafficmonitor/geo"
	"webtrafficmonitor/parse"
)

// Posture learns the security circumstances requests normally have: whether a
// page refuses strangers, whether its visitors are signed in, which methods
// it accepts, how connections are encrypted, and where accounts are used
// from. A request that breaks one of these habits is marked.
type Posture struct {
	Pages    map[string]*PageAccess
	Verbs    map[string]*Verb
	Total    int64 // requests seen
	Accounts map[string]*Account
	TLS      [5]int64         // requests by parse.TLS level
	OldTLS   int64            // successful requests over an outdated protocol
	Plain    int64            // successful requests without encryption, on a site that has it
	SignedIn map[uint32]int64 // clients that signed in through a form, and when they were last seen inside
	Names    bool             // Account.Proven is being kept
	sent     map[uint32]sentAway
	turned   map[uint32]sentAway // who was refused, and where: method and page
	trying   map[uint32]int64    // sign-ins whose outcome is not known yet
	told     func(at int64, page, detail, severity string)
}

// sentAway is a redirect that may turn out to lead to the sign-in page. The
// log does not say where a redirect goes, but the visitor's next request does.
type sentAway struct {
	page string
	at   int64
}

const (
	followTime  = 15_000        // ms between a redirect and the request it causes
	proofTime   = 10 * minuteMS // between a refusal and the same request with a name
	sessionTime = 30 * 24 * hourMS
	maxSignedIn = 20_000
)

// PageAccess is what normally happens to requests for one page.
type PageAccess struct {
	N        int // requests that were served or refused
	Hits     int // all requests that were not errors
	Refused  int // 401 or 403
	Served   int
	SignedIn int // served to a named user
	Clients  []uint32
	Methods  map[string]int
	Broke    Drift // who uses a method the page did not accept before
	ToLogin  int   // strangers sent to the sign-in page
	Let      int   // strangers served since
	Gated    bool  // whether strangers are normally sent to the sign-in page
}

// Account is where one user name is normally used.
type Account struct {
	N      int
	Nets   []string
	Agents []string
	From   []string // countries, by code
	Proven bool     // it opened a page that had refused the same visitor without it
}

// Change is a security change seen in one minute.
type Change struct {
	Kind   string // access, method, encryption, account, pair
	What   string // the page or account
	Text   string
	Client string
	N      uint32
}

const (
	maxAccounts  = 5000
	refusedPages = 40 // refusals before a page counts as protected
)

func network(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	bits := 16
	if a.Is6() {
		bits = 40
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// check returns "kind|page or account|explanation", or "".
// login says that the request is for a sign-in page.
func (ps *Posture) check(r *parse.Record, agent string, login bool, country func(string) string) string {
	if ps.Pages == nil {
		ps.Pages, ps.Accounts, ps.Names = map[string]*PageAccess{}, map[string]*Account{}, true
	}
	if !ps.Names { // learned by a version that did not ask for proof
		for _, a := range ps.Accounts {
			a.Proven = true
		}
		ps.Names = true
	}
	served := r.Status >= 200 && r.Status < 300 || r.Status == 304
	refused := r.Status == 401 || r.Status == 403
	client := uint32(hash64(r.IP))
	out := ""
	say := func(kind, what, f string, a ...any) {
		if out == "" {
			out = kind + "|" + strings.ReplaceAll(what, "|", "/") + "|" + fmt.Sprintf(f, a...)
		}
	}

	moved := r.Status >= 300 && r.Status < 400 && !served
	inside := ps.signIn(r, client, login, moved)
	proven := ps.proven(r, client, served, refused)
	if served || refused || moved {
		key := pageKey(r.Path)
		pg := ps.Pages[key]
		if pg == nil {
			if len(ps.Pages) >= maxPages {
				ps.trim()
			}
			pg = &PageAccess{Methods: map[string]int{}}
			ps.Pages[strings.Clone(key)] = pg
		}
		known := len(pg.Clients) >= 5
		broke, method := false, false
		if served && !proven && r.Method != "OPTIONS" {
			// Servers log whatever name a browser sends, also where nobody
			// checks it. Without proof it is worth nothing.
			name := ""
			if r.User != "" {
				name = fmt.Sprintf(". It came with the user name %q, which was never seen to open a page that refuses strangers", clip(r.User, 40))
			}
			if known && pg.Refused >= refusedPages && pg.Served*100 < pg.N*3 {
				say("access", key, "%s normally refuses access (%d of %d requests), but this one was answered with success%s", key, pg.Refused, pg.N, name)
				broke = true
			} else if known && pg.SignedIn >= refusedPages && pg.SignedIn*100 > pg.Served*97 && (r.User == "" || pg.Refused >= refusedPages) {
				if name == "" {
					name = ", but this request had no user"
				}
				say("access", key, "%s is normally only served to signed-in users%s", key, name)
				broke = true
			} else if pg.Gated && !inside && !login {
				say("access", key, "%s normally sends strangers to the sign-in page (%d times), but this one was answered with success%s", key, pg.ToLogin, name)
			}
			if r.User == "" && !inside && !login && pg.ToLogin > 0 {
				pg.Let++
			}
			ps.gate(key, pg, r.Time)
		}
		if served && len(pg.Clients) >= readyClients && pg.Hits >= readyQueries && pg.Methods[r.Method] == 0 && r.Method != "HEAD" && r.Method != "OPTIONS" {
			say("method", key, "%s accepted a %s request, a method it has not used before", key, clip(r.Method, 16))
			method = !broke
			broke = true
		}
		// Several networks can make a method normal in time. A page that was
		// protected stays so: only the user can say that it is public now.
		learn := !broke
		if broke && method && pg.Broke.add(r.IP, r.Time, adoptNets, habitTime) {
			learn, pg.Broke = true, Drift{}
			if ps.told != nil {
				ps.told(r.Time, key, fmt.Sprintf("%s did not accept %s requests before. It answered them for %d networks over more than a day, so they now count as normal.", key, clip(r.Method, 16), adoptNets), "info")
			}
		}
		if learn {
			if !moved {
				pg.N++
			}
			if !refused {
				pg.Hits++
			}
			pg.Clients = note(pg.Clients, client, clientsTraced)
			if len(pg.Methods) < 12 && !refused {
				pg.Methods[strings.Clone(clip(r.Method, 16))]++
			}
			if refused {
				pg.Refused++
			} else if served {
				pg.Served++
				if r.User != "" {
					pg.SignedIn++
				}
			}
		}
	}

	if r.TLS != parse.TLSUnknown {
		modern := ps.TLS[parse.TLS12] + ps.TLS[parse.TLS13]
		total := modern + ps.TLS[parse.TLSNone] + ps.TLS[parse.TLSOld]
		usual := modern >= 500 && modern*100 >= total*99
		if served && r.TLS == parse.TLSOld {
			ps.OldTLS++
			if usual {
				say("encryption", "outdated protocol", "used an outdated TLS version, when over 99%% of requests use TLS 1.2 or later")
			}
		}
		if served && r.TLS == parse.TLSNone && modern > 0 {
			ps.Plain++
			if usual {
				say("encryption", "no encryption", "was served without encryption, when over 99%% of requests are encrypted")
			}
		}
		ps.TLS[r.TLS]++
	}

	if r.User != "" && (served || r.Status >= 300 && r.Status < 400) {
		ac := ps.Accounts[r.User]
		if ac == nil {
			if len(ps.Accounts) >= maxAccounts {
				for k, v := range ps.Accounts {
					if v.N < 20 && !v.Proven {
						delete(ps.Accounts, k)
					}
				}
			}
			if len(ps.Accounts) >= maxAccounts {
				return out
			}
			ac = &Account{}
			ps.Accounts[strings.Clone(r.User)] = ac
		}
		ac.Proven = ac.Proven || proven
		net, cc := network(r.IP), country(r.IP)
		newNet, newAgent := !slices.Contains(ac.Nets, net), !slices.Contains(ac.Agents, agent)
		if newNet && newAgent && ac.N >= 30 {
			say("account", r.User, "account %q was used from a new network (%s) and a new browser (%s) at the same time%s", clip(r.User, 40), net, agent, newCountry(cc, ac.From))
		}
		ac.N++
		add := func(l []string, v string, is bool) []string {
			if !is {
				return l
			}
			if len(l) >= 30 {
				l = l[1:]
			}
			return append(l, strings.Clone(v))
		}
		if cc != geo.Unknown {
			ac.From = add(ac.From, cc, !slices.Contains(ac.From, cc))
		}
		ac.Nets, ac.Agents = add(ac.Nets, net, newNet), add(ac.Agents, agent, newAgent)
	}
	return out
}

// newCountry adds to the explanation when an account turns up in a country it
// was never used from.
func newCountry(cc string, before []string) string {
	if cc == geo.Unknown || cc == geo.Private || len(before) == 0 || slices.Contains(before, cc) {
		return ""
	}
	l := make([]string, 0, 3)
	for _, c := range before[:min(len(before), 3)] {
		l = append(l, geo.CountryName(c))
	}
	return fmt.Sprintf(", and from %s for the first time (before: %s)", geo.CountryName(cc), strings.Join(l, ", "))
}

// proven says whether the user name of a request can be believed: the server
// refused the same visitor the same page without it, or did so before.
func (ps *Posture) proven(r *parse.Record, client uint32, served, refused bool) bool {
	if refused {
		if ps.turned == nil {
			ps.turned = map[uint32]sentAway{}
		} else if len(ps.turned) >= maxSignedIn {
			clear(ps.turned)
		}
		ps.turned[client] = sentAway{r.Method + " " + pageKey(r.Path), r.Time}
	}
	if r.User == "" {
		return false
	}
	if a := ps.Accounts[r.User]; a != nil && a.Proven {
		return true
	}
	x, ok := ps.turned[client]
	return served && ok && x.page == r.Method+" "+pageKey(r.Path) && r.Time-x.at <= proofTime && x.at-r.Time <= proofTime
}

// signIn follows who is sent to the sign-in page and who gets through it. It
// says whether a client has signed in.
func (ps *Posture) signIn(r *parse.Record, client uint32, login, moved bool) bool {
	if ps.sent == nil {
		ps.sent = map[uint32]sentAway{}
	}
	if ps.SignedIn == nil {
		ps.SignedIn = map[uint32]int64{}
	}
	if login {
		if x, ok := ps.sent[client]; ok && r.Method == "GET" && r.Time-x.at <= followTime && x.at-r.Time <= followTime {
			if pg := ps.Pages[x.page]; pg != nil && r.User == "" {
				pg.ToLogin++
				ps.gate(x.page, pg, r.Time)
			}
			delete(ps.sent, client)
		}
		// A form that was accepted leads somewhere else; a refused one is
		// shown again, at once or after a redirect back to it.
		if r.Method == "POST" && moved {
			if ps.trying == nil {
				ps.trying = map[uint32]int64{}
			} else if len(ps.trying) >= maxSignedIn {
				forgetOldest(ps.trying)
			}
			ps.trying[client] = r.Time
		} else if at, ok := ps.trying[client]; ok && r.Method == "GET" {
			if r.Time-at <= followTime {
				delete(ps.SignedIn, client)
			}
			delete(ps.trying, client)
		}
	} else if at, ok := ps.trying[client]; ok && (r.Status >= 200 && r.Status < 300 || r.Status == 304) {
		if _, in := ps.SignedIn[client]; !in && r.Time-at <= proofTime {
			if len(ps.SignedIn) >= maxSignedIn {
				forgetOldest(ps.SignedIn)
			}
			ps.SignedIn[client] = r.Time
		}
		if r.Time-at > followTime {
			delete(ps.trying, client)
		}
	} else if moved && r.Method == "GET" && r.User == "" {
		if len(ps.sent) >= maxSignedIn {
			clear(ps.sent)
		}
		ps.sent[client] = sentAway{strings.Clone(pageKey(r.Path)), r.Time}
	}
	at, ok := ps.SignedIn[client]
	if ok && r.Time-at > sessionTime {
		delete(ps.SignedIn, client)
		return false
	}
	if ok {
		ps.SignedIn[client] = max(at, r.Time)
	}
	return ok
}

// gate decides whether a page normally sends strangers to the sign-in page.
func (ps *Posture) gate(key string, pg *PageAccess, at int64) {
	was := pg.Gated
	pg.Gated = pg.ToLogin >= refusedPages && pg.Let*100 < pg.ToLogin*3
	if was && !pg.Gated && ps.told != nil {
		ps.told(at, key, fmt.Sprintf("%s used to send strangers to the sign-in page. It has now answered %d of them with success, so the monitor no longer treats it as protected.", key, pg.Let), "critical")
	}
}

// forgetOldest removes about a quarter of the entries, the oldest first.
func forgetOldest[K comparable](m map[K]int64) {
	at := make([]int64, 0, len(m))
	for _, t := range m {
		at = append(at, t)
	}
	slices.Sort(at)
	for k, t := range m {
		if t <= at[len(at)/4] {
			delete(m, k)
		}
	}
}

func (ps *Posture) trim() {
	keys := make([]string, 0, len(ps.Pages))
	for k := range ps.Pages {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Compare(ps.Pages[a].N, ps.Pages[b].N) })
	for _, k := range keys[:len(keys)/4] {
		delete(ps.Pages, k)
	}
}

// noteChange adds a request's security change to its minute.
func (m *Minute) noteChange(r *parse.Record) {
	p := strings.SplitN(r.Change, "|", 3)
	if len(p) != 3 {
		return
	}
	for i := range m.Changes {
		if c := &m.Changes[i]; c.Kind == p[0] && c.What == p[1] {
			c.N++
			return
		}
	}
	if len(m.Changes) < 20 {
		m.Changes = append(m.Changes, Change{strings.Clone(p[0]), strings.Clone(p[1]), strings.Clone(p[2]), strings.Clone(r.IP), 1})
	}
}

func (e *Engine) stepChanges(s *Source, d *detector, t int64, m *Minute, hit map[string]bool) {
	if m == nil {
		return
	}
	for _, c := range m.Changes {
		if d.trust.has(c.Client) || c.Kind == "pair" && slices.ContainsFunc(strings.Split(c.What, " and "), d.trust.has) {
			continue
		}
		rule := c.Kind
		if rule == "method" {
			rule = "newmethod"
		}
		a := Alert{Rules: []string{rule}, Kind: "security", Metric: "changes", Severity: "warning", Client: c.Client, Peak: float64(c.N),
			Evidence: []string{fmt.Sprintf("First seen from %s; %s in that minute", c.Client, count(c.N, "request"))}}
		a.Detail = strings.ToUpper(c.Text[:1]) + c.Text[1:] + "."
		switch c.Kind {
		case "access":
			a.Severity, a.Path, a.Title = "critical", c.What, "Protected page opened without sign-in"
			a.Advice = "Open this page in a private browser window. If it shows its content, access control has been lost: check the last configuration change or release."
		case "method":
			a.Path, a.Title = c.What, "Page accepted a new kind of request"
			a.Advice = "If you did not just release this, check what the request changed, and restrict the methods this page accepts."
		case "encryption":
			a.Client, a.Title, a.Severity = "", "Connection with weaker security", "info"
			a.Detail = "A request " + c.Text + "."
			a.Advice = "Turn off TLS 1.0 and 1.1 and redirect plain HTTP to HTTPS. See Recommendations for the lines to add."
		case "account":
			a.Title = "Account used from a new place"
			a.Advice = "Ask the account's owner whether this was them. If not, end its sessions and change its password."
		case "pair":
			a.Kind, a.Title = "pair", "Unrelated addresses acting together"
			if !strings.Contains(c.What, " and ") {
				a.Client = c.What
			}
			a.Advice = "One operator switching between addresses looks like this, and so does a stolen session. Some antivirus and company filters also re-request what their users open, so check who owns the second address first."
		default:
			continue
		}
		k := "security:" + c.Kind + ":" + c.What
		hit[k] = true
		e.raise(s, d, k, t, a)
	}
}
