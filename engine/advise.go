package engine

import (
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"webtrafficmonitor/parse"
)

// Snippet is configuration to paste into one kind of web server.
type Snippet struct {
	Server string `json:"server"`
	Where  string `json:"where"`
	Code   string `json:"code"`
}

// Advice is one recommended change.
type Advice struct {
	ID       string         `json:"id"`
	Area     string         `json:"area"` // monitor, server
	Priority string         `json:"priority"`
	Title    string         `json:"title"`
	Why      string         `json:"why"` // what in this traffic led to it
	How      string         `json:"how"`
	Caution  string         `json:"caution"`
	Snippets []Snippet      `json:"snippets"`
	Apply    map[string]any `json:"apply"` // settings to change, for monitor advice
	ApplyTo  string         `json:"applyTo"`
	Sources  []string       `json:"sources"`
	Pinned   bool           `json:"pinned"` // cannot be dismissed
}

// Text from logs is written by strangers. Only names that match these may be
// put into configuration that someone will paste into a server.
var (
	safePath = regexp.MustCompile(`^/[A-Za-z0-9/_.\-]{0,120}$`)
	safeName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,40}$`)
)

// facts is what one source's history says, for the advice rules.
type facts struct {
	behind           bool
	unproxied        int64
	name, id, parser string
	minutes          int64 // span of the data
	req              uint64
	lat, ua, sized   bool
	lines, skipped   int64
	bad              string
	m                *maps
	threat           [nThreat]uint32
	busyClient       uint32 // busiest minute of any client that raised no alert
	busyMinute       uint32 // 99th percentile of requests a minute
	alerts           []*Alert
	queries          int64
	asked            []techAsk
	uses             []string
	numbers          []numericParam
	tls              [5]int64
	oldTLS, plain    int64
	methods          []string
	opened           []string // protected pages that began to answer strangers
}

func (e *Engine) facts(s *Source, from, to int64) *facts {
	f := &facts{sized: s.Stack.Sized, behind: s.Forwarded, unproxied: s.Unproxied, name: s.Name, id: s.ID, parser: s.Detected, lines: s.Lines, skipped: s.Skipped, bad: s.BadLine, queries: s.Shapes.Seen, numbers: s.Shapes.numbersUnderAttack(), tls: s.Posture.TLS, oldTLS: s.Posture.OldTLS, plain: s.Posture.Plain, asked: s.Stack.asked(s.newest, e.set.Stack), uses: s.Stack.uses(s.newest), methods: s.Posture.usualMethods(), m: newMaps(hourKeys)}
	if s.newest > 0 {
		f.minutes = (s.newest - s.oldest) / minuteMS
	}
	blamed := map[string]bool{}
	for _, a := range s.alerts {
		if a.Start < to && a.Last >= from {
			f.alerts = append(f.alerts, a)
		}
		if a.Client != "" {
			blamed[a.Client] = true
		}
	}
	for _, a := range f.alerts {
		if a.Kind == "security" && slices.Contains(a.Rules, "access") && !slices.Contains(f.opened, a.Path) && !(func() bool { t := e.set.tuning("access"); return t.excepted(a.Path) })() && len(f.opened) < 5 {
			f.opened = append(f.opened, a.Path)
		}
	}
	var per []uint32
	s.each(from/minuteMS, to/minuteMS+1, func(_ int64, m *Minute) {
		f.req += uint64(m.Req)
		f.lat = f.lat || m.LatN > 0
		per = append(per, m.Req)
		if m.D != nil {
			for i := range m.D.IPs {
				if r := &m.D.IPs[i]; r.Req > f.busyClient && !blamed[r.K] && r.Attacks() == 0 {
					f.busyClient = r.Req
				}
			}
		}
	})
	if len(per) > 0 {
		slices.Sort(per)
		f.busyMinute = per[len(per)*99/100]
	}
	s.gather(f.m, from/minuteMS, to/minuteMS+1)
	for ip, x := range f.m.ips {
		if e.white.has(ip) {
			continue
		}
		for i, v := range x.Threat {
			f.threat[i] += v
		}
	}
	var none, all uint32
	for k, v := range f.m.agents {
		all += v
		if k == "(none)" {
			none += v
		}
	}
	f.ua = none < all
	return f
}

func roundUp(v float64) int {
	for _, s := range []float64{5, 10, 50, 100, 500, 1000} {
		if v <= s*20 {
			return int(math.Ceil(v/s) * s)
		}
	}
	return int(math.Ceil(v/5000) * 5000)
}

func count(n uint32, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%s %ss", num(float64(n)), one)
}

// Recommend studies the last 7 days of data in each source and proposes
// configuration changes. Nothing is changed by calling it.
func (e *Engine) Recommend(id string, hook bool) []Advice {
	e.mu.RLock()
	set := e.set
	var fs []*facts
	for _, s := range e.pick(id) {
		if s.newest > 0 {
			fs = append(fs, e.facts(s, s.newest-7*24*hourMS, s.newest+minuteMS))
		}
	}
	e.mu.RUnlock()
	out := []Advice{}
	idx := map[string]int{}
	if a, ok := e.countryAdvice(); ok && !slices.Contains(set.Dismissed, a.ID) {
		out = append(out, a)
	}
	for _, a := range guardAdvice(&set, func(rule string) (n int64) {
		for _, f := range fs {
			for i, t := range parse.ThreatNames {
				if t.Key == rule {
					n += int64(f.threat[i])
				}
			}
		}
		return
	}) {
		a.Snippets, a.Sources = []Snippet{}, []string{}
		out = append(out, a)
	}
	add := func(f *facts, a Advice) {
		if slices.Contains(set.Dismissed, a.ID) {
			return
		}
		if i, ok := idx[a.ID]; ok { // the same advice from another source
			out[i].Sources = append(out[i].Sources, f.name)
			out[i].Why += " " + f.name + ": " + a.Why
			return
		}
		if len(fs) > 1 {
			a.Why = f.name + ": " + a.Why
		}
		a.Sources = []string{f.name}
		if a.Snippets == nil {
			a.Snippets = []Snippet{}
		}
		idx[a.ID] = len(out)
		out = append(out, orderSnippets(a, f.parser))
	}
	for _, f := range fs {
		if f.req > 0 {
			monitorAdvice(f, &set, hook, add)
			serverAdvice(f, &set, add)
		}
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Priority] < rank[out[j].Priority] })
	return out
}

// orderSnippets puts the server that wrote the log first.
func orderSnippets(a Advice, parser string) Advice {
	want := map[string]string{"iis": "IIS", "traefik": "Traefik", "haproxy": "HAProxy", "vhost_combined": "Apache", "custom (apache)": "Apache"}[parser]
	sort.SliceStable(a.Snippets, func(i, j int) bool { return a.Snippets[i].Server == want && a.Snippets[j].Server != want })
	return a
}

func monitorAdvice(f *facts, set *Settings, hook bool, add func(*facts, Advice)) {
	formats := []Snippet{
		{"Nginx", "http { } block, then reload", "log_format monitor '$remote_addr - $remote_user [$time_local] \"$request\" '\n                   '$status $body_bytes_sent \"$http_referer\" '\n                   '\"$http_user_agent\" $request_time tls=$ssl_protocol';\naccess_log /var/log/nginx/access.log monitor;"},
		{"Apache", "virtual host or main config, then reload (2.4.13 or later)", "LogFormat \"%h %l %u %t \\\"%r\\\" %>s %O \\\"%{Referer}i\\\" \\\"%{User-Agent}i\\\" rt_ms=%{ms}T tls=%{SSL_PROTOCOL}x\" monitor\nCustomLog ${APACHE_LOG_DIR}/access.log monitor"},
		{"IIS", "IIS Manager, your site, Logging, Select Fields", "Tick: Bytes Sent (sc-bytes), Time Taken (time-taken) and Server Port (s-port)"},
	}
	noTLS := f.tls[parse.TLSNone]+f.tls[parse.TLSOld]+f.tls[parse.TLS12]+f.tls[parse.TLS13] == 0
	how := "Add it to the end of each log line. The monitor recognises both formats below without further setup, and carries on with the same file."
	if !f.lat {
		why := "this log has no response time, so slow pages and overload cannot be seen."
		if noTLS {
			why = "this log has no response time or encryption details, so slow pages, overload and weakened connections cannot be seen."
		}
		add(f, Advice{ID: "log-latency", Area: "monitor", Priority: "medium", Title: "Log response times and encryption", Why: why, How: how, Snippets: formats})
	} else if noTLS && f.parser != "haproxy" {
		add(f, Advice{ID: "log-tls", Area: "monitor", Priority: "medium", Title: "Log which encryption each request used",
			Why: "this log does not say how connections were encrypted, so a fall back to plain HTTP or an outdated protocol cannot be seen.", How: how, Snippets: formats[:2]})
	}
	if !f.sized && f.req >= 100 {
		add(f, Advice{ID: "log-size", Area: "monitor", Priority: "high", Title: "Log how large each answer is",
			Why: "this log does not say how many bytes were sent. Without that, the monitor cannot tell a leaked file or a successful attack from a page your site sends for every address. It reports more false alarms, and stops after a number of different files.",
			How: "Add the size to each log line. On IIS it is not among the default fields of older versions.",
			Snippets: []Snippet{{"Nginx", "log_format", "Add $body_bytes_sent"}, {"Apache", "LogFormat", "Add %O, or %b"},
				{"IIS", "IIS Manager, your site, Logging, Select Fields", "Tick: Bytes Sent (sc-bytes)"}}})
	}
	if !f.ua {
		add(f, Advice{ID: "log-agent", Area: "monitor", Priority: "medium", Title: "Log the browser and referrer",
			Why: "none of the requests carry a user agent, so attack tools and bots cannot be told from people.",
			How: "Switch from the common to the combined log format.",
			Snippets: []Snippet{{"Nginx", "http { } or server { } block", "access_log /var/log/nginx/access.log combined;"}, {"Apache", "virtual host", "CustomLog ${APACHE_LOG_DIR}/access.log combined"},
				{"IIS", "IIS Manager, your site, Logging, Select Fields", "Tick: User Agent (cs(User-Agent)) and Referer (cs(Referer))"}}})
	}
	if f.queries == 0 && f.req >= 1000 {
		add(f, Advice{ID: "log-query", Area: "monitor", Priority: "medium", Title: "Check that query strings are logged",
			Why:      "no request in this log has a query string, so injection attempts and unusual queries cannot be seen. If your site never uses them, dismiss this.",
			How:      "Log the full request line rather than only the path.",
			Snippets: []Snippet{{"Nginx", "log_format", "Use $request or $request_uri, not $uri"}, {"Apache", "LogFormat", "Use %r, or %U%q instead of %U"}, {"IIS", "IIS Manager, your site, Logging, Select Fields", "Tick: URI Query (cs-uri-query)"}}})
	}
	if t := f.lines; t > 100 && f.skipped*100 > t {
		add(f, Advice{ID: "log-format", Area: "monitor", Priority: "high", Title: "Tell the monitor your exact log format",
			Why: fmt.Sprintf("%d of %d lines could not be read, so attacks in them are invisible. For example: %s", f.skipped, t, clip(f.bad, 140)),
			How: "Copy the log_format (Nginx) or LogFormat (Apache) line from your server configuration and add the log again with it, under Sources."})
	}
	// Most requests coming through private addresses means proxies, however
	// many there are.
	var share uint64
	var proxies []string
	for _, r := range f.m.topIPs(len(f.m.ips), func(s *IPStat) uint32 { return s.Req }) {
		if uint64(r.Req)*50 < f.req || len(proxies) == 20 {
			break
		}
		if a, err := netip.ParseAddr(r.K); err == nil && (a.IsPrivate() || a.IsLoopback()) {
			share += uint64(r.Req)
			proxies = append(proxies, a.String())
		}
	}
	if f.req > 500 && share*100 > f.req*80 {
		lines := func(before, after, sep string) string {
			var l []string
			for _, p := range proxies {
				l = append(l, before+p+after)
			}
			return strings.Join(l, sep)
		}
		add(f, Advice{ID: "real-ip", Area: "monitor", Priority: "high", Title: "Record the visitor's address, not your proxy's",
			Why:     fmt.Sprintf("%.0f%% of requests appear to come from %s. That looks like a load balancer or proxy, and it hides who is attacking.", 100*float64(share)/float64(f.req), strings.Join(proxies, ", ")),
			How:     "Make the web server take the client address from X-Forwarded-For. If your log already ends with that header, you can instead add the log again under Sources with \"Behind a proxy\" ticked and your proxies' addresses filled in.",
			Caution: "Only list proxies you control. Anyone else could fake the header.",
			Snippets: []Snippet{
				{"Nginx", "http { } or server { } block", lines("set_real_ip_from ", ";", "\n") + "\nreal_ip_header X-Forwarded-For;\nreal_ip_recursive on;"},
				{"Apache", "main config, with mod_remoteip enabled; use %a instead of %h in LogFormat", "RemoteIPHeader X-Forwarded-For\nRemoteIPInternalProxy " + strings.Join(proxies, " ")},
				{"Caddy", "global options block", "servers {\n    trusted_proxies static " + strings.Join(proxies, " ") + "\n}"},
				{"Traefik", "static configuration", "entryPoints:\n  websecure:\n    forwardedHeaders:\n      trustedIPs:\n" + lines("        - \"", "\"", "\n")},
			}})
	}
	if t := f.lines - f.skipped; f.behind && f.unproxied*20 > t {
		add(f, Advice{ID: "proxies", Area: "monitor", Priority: "high", Title: "Name the proxies in front of your site",
			Why:     fmt.Sprintf("%d of %d requests carried a visitor's address (X-Forwarded-For) from a machine you have not named as your proxy, so the monitor used that machine's address instead.", f.unproxied, t),
			How:     "Under Sources, More options, tick \"Behind a proxy\" and enter the addresses of your proxies or the published ranges of your CDN. Then add the log again under the same site name. This counts for requests read from then on.",
			Caution: "Only list proxies you control or pay for. Anyone else could write any address into the header, even one from your whitelist."})
	}
	if f.minutes < 2*day {
		add(f, Advice{ID: "history", Area: "monitor", Priority: "low", Title: "Import older logs, so daily patterns are known",
			Why: fmt.Sprintf("there are only %s of history. After two full days the monitor compares each minute with the same time on earlier days.", span(f.minutes)),
			How: "Import your rotated logs, such as access.log.1 and access.log.2.gz, into the same source. Files that were already read are recognised and not counted twice."})
	}
	if f.minutes >= 6*60 && f.busyClient > 0 {
		want := max(roundUp(float64(f.busyClient)*3), 60)
		if want*2 <= set.FloodPerMin {
			add(f, Advice{ID: fmt.Sprintf("flood-%d", want), Area: "monitor", Priority: "medium", Title: fmt.Sprintf("Lower the flood limit to %d requests a minute", want),
				Why:   fmt.Sprintf("the busiest ordinary client made %d requests in a minute, far below the current limit of %d. A flood could stay under it unnoticed.", f.busyClient, set.FloodPerMin),
				How:   "This changes the monitor's own setting. It does not block anyone.",
				Apply: map[string]any{"floodPerMin": want}, ApplyTo: "Flood limit"})
		}
		wantMin := max(roundUp(float64(f.busyMinute)*2), 20)
		if wantMin*2 <= set.MinRequests {
			add(f, Advice{ID: fmt.Sprintf("min-%d", wantMin), Area: "monitor", Priority: "medium", Title: fmt.Sprintf("Notice smaller spikes, from %d requests a minute", wantMin),
				Why:   fmt.Sprintf("99%% of minutes have %d requests or fewer, but rises below %d a minute are ignored at the moment.", f.busyMinute, set.MinRequests),
				How:   "This changes the monitor's own setting.",
				Apply: map[string]any{"minRequests": wantMin}, ApplyTo: "Smallest spike"})
		}
	}
	var floods, spikes uint32
	from := map[string]uint32{}
	for _, a := range f.alerts {
		if a.Kind == "client" && a.signals["Request flood"] > 0 && len(a.signals) == 1 && a.Severity != "critical" {
			floods++
			from[a.Client]++
		}
		if a.Kind == "spike" || a.Kind == "errors" || a.Kind == "slow" {
			spikes++
		}
	}
	// Making the monitor less watchful is never one click away: a flood of
	// false alarms can be somebody's doing.
	days := max(float64(min(f.minutes, 7*day))/day, 1)
	if float64(floods)/days >= 5 {
		var who []string
		for _, kv := range topKV(from, 5) {
			who = append(who, fmt.Sprintf("%s (%d)", kv.K, kv.N))
		}
		add(f, Advice{ID: "floods", Area: "monitor", Priority: "medium", Title: "Look into the addresses behind many flood alerts",
			Why:     fmt.Sprintf("%d flood alerts were about clients that did nothing else suspicious. Most came from %s.", floods, strings.Join(who, ", ")),
			How:     "If you know an address, open one of its alerts and silence the rule for it, for a number of days. If you know none of them, rate-limit them in the web server.",
			Caution: "You can raise the limit under Settings, Detection rules, but then you will not hear about other floods below it either."})
	}
	if float64(spikes)/days >= 12 && set.Sensitivity != "low" {
		add(f, Advice{ID: "spikes", Area: "monitor", Priority: "medium", Title: "Find out why there are so many spikes",
			Why:     fmt.Sprintf("there were about %.0f spike alerts a day. Either this traffic is naturally uneven, or somebody keeps causing them.", float64(spikes)/days),
			How:     "Look at who and what is behind them first. If they are ordinary, choose a lower sensitivity for that one rule under Settings, Detection rules.",
			Caution: "A lower sensitivity also hides real attacks of the same size."})
	}
	// Patient password guessing that never reaches the 5 minute limit.
	flagged := map[string]bool{}
	for _, a := range f.alerts {
		flagged[a.Client] = true
	}
	slow, worst := 0, IPRow{}
	for k, s := range f.m.ips {
		if s.Login >= 100 && s.Login*2 > s.Req && !flagged[k] {
			slow++
			if s.Login > worst.Login {
				worst = IPRow{k, *s}
			}
		}
	}
	if slow > 0 && set.LoginAttempts > 5 {
		want := max(set.LoginAttempts/3, 5)
		add(f, Advice{ID: fmt.Sprintf("login-%d", want), Area: "monitor", Priority: "high", Title: fmt.Sprintf("Lower the login limit to %d attempts in 5 minutes", want),
			Why:   fmt.Sprintf("%s mostly made login attempts (%d in the period) but too slowly to raise an alert.", worst.K, worst.Login),
			How:   "This changes the monitor's own setting.",
			Apply: map[string]any{"loginAttempts": want}, ApplyTo: "Login attempts"})
	}
	has5 := slices.ContainsFunc(set.Rules, func(r Rule) bool { return r.Metric == "error5_pct" })
	var e5 uint32
	for _, p := range f.m.paths {
		e5 += p.E5
	}
	if e5 > 0 && !has5 && f.req >= 1000 {
		add(f, Advice{ID: "rule-5xx", Area: "monitor", Priority: "low", Title: "Add a fixed limit for server errors",
			Why:   fmt.Sprintf("%s occurred. Spike detection only notices a jump, so a fixed limit also catches errors that creep up slowly.", count(e5, "server error")),
			How:   "Adds a rule: more than 5% server errors for 3 minutes in a row is critical.",
			Apply: map[string]any{"addRule": Rule{"Server errors above 5%", "error5_pct", ">", 5, 3, "critical"}}, ApplyTo: "Rules"})
	}
	if !hook {
		add(f, Advice{ID: "hook", Area: "monitor", Priority: "low", Title: "Run a command when an alert is raised",
			Why: "alerts are only shown in this window and written to alerts.jsonl. Nobody is told while the window is closed.",
			How: "Start the monitor with --on-alert and a program or script. It receives the alert as JSON on standard input, and could show a desktop message or sound a buzzer. It runs on this machine only.",
			Snippets: []Snippet{
				{"Linux", "a script such as /usr/local/bin/web-alert, made executable", "#!/bin/sh\n# needs a desktop session; WTM_TITLE and WTM_SEVERITY are set by the monitor\nexec notify-send -u critical \"$WTM_SEVERITY\" \"$WTM_TITLE\""},
				{"macOS", "a script such as /usr/local/bin/web-alert, made executable", "#!/bin/sh\nexec osascript -e 'display notification (system attribute \"WTM_TITLE\") with title \"Web traffic alert\"'"},
			}})
	}
	for _, a := range f.alerts {
		ip, err := netip.ParseAddr(a.Client)
		if err != nil || !ip.IsPrivate() && !ip.IsLoopback() || a.Kind != "client" {
			continue
		}
		// An address that much of the traffic comes through is a proxy, and
		// silencing it would silence everyone behind it.
		if x := f.m.ips[a.Client]; x == nil || uint64(x.Req)*50 >= f.req {
			continue
		}
		rules := slices.DeleteFunc(slices.Clone(a.Rules), func(r string) bool { return set.silenced(r, a.Client, time.Now().UnixMilli()) })
		if len(rules) == 0 {
			continue
		}
		add(f, Advice{ID: "silence-" + ip.String() + "-" + strings.Join(rules, "-"), Area: "monitor", Priority: "low", Title: "Silence this kind of alert for " + ip.String() + ", if it is yours",
			Why:     "this address is inside your own network and raised \"" + a.Title + "\". It may be your own scanner, monitoring or backup.",
			How:     "For 30 days, only the rules behind that alert stay silent for this address. Anything else it does is still reported.",
			Caution: "Find out what it is first. A hacked machine inside your network looks the same.",
			Apply:   map[string]any{"silence": Silence{Rule: strings.Join(rules, " "), IP: ip.String()}}, ApplyTo: "Lists"})
		break
	}
	for _, x := range f.opened {
		add(f, Advice{ID: "public-" + fmt.Sprintf("%08x", uint32(hash64(x))), Area: "monitor", Priority: "high", Title: "Confirm whether " + clip(x, 80) + " may be opened by anyone",
			Why:     "this page used to refuse strangers and has started to answer them. The monitor keeps reporting that until you say it is intended.",
			How:     "If you made the page public on purpose, apply this: the rule \"Protected page opened without sign-in\" then leaves it out.",
			Caution: "Open the page in a private browser window first and look at what it shows.",
			Apply:   map[string]any{"public": x}, ApplyTo: "Detection rules"})
	}
}

// guardAdvice reminds the user of choices that keep attacks from being
// reported. It cannot be dismissed, only acted upon.
func guardAdvice(set *Settings, seen func(rule string) int64) []Advice {
	var out []Advice
	var names, ids []string
	missed := int64(0)
	for _, r := range Catalog {
		if t := set.tuning(r.ID); (t.Off || t.everyPage() || r.ID == "drop" && !set.DropAlerts) && (r.Group == "Attacks" || r.Group == "Security of the site" || r.Group == "Files on the server" || r.ID == "drop" || r.ID == "log") {
			names, ids = append(names, r.Name), append(ids, r.ID)
			missed += seen(r.ID)
		}
	}
	if len(ids) > 0 {
		why := "these rules raise no alerts at the moment: " + strings.Join(names, ", ") + "."
		if missed > 0 {
			why += fmt.Sprintf(" In the last 7 days, %d requests matched them. They are marked as ignored under Requests.", missed)
		}
		out = append(out, Advice{ID: "rules-off", Area: "monitor", Priority: "high", Pinned: true, Title: "Detection rules are switched off", Why: why,
			How:   "This switches them on again. To stay silent about less, leave out single pages, or silence a rule for one address.",
			Apply: map[string]any{"rulesOn": ids}, ApplyTo: "Detection rules"})
	}
	// A limit nobody reaches is a rule switched off by another name.
	names = nil
	usual, apply := DefaultSettings(), map[string]any{}
	for _, x := range []struct {
		key, name  string
		now, usual int
	}{{"attackHits", "Attack requests", set.AttackHits, usual.AttackHits}, {"slowHits", "Attack requests in a day", set.SlowHits, usual.SlowHits}, {"loginAttempts", "Password guessing", set.LoginAttempts, usual.LoginAttempts},
		{"notFound", "Scanning for pages", set.NotFound, usual.NotFound}, {"oddQueries", "Unusual query", set.OddQueries, usual.OddQueries}, {"oddMethods", "Unusual method", set.OddMethods, usual.OddMethods}, {"wrongTech", "Technology mismatch", set.WrongTech, usual.WrongTech}} {
		if x.now >= 10*x.usual {
			names = append(names, fmt.Sprintf("%s: %d, usually %d", x.name, x.now, x.usual))
			apply[x.key] = x.usual
		}
	}
	var mins []string
	for _, r := range Catalog {
		if v := set.tuning(r.ID).Min; r.Measure && r.Group == "Attacks" && v >= 10*r.Min {
			names = append(names, fmt.Sprintf("%s: %s, usually %s", r.Name, num(v), num(r.Min)))
			mins = append(mins, r.ID)
		}
	}
	if len(mins) > 0 {
		apply["minsOff"] = mins
	}
	if len(names) > 0 {
		out = append(out, Advice{ID: "limits-high", Area: "monitor", Priority: "high", Pinned: true, Title: "Limits are so high that attacks go unreported", Why: "these limits are at least ten times the usual ones. " + strings.Join(names, "; ") + ".",
			How:   "This puts back the usual limits. If one kind of alert is a nuisance, silence it for one address, or leave out single pages.",
			Apply: apply, ApplyTo: "Detection rules"})
	}
	var wide []string
	for _, x := range set.TrustedIPs {
		if lo, hi, ok := parseSpan(entryAddr(x)); ok && tooWide(lo, hi) {
			wide = append(wide, entryAddr(x))
		}
	}
	if len(wide) > 0 {
		out = append(out, Advice{ID: "wide-whitelist", Area: "monitor", Priority: "high", Pinned: true, Title: "The whitelist ignores a very large range",
			Why: "nothing that comes from " + strings.Join(wide, ", ") + " raises an alert.",
			How: "Under Lists, replace it by the addresses of the servers you mean."})
	}
	return out
}

func span(min int64) string {
	switch {
	case min < 120:
		return fmt.Sprintf("%d minutes", min)
	case min < 2*day:
		return fmt.Sprintf("%d hours", min/60)
	}
	return fmt.Sprintf("%d days", min/day)
}

func serverAdvice(f *facts, set *Settings, add func(*facts, Advice)) {
	threat := func(t parse.Threat) uint32 {
		for i, n := range parse.ThreatNames {
			if n.T == t {
				return f.threat[i]
			}
		}
		return 0
	}
	var exposed []string
	for _, a := range f.alerts {
		if a.Kind == "exposure" && !slices.Contains(exposed, a.Path) {
			exposed = append(exposed, a.Path)
		}
	}
	if n := threat(parse.Probe); n > 0 {
		pr, why := "medium", fmt.Sprintf("%s for private files such as .env, .git and backups. None that matter seem to have been served.", count(n, "request"))
		if len(exposed) > 0 {
			pr, why = "high", fmt.Sprintf("the server answered with success for %s.", strings.Join(exposed[:min(3, len(exposed))], ", "))
		}
		add(f, Advice{ID: "block-dotfiles", Area: "server", Priority: pr, Title: "Refuse hidden files, backups and database dumps", Why: why,
			How:     "Nothing on a public site should need these. The Nginx and Apache rules keep /.well-known working, which certificates rely on.",
			Caution: "If a file was really served, also replace every password and key in it.",
			Snippets: []Snippet{
				{"Nginx", "server { } block", "location ~ /\\.(?!well-known) { return 404; }\nlocation ~* \\.(sql|bak|old|swp)(\\.gz)?$ { return 404; }"},
				{"Apache", "virtual host or main config (mod_alias)", "RedirectMatch 404 \"/\\.(?!well-known)\"\nRedirectMatch 404 \"(?i)\\.(sql|bak|old|swp)(\\.gz)?$\""},
				{"IIS", "web.config", "<configuration>\n  <system.webServer>\n    <security>\n      <requestFiltering>\n        <hiddenSegments>\n          <add segment=\".env\" />\n          <add segment=\".git\" />\n          <add segment=\".svn\" />\n          <add segment=\".aws\" />\n        </hiddenSegments>\n        <fileExtensions>\n          <add fileExtension=\".sql\" allowed=\"false\" />\n          <add fileExtension=\".bak\" allowed=\"false\" />\n          <add fileExtension=\".old\" allowed=\"false\" />\n        </fileExtensions>\n      </requestFiltering>\n    </security>\n  </system.webServer>\n</configuration>"},
				{"Caddy", "site block", "@private path_regexp (?i)(/\\.(env|git|svn|aws|ssh|ht)|\\.(sql|bak|old|swp)$)\nrespond @private 404"},
				{"HAProxy", "frontend", "http-request deny deny_status 404 if { path_reg -i '/\\.(env|git|svn|aws|ssh|ht)' }\nhttp-request deny deny_status 404 if { path_reg -i '\\.(sql|bak|old|swp)$' }"},
				{"Traefik", "dynamic configuration (version 3)", "http:\n  routers:\n    block-private:\n      rule: \"PathRegexp(`(?i)(/\\\\.(env|git|svn|aws|ssh|ht)|\\\\.(sql|bak|old|swp)$)`)\"\n      priority: 1000\n      middlewares: [deny-all]\n      service: noop@internal\n  middlewares:\n    deny-all:\n      ipAllowList:\n        sourceRange: [\"127.0.0.1/32\"]"},
			}})
	}

	stackAdvice(f, add)

	if f.oldTLS > 0 {
		add(f, Advice{ID: "tls-min", Area: "server", Priority: "high", Title: "Turn off outdated encryption",
			Why:     fmt.Sprintf("%d requests were served over TLS 1.1 or older, which can be broken. %d used TLS 1.2 or 1.3.", f.oldTLS, f.tls[parse.TLS12]+f.tls[parse.TLS13]),
			How:     "Accept only TLS 1.2 and 1.3. Every browser of the last ten years supports them.",
			Caution: "Very old devices will stop connecting. Check who made these requests first.",
			Snippets: []Snippet{
				{"Nginx", "http { } or server { } block", "ssl_protocols TLSv1.2 TLSv1.3;"},
				{"Apache", "main config or virtual host", "SSLProtocol -all +TLSv1.2 +TLSv1.3"},
				{"HAProxy", "global section", "ssl-default-bind-options ssl-min-ver TLSv1.2"},
				{"Traefik", "dynamic configuration", "tls:\n  options:\n    default:\n      minVersion: VersionTLS12"},
			}})
	}
	if f.plain >= 5 {
		add(f, Advice{ID: "force-https", Area: "server", Priority: "high", Title: "Redirect plain HTTP to HTTPS",
			Why:     fmt.Sprintf("%d requests were answered with content over an unencrypted connection, although the site also has HTTPS.", f.plain),
			How:     "Answer every plain request with a redirect, so passwords and sessions never travel in the clear.",
			Caution: "Keep /.well-known/acme-challenge on plain HTTP if your certificates are renewed that way.",
			Snippets: []Snippet{
				{"Nginx", "a server { } block of its own; replace the name", "server {\n    listen 80;\n    server_name example.com;\n    return 301 https://$host$request_uri;\n}"},
				{"Apache", "the port 80 virtual host; replace the name", "Redirect permanent \"/\" \"https://example.com/\""},
				{"HAProxy", "frontend", "http-request redirect scheme https code 301 unless { ssl_fc }"},
				{"Traefik", "static configuration", "entryPoints:\n  web:\n    address: \":80\"\n    http:\n      redirections:\n        entryPoint:\n          to: websecure\n          scheme: https"},
			}})
	}
	for _, a := range f.alerts {
		if a.Kind == "security" && strings.HasPrefix(a.key, "security:access:") && safePath.MatchString(a.Path) {
			add(f, Advice{ID: "protect-" + fmt.Sprintf("%08x", uint32(hash64(a.Path))), Area: "server", Priority: "high", Title: "Check the sign-in rule on " + a.Path,
				Why: "it used to refuse or require sign-in, and then answered a request without it.",
				How: "Find out what changed. As a second lock that does not depend on the application, limit the page to your own network. Replace the example range with yours.",
				Snippets: []Snippet{{"Nginx", "server { } block", fmt.Sprintf("location ^~ %s {\n    allow 192.168.0.0/16;\n    deny all;\n    # repeat the proxy_pass or fastcgi_pass lines this page uses today\n}", a.Path)},
					{"Apache", "virtual host", fmt.Sprintf("<Location \"%s\">\n    Require ip 192.168.0.0/16\n</Location>", a.Path)},
					{"HAProxy", "frontend", fmt.Sprintf("http-request deny if { path_beg %s } !{ src 192.168.0.0/16 }", a.Path)}}})
			break
		}
	}

	guess := 0
	for _, a := range f.alerts {
		if a.signals["Password guessing"] > 0 || a.Kind == "logins" {
			guess++
		}
	}
	if guess > 0 {
		path, n := "", uint32(0)
		for k, p := range f.m.paths {
			if p.Login > n && safePath.MatchString(k) { // log text goes into the snippet
				path, n = k, p.Login
			}
		}
		if path != "" {
			q := regexp.QuoteMeta(path)
			add(f, Advice{ID: "limit-login", Area: "server", Priority: "high", Title: "Limit how fast " + path + " can be tried",
				Why:     fmt.Sprintf("%s for password guessing, and %s reached %s.", count(uint32(guess), "alert"), count(n, "login attempt"), path),
				How:     "Ten attempts a minute from one address is generous for people and useless for guessing. Add multi-factor sign-in if the application supports it.",
				Caution: "An office behind one address shares the limit.",
				Snippets: []Snippet{
					{"Nginx", "first line in http { }, the rest in server { }", fmt.Sprintf("limit_req_zone $binary_remote_addr zone=login:10m rate=10r/m;\n\nlocation = %s {\n    limit_req zone=login burst=5 nodelay;\n    limit_req_status 429;\n    # repeat the proxy_pass or fastcgi_pass lines this page uses today\n}", path)},
					{"Apache", "Apache has no built-in limit, so use fail2ban", fmt.Sprintf("# /etc/fail2ban/filter.d/weblogin.conf\n[Definition]\nfailregex = ^<HOST> .* \"POST %s[^\"]*\"\n\n# /etc/fail2ban/jail.d/weblogin.local\n[weblogin]\nenabled  = true\nport     = http,https\nfilter   = weblogin\nlogpath  = /var/log/apache2/access.log\nmaxretry = 10\nfindtime = 300\nbantime  = 3600", q)},
					{"IIS", "web.config, with the Dynamic IP Restrictions feature installed", fmt.Sprintf("<configuration>\n  <location path=\"%s\">\n    <system.webServer>\n      <security>\n        <dynamicIpSecurity>\n          <denyByRequestRate enabled=\"true\" maxRequests=\"10\"\n                             requestIntervalInMilliseconds=\"60000\" />\n        </dynamicIpSecurity>\n      </security>\n    </system.webServer>\n  </location>\n</configuration>", strings.TrimPrefix(path, "/"))},
					{"HAProxy", "frontend", fmt.Sprintf("stick-table type ipv6 size 100k expire 10m store http_req_rate(1m)\nhttp-request track-sc0 src if METH_POST { path %s }\nhttp-request deny deny_status 429 if METH_POST { path %s } { sc_http_req_rate(0) gt 10 }", path, path)},
					{"Traefik", "dynamic configuration; attach to a router for this path", "http:\n  middlewares:\n    login-limit:\n      rateLimit:\n        average: 10\n        period: 1m\n        burst: 5"},
				}})
		}
	}

	if n := threat(parse.SQLi) + threat(parse.XSS) + threat(parse.Traversal) + threat(parse.RCE); n >= 10 {
		var kinds []string
		for i, t := range parse.ThreatNames[:4] {
			if f.threat[i] > 0 {
				kinds = append(kinds, fmt.Sprintf("%s (%s)", lowerFirst(t.Name), num(float64(f.threat[i]))))
			}
		}
		add(f, Advice{ID: "waf", Area: "server", Priority: "high", Title: "Put a web application firewall in front of the site",
			Why:     "attacks were seen in requests: " + strings.Join(kinds, ", ") + ".",
			How:     "ModSecurity with the free OWASP Core Rule Set stops the common forms. Start in detection-only mode, read its log for a week, then switch to On.",
			Caution: "A firewall buys time. Keep the application and its plugins updated.",
			Snippets: []Snippet{
				{"Nginx", "server { } block, with the ModSecurity module installed", "modsecurity on;\nmodsecurity_rules_file /etc/nginx/modsec/main.conf;"},
				{"Apache", "main config, with mod_security2 and the Core Rule Set installed", "<IfModule security2_module>\n    SecRuleEngine DetectionOnly\n    SecRequestBodyAccess On\n</IfModule>"},
				{"IIS", "web.config; a simple built-in filter for query strings", "<configuration>\n  <system.webServer>\n    <security>\n      <requestFiltering>\n        <denyQueryStringSequences>\n          <add sequence=\"&lt;script\" />\n          <add sequence=\"../\" />\n          <add sequence=\"union select\" />\n          <add sequence=\"${jndi:\" />\n        </denyQueryStringSequences>\n      </requestFiltering>\n    </security>\n  </system.webServer>\n</configuration>"},
			}})
	}

	if len(f.numbers) > 0 {
		var ap, ha, names []string
		for _, p := range f.numbers[:min(5, len(f.numbers))] {
			names = append(names, fmt.Sprintf("%s on %s", p.name, p.path))
			ap = append(ap, fmt.Sprintf("RewriteCond %%{REQUEST_URI} \"^%s$\"\nRewriteCond %%{QUERY_STRING} \"(^|&)%s=-?[0-9.]*[^0-9.&]\"\nRewriteRule ^ - [R=400,L]", regexp.QuoteMeta(p.path), p.name))
			ha = append(ha, fmt.Sprintf("http-request deny deny_status 400 if { path %s } { url_param(%s) -m found } !{ url_param(%s) -m reg ^-?[0-9.]*$ }", p.path, p.name, p.name))
		}
		var maps, ifs []string
		for i, p := range f.numbers[:min(5, len(f.numbers))] {
			maps = append(maps, fmt.Sprintf("map \"$uri:$arg_%s\" $bad_query_%d {\n    default 0;\n    \"~^%s:-?[0-9.]*[^0-9.]\" 1;\n}", p.name, i+1, regexp.QuoteMeta(p.path)))
			ifs = append(ifs, fmt.Sprintf("if ($bad_query_%d) { return 400; }", i+1))
		}
		add(f, Advice{ID: "typed-query", Area: "server", Priority: "medium", Title: "Refuse values that cannot be right",
			Why:     fmt.Sprintf("real visitors always send a number for %s, but other values were tried %d times.", strings.Join(names, ", "), f.numbers[0].odd),
			How:     "These rules answer 400 when such a parameter is not a number. The monitor worked them out from your own traffic.",
			Caution: "Check with whoever maintains the application that these are always numbers. The application should validate them as well.",
			Snippets: []Snippet{
				{"Nginx", "map in http { }, if in server { }", strings.Join(maps, "\n") + "\n\n" + strings.Join(ifs, "\n")},
				{"Apache", "virtual host (mod_rewrite)", "RewriteEngine On\n" + strings.Join(ap, "\n")},
				{"HAProxy", "frontend", strings.Join(ha, "\n")},
			}})
	}

	// The worst clients, by address. Only parsed addresses reach a snippet.
	var ips []string
	for i := len(f.alerts) - 1; i >= 0 && len(ips) < 10; i-- {
		a := f.alerts[i]
		ip, err := netip.ParseAddr(a.Client)
		if a.Kind != "client" || err != nil || ip.IsPrivate() || ip.IsLoopback() || slices.Contains(ips, ip.String()) {
			continue
		}
		if a.Severity == "critical" || len(a.signals) > 1 {
			ips = append(ips, ip.String())
		}
	}
	if len(ips) > 0 {
		add(f, Advice{ID: "block-" + fmt.Sprintf("%08x", uint32(hash64(strings.Join(ips, ",")))), Area: "server", Priority: "high", Title: fmt.Sprintf("Block %s behind the worst attacks", addresses(len(ips))),
			Why:      "these clients raised critical or combined alerts in the last 7 days: " + strings.Join(ips, ", ") + ".",
			How:      "Blocking at your firewall is cheaper still, if you can. Review the list each month.",
			Caution:  "Addresses get reassigned and attackers move, so treat this as first aid, not as protection.",
			Snippets: denySnippets(ips)})
	}

	var listed []string
	for _, a := range f.alerts {
		if a.Kind != "blacklist" {
			continue
		}
		for _, kv := range topKV(a.signals, 10) {
			if ip, err := netip.ParseAddr(kv.K); err == nil && !ip.IsPrivate() && !slices.Contains(listed, ip.String()) && !slices.Contains(ips, ip.String()) && len(listed) < 20 {
				listed = append(listed, ip.String())
			}
		}
	}
	if len(listed) > 0 {
		add(f, Advice{ID: "blacklisted-" + fmt.Sprintf("%08x", uint32(hash64(strings.Join(listed, ",")))), Area: "server", Priority: "high", Title: fmt.Sprintf("Block %s from your blacklist", addresses(len(listed))),
			Why:      "blacklisted addresses reached this site in the last 7 days: " + strings.Join(listed, ", ") + ".",
			How:      "The monitor only watches. These lines make your web server refuse them.",
			Caution:  "If one of them turns out to be welcome, take it off the blacklist too.",
			Snippets: denySnippets(listed)})
	}

	var nets []string
	for i := len(f.alerts) - 1; i >= 0 && len(nets) < 10; i-- {
		a := f.alerts[i]
		p, err := netip.ParsePrefix(a.Client)
		if a.Kind == "range" && a.Severity == "critical" && err == nil && !p.Addr().IsPrivate() && !slices.Contains(nets, p.String()) {
			nets = append(nets, p.String())
		}
	}
	if len(nets) > 0 {
		add(f, Advice{ID: "ranges-" + fmt.Sprintf("%08x", uint32(hash64(strings.Join(nets, ",")))), Area: "server", Priority: "high", Title: "Block address ranges that attack together",
			Why:      "many addresses from " + strings.Join(nets, ", ") + " misbehaved in the same few minutes, each too quietly to stand out alone.",
			How:      "Look up who owns a range before blocking it. Hosting companies rarely send real visitors; internet providers do.",
			Caution:  "This blocks everyone in the range, so review it after a week.",
			Snippets: denySnippets(nets)})
	}

	var flood uint32
	for _, a := range f.alerts {
		flood = max(flood, a.signals["Request flood"])
	}
	if flood > 0 {
		limit := max(roundUp(float64(f.busyClient)*2/60), 5) // requests a second
		add(f, Advice{ID: "limit-rate", Area: "server", Priority: "medium", Title: "Limit requests per client",
			Why:     fmt.Sprintf("one client sent %d requests in a minute. The busiest ordinary client sent %d.", flood, f.busyClient),
			How:     fmt.Sprintf("The limit of %d requests a second leaves room above your busiest ordinary client. Short bursts are allowed, because pages load many files at once.", limit),
			Caution: "Behind a proxy or CDN, first make the server see real visitor addresses, or everyone will share one limit.",
			Snippets: []Snippet{
				{"Nginx", "first line in http { }, the rest in server { }", fmt.Sprintf("limit_req_zone $binary_remote_addr zone=perclient:10m rate=%dr/s;\n\nlimit_req zone=perclient burst=%d nodelay;\nlimit_req_status 429;", limit, limit*10)},
				{"IIS", "web.config, with the Dynamic IP Restrictions feature installed", fmt.Sprintf("<configuration>\n  <system.webServer>\n    <security>\n      <dynamicIpSecurity>\n        <denyByRequestRate enabled=\"true\" maxRequests=\"%d\"\n                           requestIntervalInMilliseconds=\"10000\" />\n      </dynamicIpSecurity>\n    </security>\n  </system.webServer>\n</configuration>", limit*10)},
				{"HAProxy", "frontend", fmt.Sprintf("stick-table type ipv6 size 100k expire 5m store http_req_rate(10s)\nhttp-request track-sc1 src\nhttp-request deny deny_status 429 if { sc_http_req_rate(1) gt %d }", limit*10)},
				{"Traefik", "dynamic configuration; attach to your routers", fmt.Sprintf("http:\n  middlewares:\n    per-client:\n      rateLimit:\n        average: %d\n        burst: %d", limit, limit*10)},
			}})
	}

	if n := threat(parse.Tool); n >= 20 {
		add(f, Advice{ID: "block-tools", Area: "server", Priority: "low", Title: "Refuse well-known attack tools",
			Why:     fmt.Sprintf("%s came from tools that announce themselves, such as sqlmap or Nikto.", count(n, "request")),
			How:     "This only stops careless attackers, but it removes a lot of noise.",
			Caution: "Your own security scans would be refused too.",
			Snippets: []Snippet{
				{"Nginx", "map in http { }, if in server { }", "map $http_user_agent $attack_tool {\n    default 0;\n    ~*(sqlmap|nikto|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|feroxbuster|ffuf) 1;\n}\n\nif ($attack_tool) { return 403; }"},
				{"Apache", "virtual host (mod_rewrite)", "RewriteEngine On\nRewriteCond %{HTTP_USER_AGENT} (sqlmap|nikto|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|feroxbuster|ffuf) [NC]\nRewriteRule ^ - [F]"},
				{"Caddy", "site block", "@tools header_regexp User-Agent (?i)(sqlmap|nikto|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|feroxbuster|ffuf)\nrespond @tools 403"},
				{"HAProxy", "frontend", "http-request deny if { req.hdr(user-agent) -i -m reg (sqlmap|nikto|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|feroxbuster|ffuf) }"},
			}})
	}

	if x := f.m.paths["/xmlrpc.php"]; x != nil && x.Req >= 20 && x.E4*2 < x.Req {
		add(f, Advice{ID: "xmlrpc", Area: "server", Priority: "medium", Title: "Turn off WordPress XML-RPC",
			Why:      fmt.Sprintf("/xmlrpc.php was called %d times and mostly answered. It lets attackers try many passwords in one request.", x.Req),
			How:      "Block the file unless you use the WordPress mobile app or Jetpack.",
			Snippets: []Snippet{{"Nginx", "server { } block", "location = /xmlrpc.php { return 403; }"}, {"Apache", "virtual host", "<Files \"xmlrpc.php\">\n    Require all denied\n</Files>"}, {"Caddy", "site block", "respond /xmlrpc.php 403"}}})
	}
	for _, p := range []string{"/server-status", "/phpmyadmin/", "/phpmyadmin/index.php", "/actuator/health", "/manager/html", "/adminer.php"} {
		if x := f.m.paths[p]; x != nil && x.ProbeOK > 0 {
			add(f, Advice{ID: "admin-pages", Area: "server", Priority: "high", Title: "Hide " + p + " from the internet",
				Why: fmt.Sprintf("%s was answered with success %d times.", p, x.ProbeOK),
				How: "Allow it only from your own network. Replace the example range with yours.",
				Snippets: []Snippet{{"Nginx", "server { } block", fmt.Sprintf("location ^~ %s {\n    allow 192.168.0.0/16;\n    deny all;\n    # repeat the proxy_pass or fastcgi_pass lines this page uses today\n}", p)},
					{"Apache", "virtual host", fmt.Sprintf("<Location \"%s\">\n    Require ip 192.168.0.0/16\n</Location>", p)}}})
			break
		}
	}
	if n := f.threat[oddVerb]; n >= 10 && f.req >= 1000 {
		l := strings.Join(f.methods, " ")
		var verbs []string
		for _, v := range f.methods {
			verbs = append(verbs, fmt.Sprintf("          <add verb=\"%s\" allowed=\"true\" />", v))
		}
		add(f, Advice{ID: "limit-methods-" + strings.ToLower(strings.Join(f.methods, "-")), Area: "server", Priority: "medium", Title: "Accept only the methods your site uses",
			Why:     fmt.Sprintf("%s used a method that does not belong. Your real visitors only use %s.", count(n, "request"), strings.Join(f.methods, ", ")),
			How:     "The list below comes from your own traffic. Everything else is refused.",
			Caution: "Add any method that a rarely used feature or a planned release needs, such as OPTIONS for cross-site API calls.",
			Snippets: []Snippet{
				{"Nginx", "server { } block", "if ($request_method !~ ^(" + strings.Join(f.methods, "|") + ")$) { return 405; }"},
				{"Apache", "virtual host", "<Location \"/\">\n    <LimitExcept " + l + ">\n        Require all denied\n    </LimitExcept>\n</Location>"},
				{"IIS", "web.config", "<configuration>\n  <system.webServer>\n    <security>\n      <requestFiltering>\n        <verbs allowUnlisted=\"false\">\n" + strings.Join(verbs, "\n") + "\n        </verbs>\n      </requestFiltering>\n    </security>\n  </system.webServer>\n</configuration>"},
				{"Caddy", "site block", "@other not method " + l + "\nrespond @other 405"},
				{"HAProxy", "frontend", "http-request deny deny_status 405 unless { method " + l + " }"},
			}})
	}
	if n := f.m.meths["TRACE"] + f.m.meths["TRACK"]; n > 0 {
		add(f, Advice{ID: "trace", Area: "server", Priority: "low", Title: "Turn off the TRACE method", Why: fmt.Sprintf("%s used it. Only scanners do.", count(n, "request")),
			How:      "Nginx and Caddy need no change, because they do not implement TRACE for static content.",
			Snippets: []Snippet{{"Apache", "main config", "TraceEnable off"}, {"IIS", "web.config", "<configuration>\n  <system.webServer>\n    <security>\n      <requestFiltering>\n        <verbs>\n          <add verb=\"TRACE\" allowed=\"false\" />\n          <add verb=\"TRACK\" allowed=\"false\" />\n        </verbs>\n      </requestFiltering>\n    </security>\n  </system.webServer>\n</configuration>"}}})
	}
	var secret uint32
	sp := ""
	for k, p := range f.m.paths {
		if p.Secret > 0 && (sp == "" || p.Secret > f.m.paths[sp].Secret) {
			sp = k
		}
		secret += p.Secret
	}
	if secret >= 3 {
		add(f, Advice{ID: "secrets-in-url", Area: "server", Priority: "high", Title: "Stop sending passwords or tokens in web addresses",
			Why:     fmt.Sprintf("%s had a password, token or session id in the URL, most often on %s. The monitor hides the values in its own storage, but your log files keep them.", count(secret, "request"), clip(sp, 80)),
			How:     "Change the application to send them in a header or in the request body. Until then, leave the query string out of the log and restrict who can read old logs.",
			Caution: "Logging without the query string also hides most injection attacks from this monitor, so treat it as temporary.",
			Snippets: []Snippet{{"Nginx", "http { } block", "log_format noquery '$remote_addr - $remote_user [$time_local] '\n                   '\"$request_method $uri $server_protocol\" $status $body_bytes_sent '\n                   '\"-\" \"$http_user_agent\" $request_time';"},
				{"Apache", "virtual host", "LogFormat \"%h %l %u %t \\\"%m %U %H\\\" %>s %O \\\"-\\\" \\\"%{User-Agent}i\\\"\" noquery"}}})
	}
	add(f, Advice{ID: "baseline", Area: "server", Priority: "low", Title: "Check the basics that logs cannot show",
		Why: "access logs do not reveal response headers or versions, so this is general advice and may already be done.",
		How: "Hide the version number, stop content-type guessing and framing, and force HTTPS if every page supports it.",
		Snippets: []Snippet{
			{"Nginx", "server { } block", "server_tokens off;\nadd_header X-Content-Type-Options nosniff always;\nadd_header X-Frame-Options SAMEORIGIN always;\nadd_header Strict-Transport-Security \"max-age=31536000\" always;"},
			{"Apache", "main config, with mod_headers enabled", "ServerTokens Prod\nServerSignature Off\nHeader always set X-Content-Type-Options nosniff\nHeader always set X-Frame-Options SAMEORIGIN\nHeader always set Strict-Transport-Security \"max-age=31536000\""},
			{"IIS", "web.config", "<configuration>\n  <system.webServer>\n    <security>\n      <requestFiltering removeServerHeader=\"true\" />\n    </security>\n    <httpProtocol>\n      <customHeaders>\n        <remove name=\"X-Powered-By\" />\n        <add name=\"X-Content-Type-Options\" value=\"nosniff\" />\n        <add name=\"X-Frame-Options\" value=\"SAMEORIGIN\" />\n        <add name=\"Strict-Transport-Security\" value=\"max-age=31536000\" />\n      </customHeaders>\n    </httpProtocol>\n  </system.webServer>\n</configuration>"},
			{"Caddy", "site block", "header {\n    -Server\n    X-Content-Type-Options nosniff\n    X-Frame-Options SAMEORIGIN\n    Strict-Transport-Security \"max-age=31536000\"\n}"},
		}})
}

func addresses(n int) string {
	if n == 1 {
		return "the address"
	}
	return fmt.Sprintf("the %d addresses", n)
}

// denySnippets blocks addresses or ranges. Callers pass parsed values only.
func denySnippets(ips []string) []Snippet {
	each := func(f, sep string) string {
		var o []string
		for _, i := range ips {
			o = append(o, fmt.Sprintf(f, i))
		}
		return strings.Join(o, sep)
	}
	var iis []string
	for _, i := range ips {
		p, _ := parsePrefix(i)
		if p.IsSingleIP() || p.Addr().Is6() {
			iis = append(iis, fmt.Sprintf("        <add ipAddress=\"%s\" allowed=\"false\" />", p.Addr()))
		} else {
			mask := ^uint32(0) << (32 - p.Bits())
			iis = append(iis, fmt.Sprintf("        <add ipAddress=\"%s\" subnetMask=\"%d.%d.%d.%d\" allowed=\"false\" />", p.Addr(), mask>>24, mask>>16&255, mask>>8&255, mask&255))
		}
	}
	return []Snippet{
		{"Nginx", "server { } block", each("deny %s;", "\n")},
		{"Apache", "virtual host", "<Location \"/\">\n    <RequireAll>\n        Require all granted\n" + each("        Require not ip %s", "\n") + "\n    </RequireAll>\n</Location>"},
		{"IIS", "web.config, with IP and Domain Restrictions installed", "<configuration>\n  <system.webServer>\n    <security>\n      <ipSecurity allowUnlisted=\"true\">\n" + strings.Join(iis, "\n") + "\n      </ipSecurity>\n    </security>\n  </system.webServer>\n</configuration>"},
		{"Caddy", "site block", "@blocked remote_ip " + each("%s", " ") + "\nabort @blocked"},
		{"HAProxy", "frontend", "http-request deny if { src " + each("%s", " ") + " }"},
		{"Firewall", "Linux with nftables, assuming a table called inet filter with an input chain", nftRules(ips)},
	}
}

func nftRules(ips []string) string {
	var o []string
	for _, i := range ips {
		fam := "ip"
		if strings.Contains(i, ":") {
			fam = "ip6"
		}
		o = append(o, fmt.Sprintf("nft insert rule inet filter input %s saddr %s drop", fam, i))
	}
	return strings.Join(o, "\n")
}

// ApplyAdvice makes a monitor recommendation's change to the settings.
func (e *Engine) ApplyAdvice(id string, hook bool) error {
	for _, a := range e.Recommend("", hook) {
		if a.ID != id || a.Apply == nil {
			continue
		}
		s := e.Settings()
		s.Rules = slices.Clone(s.Rules)
		for k, v := range a.Apply {
			switch k {
			case "floodPerMin":
				s.FloodPerMin = v.(int)
			case "minRequests":
				s.MinRequests = v.(int)
			case "loginAttempts":
				s.LoginAttempts = v.(int)
			case "attackHits":
				s.AttackHits = v.(int)
			case "slowHits":
				s.SlowHits = v.(int)
			case "notFound":
				s.NotFound = v.(int)
			case "oddQueries":
				s.OddQueries = v.(int)
			case "oddMethods":
				s.OddMethods = v.(int)
			case "wrongTech":
				s.WrongTech = v.(int)
			case "minsOff":
				s.Tuning = maps0(s.Tuning)
				for _, id := range v.([]string) {
					t := s.Tuning[id]
					t.Min = 0
					s.Tuning[id] = t
				}
			case "sensitivity":
				s.Sensitivity = v.(string)
			case "addRule":
				s.Rules = append(s.Rules, v.(Rule))
			case "silence":
				x := v.(Silence)
				return e.SilenceRule(strings.Fields(x.Rule), x.IP, 30)
			case "public":
				t := s.Tuning["access"]
				t.Except = append(slices.Clone(t.Except), patternFor(v.(string)))
				s.Tuning = maps0(s.Tuning)
				s.Tuning["access"] = t
			case "rulesOn":
				s.Tuning = maps0(s.Tuning)
				for _, id := range v.([]string) {
					if id == "drop" {
						s.DropAlerts = true
					}
					t := s.Tuning[id]
					t.Off = false
					if t.everyPage() {
						t.Except = nil
					}
					s.Tuning[id] = t
				}
			}
		}
		return e.SetSettings(s)
	}
	return fmt.Errorf("this recommendation no longer applies")
}

func maps0(m map[string]Tuning) map[string]Tuning {
	out := make(map[string]Tuning, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// patternFor turns a page as the monitor groups them, such as /item/#, into
// a pattern. Characters with a meaning in patterns stand for themselves.
func patternFor(page string) string {
	r := strings.NewReplacer("\\", "\\\\", "*", "\\*", "?", "\\?", "[", "\\[")
	seg := strings.Split(page, "/")
	for i, x := range seg {
		if x == "#" {
			seg[i] = "*"
		} else {
			seg[i] = r.Replace(x)
		}
	}
	return strings.Join(seg, "/")
}

// DataRange returns the times covered by a source, or by all of them.
func (e *Engine) DataRange(id string) (from, to int64, live bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, s := range e.pick(id) {
		if s.oldest == 0 {
			continue
		}
		if from == 0 || s.oldest < from {
			from = s.oldest
		}
		to = max(to, s.newest)
		if n := len(s.Events); n > 0 { // a problem with a log comes after its last request
			to = max(to, s.Events[n-1].Time)
		}
		if len(s.Paths) > 0 && time.Now().UnixMilli()-s.newest < 6*hourMS {
			live = true
		}
	}
	return
}

// stackAdvice proposes refusing page types of technologies the site does not
// use. The extensions come from a fixed list, never from the log.
func stackAdvice(f *facts, add func(*facts, Advice)) {
	var ext, names []string
	var n int64
	for _, a := range f.asked {
		for _, t := range parse.Techs {
			if t.Key != a.key || a.n < 10 || len(t.Ext) == 0 {
				continue
			}
			ext, names, n = append(ext, t.Ext...), append(names, t.Name), n+a.n
		}
	}
	if len(ext) == 0 {
		return
	}
	slices.Sort(ext)
	slices.Sort(names)
	alt := strings.Join(ext, "|")
	uses := "It never served any."
	if len(f.uses) > 0 {
		uses = "What it does serve looks like " + strings.Join(f.uses, ", ") + "."
	}
	var iis []string
	for _, x := range ext {
		iis = append(iis, fmt.Sprintf("          <add fileExtension=\".%s\" allowed=\"false\" />", x))
	}
	add(f, Advice{ID: "refuse-tech-" + fmt.Sprintf("%08x", uint32(hash64(alt))), Area: "server", Priority: "medium", Title: "Refuse pages of technology your site does not use",
		Why:     fmt.Sprintf("%s asked for %s pages. %s", count(uint32(n), "request"), strings.Join(names, ", "), uses),
		How:     "The web server can refuse these itself, before they reach your application. That saves work and closes the door if such a file ever ends up on the server by mistake.",
		Caution: "Leave out any type that is part of your site but rarely used, or that old links still point to. If the monitor is wrong about one, tick it under Settings, Technology.",
		Snippets: []Snippet{
			{"Nginx", "server { } block, above other location blocks", "location ~* \\.(" + alt + ")(/|$) { return 404; }"},
			{"Apache", "virtual host or main config (mod_alias)", "RedirectMatch 404 \"(?i)\\.(" + alt + ")(/|$)\""},
			{"IIS", "web.config", "<configuration>\n  <system.webServer>\n    <security>\n      <requestFiltering>\n        <fileExtensions>\n" + strings.Join(iis, "\n") + "\n        </fileExtensions>\n      </requestFiltering>\n    </security>\n  </system.webServer>\n</configuration>"},
			{"Caddy", "site block", "@foreign path_regexp (?i)\\.(" + alt + ")(/|$)\nrespond @foreign 404"},
			{"HAProxy", "frontend", "http-request deny deny_status 404 if { path_reg -i '\\.(" + alt + ")(/|$)' }"},
		}})
}
