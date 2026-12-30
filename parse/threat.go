package parse

import "strings"

// Threat is a set of attack categories recognised in one request.
type Threat uint32

const (
	SQLi Threat = 1 << iota
	XSS
	Traversal
	RCE
	Probe // secrets, backups and admin tools that should not be public
	Tool  // a known attack tool's user agent
	Odd   // the query does not look like this page's queries normally do
	Shift // the request breaks a security habit of the page, site or account
	Verb  // a request method that does not belong here
	Pair  // repeats or shares what an unrelated address does
	Login // a request that submits or fails a login (not an attack by itself)
	Bot
	Secret // a password or token travelled in the URL
	Alien  // asks for a technology this site does not use
	Landed // an injection or a file read that the server answered with success
	Half   // a command injection answered with an error or a redirect, after which it can still have run
)

// Spared is how far a finding is moved up when the user excepted the page
// from its rule: it raises nothing, but it is still on record.
const Spared = 16

// Unsized means that nobody knows how large the answer was. It lies beyond
// the findings that can be spared.
const Unsized Threat = 1 << 30

// Attack is the mask of categories that mean hostile intent.
const Attack = SQLi | XSS | Traversal | RCE | Probe | Tool

// ThreatNames is in the order the monitor counts them; attacks come first.
var ThreatNames = []struct {
	T    Threat
	Key  string
	Name string
}{
	{SQLi, "sqli", "SQL injection"},
	{XSS, "xss", "Cross-site scripting"},
	{Traversal, "traversal", "Path traversal"},
	{RCE, "rce", "Command or code injection"},
	{Probe, "probe", "Sensitive file probe"},
	{Tool, "tool", "Attack tool"},
	{Odd, "query", "Unusual query"},
	{Shift, "security", "Security change"},
	{Verb, "method", "Unusual method"},
	{Pair, "pair", "Paired addresses"},
	{Alien, "technology", "Technology mismatch"},
}

func containsAny(s string, subs []string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

var (
	probe = []string{"/.env", "/.git/", "/.git", "/.svn/", "/.hg/", "/.aws/", "/.ssh/", "/.htpasswd", "/.htaccess", "/.ds_store", "/wp-config", "/config.php.", "/phpmyadmin", "/pma/", "/adminer",
		"/server-status", "/actuator/", "/id_rsa", "/web.config", "/phpinfo.php", "/info.php", "/xmlrpc.php", "/.vscode/", "/docker-compose.y", "/manager/html", "/solr/admin", "/jenkins/", "/console/login", "/owa/auth/", "/_ignition/", "/telescope/", "/vendor/phpunit",
		// credentials
		"/id_dsa", "/id_ecdsa", "/id_ed25519", "/.npmrc", "/.pypirc", "/.netrc", "/.pgpass", "/.my.cnf", "/.git-credentials", "/.dockercfg", "/.docker/", "/.kube/", "/.azure/", "/.config/gcloud", "/.boto", "/.s3cfg", "/credentials.json", "/credentials.xml", "/service-account.json", "/serviceaccountkey.json", "/secrets.json", "/secrets.yml", "/secrets.yaml", "/privkey", "/private.key", "/server.key", "/.vault", "/.bash_history", "/.mysql_history", "/.bashrc", "/.profile",
		// settings of common frameworks
		"/appsettings.", "/connectionstrings.config", "/applicationhost.config", "/global.asax", "/web-inf/", "/meta-inf/", "/application.properties", "/application.yml", "/application-prod", "/config/database.yml", "/config/master.key", "/config/credentials.yml", "/secret_token.rb", "/local_settings.py", "/settings.py", "/sites/default/settings.php", "/localsettings.php", "/configuration.php~", "/parameters.yml", "/app/etc/env.php", "/app/etc/local.xml", "/.user.ini", "/php.ini", "/cfide/administrator",
		// build, deployment and source files
		"/.idea/", "/.bzr/", "/cvs/entries", "/.github/", "/.gitlab-ci", "/.circleci/", "/.travis.yml", "/jenkinsfile", "/dockerfile", "/.terraform", "/terraform.tf", "/ansible.cfg", "/composer.json", "/composer.lock", "/package.json", "/package-lock.json", "/yarn.lock", "/requirements.txt", "/gemfile", "/sftp-config.json", "/.ftpconfig", "/.serverless/",
		// logs and debug pages
		"/trace.axd", "/elmah.axd", "/debug/pprof", "/debug/default/view", "/__debug__/", "/_profiler/", "/rails/info/", "/storage/logs/", "/wp-content/debug.log", "/test.php", "/jmx-console", "/host-manager/", "/hystrix", "/jolokia", "/invoker/", "/mysqladmin/", "/myadmin/", "/pgadmin", "/_cat/indices", "/v2/_catalog", "/containers/json"}
	probeEnd = []string{".sql", ".sql.gz", ".bak", ".old", ".swp", "/backup.zip", "/backup.tar.gz", "/www.zip", "/site.zip", "/database.zip", "/dump.gz",
		".sql.zip", ".sql.bz2", ".sql.xz", ".dump", ".bak.zip", ".backup", ".orig", ".swo", "~", ".sqlite", ".sqlite3", ".mdb", ".kdbx", ".pfx", ".p12", ".jks", ".ppk", ".tfstate", ".tfvars", ".env", ".pem",
		"/debug.log", "/error_log", "/error.log", "/access.log", "/backup.rar", "/backup.7z", "/backup.tar", "/backup.tgz", "/www.tar.gz", "/www.rar", "/site.tar.gz", "/html.zip", "/public_html.zip", "/wwwroot.zip", "/htdocs.zip", "/website.zip", "/src.zip", "/heapdump", "/server-info"}
	tools = []string{"sqlmap", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster", "dirb/", "wpscan", "acunetix", "nessus", "openvas", "nuclei", "feroxbuster", "ffuf", "hydra", "havij", "w3af", "arachni", "wfuzz", "l9explore", "jorgee", "fuzz faster",
		"zaproxy", " zap/", "owasp", "commix", "burp", "dirsearch", "nosqlmap", "xsstrike", "xsser", "tplmap", "joomscan", "droopescan", "cmsmap", "netsparker", "invicti", "appscan", "webinspect", "qualys", "skipfish", "wapiti", "whatweb", "projectdiscovery", "naabu", "rustscan", "metasploit", "jaeles", "kiterunner", "leakix", "l9tcpid", "fimap", "grabber/", "censysinspect", "expanseinc", "paloaltonetworks.com"}
	bots = []string{"bot", "crawl", "spider", "slurp", "facebookexternalhit", "curl/", "wget/", "python-", "go-http-client", "java/", "okhttp", "libwww", "httpclient", "scrapy", "headless", "monitor", "uptime", "pingdom", "axios", "node-fetch", "feed", "preview"}
)

// IsProbePath reports whether a path matches the sensitive-file list.
func IsProbePath(path string) bool {
	return isProbe(normalise(path))
}

func isProbe(p string) bool {
	if containsAny(p, probe) || WebShell(p) {
		return true
	}
	p = strings.TrimRight(p, "/. ") // /site.sql/ and /site.sql%20 reach the same file
	for _, e := range probeEnd {
		if strings.HasSuffix(p, e) {
			return true
		}
	}
	return false
}

// Classify fills r.Threat.
func Classify(r *Record) {
	raw := r.Path
	if r.Query != "" {
		raw = r.Path + "?" + r.Query
	}
	s, broken := normaliseLines(raw)
	path := s
	if i := strings.IndexByte(s, '?'); i >= 0 {
		path = s[:i]
	}
	t := match(s, r.Query != "" || strings.ContainsAny(raw, "%'<(;`\\$&|{*") || strings.Contains(raw, ".."))
	if t&RCE == 0 && commandHidden(s, broken) {
		t |= RCE
	}
	r.Weak = t&SQLi != 0 && strings.Contains(s, "$") && operatorsOnly(s)
	if isProbe(path) || strings.Contains(s, "{__schema") || strings.Contains(s, "{ __schema") {
		t |= Probe
	}
	if ua := r.UA; ua != "" {
		l := strings.ToLower(ua)
		if containsAny(l, tools) {
			t |= Tool | Bot
		} else if containsAny(l, bots) {
			t |= Bot
		}
		t |= matchHeader(ua)
	} else {
		t |= Bot
	}
	// Servers log the user name a browser sent, checked or not.
	t |= matchHeader(r.Referer) | matchHeader(r.User) | matchHeader(r.Host)
	hidden := false
	if r.Method == Unreadable {
		r.Query = MaskText(r.Query)
	} else if r.Query != "" {
		if r.Query, hidden = maskSecrets(r.Query); hidden {
			t |= Secret
		}
	}
	if r.Status == 401 || (strings.EqualFold(r.Method, "POST") || hidden) && isLogin(path) {
		t |= Login
	}
	if r.Method == Invalid {
		if r.Path = MaskText(r.Path); len(r.Path) > 1000 {
			r.Path = r.Path[:1000]
		}
	} else {
		r.Path = maskPath(r.Path)
	}
	r.Referer = maskURL(r.Referer)
	r.Threat = t
}

func hex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// Agent reduces a user agent to a family name.
func Agent(ua string) string {
	if ua == "" {
		return "(none)"
	}
	l := strings.ToLower(ua)
	for _, t := range tools {
		if strings.Contains(l, t) {
			return strings.Trim(t, "/") + " (attack tool)"
		}
	}
	for _, b := range [][2]string{{"googlebot", "Googlebot"}, {"bingbot", "Bingbot"}, {"yandex", "YandexBot"}, {"baiduspider", "Baiduspider"}, {"duckduckbot", "DuckDuckBot"}, {"applebot", "Applebot"},
		{"gptbot", "GPTBot"}, {"claudebot", "ClaudeBot"}, {"ccbot", "CCBot"}, {"bytespider", "Bytespider"}, {"amazonbot", "Amazonbot"}, {"ahrefs", "AhrefsBot"}, {"semrush", "SemrushBot"}, {"mj12bot", "MJ12bot"},
		{"facebookexternalhit", "Facebook preview"}, {"curl/", "curl"}, {"wget/", "Wget"}, {"python-", "Python client"}, {"go-http-client", "Go client"}, {"okhttp", "OkHttp"}} {
		if strings.Contains(l, b[0]) {
			return b[1]
		}
	}
	if containsAny(l, bots) {
		return "Other bot"
	}
	for _, b := range [][2]string{{"edg/", "Edge"}, {"edge/", "Edge"}, {"opr/", "Opera"}, {"samsungbrowser", "Samsung Internet"}, {"firefox/", "Firefox"}, {"fxios", "Firefox"}, {"crios", "Chrome"},
		{"chrome/", "Chrome"}, {"safari/", "Safari"}, {"msie ", "Internet Explorer"}, {"trident/", "Internet Explorer"}} {
		if strings.Contains(l, b[0]) {
			return b[1]
		}
	}
	return "Other"
}
