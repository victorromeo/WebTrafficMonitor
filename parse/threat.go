package parse

import "strings"

// Threat is a set of attack categories recognised in one request.
type Threat uint16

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
)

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
	sqli = []string{"union select", "union all select", "' or '", "' or 1", "\" or 1", "or 1=1", "and 1=1", "and 1=2", "'--", "sleep(", "benchmark(", "waitfor delay", "information_schema",
		"extractvalue(", "updatexml(", "xp_cmdshell", "order by 1--", "pg_sleep", "load_file(", "into outfile", "group_concat(", "';drop", "; drop table"}
	xss  = []string{"<script", "javascript:", "onerror=", "onload=", "<svg", "<img ", "<iframe", "document.cookie", "alert("}
	trav = []string{"../", "..\\", "/etc/passwd", "/etc/shadow", "win.ini", "/proc/self", "boot.ini", "file://", "php://"}
	rce  = []string{"${jndi:", "() {", "cmd.exe", "/bin/sh", "/bin/bash", ";wget ", "|wget ", ";curl ", "|curl ", "`id`", "$(id", "$(curl", "$(wget", ";cat ", "|cat ", "&&cat ",
		"base64_decode(", "system(", "phpinfo(", "eval(", "allow_url_include", "invokefunction", "eval-stdin.php", "/cgi-bin/luci", "/boaform/", "/hnap1", "#_memberaccess", "class.module.classloader", "/shell?", "autodiscover.json?@"}
	probe = []string{"/.env", "/.git/", "/.git", "/.svn/", "/.hg/", "/.aws/", "/.ssh/", "/.htpasswd", "/.htaccess", "/.ds_store", "/wp-config", "/config.php.", "/phpmyadmin", "/pma/", "/adminer",
		"/server-status", "/actuator/", "/id_rsa", "/web.config", "/phpinfo.php", "/info.php", "/xmlrpc.php", "/.vscode/", "/docker-compose.y", "/manager/html", "/solr/admin", "/jenkins/", "/console/login", "/owa/auth/", "/_ignition/", "/telescope/", "/vendor/phpunit", "/shell.php", "/c99.php", "/r57.php", "/wso.php",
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
	tools  = []string{"sqlmap", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster", "dirb/", "wpscan", "acunetix", "nessus", "openvas", "nuclei", "feroxbuster", "ffuf", "hydra", "havij", "w3af", "arachni", "wfuzz", "l9explore", "jorgee", "fuzz faster"}
	logins = []string{"/wp-login.php", "/xmlrpc.php", "/login", "/signin", "/sign-in", "/auth", "/session", "/administrator/index.php", "/token", "/logon"}
	bots   = []string{"bot", "crawl", "spider", "slurp", "facebookexternalhit", "curl/", "wget/", "python-", "go-http-client", "java/", "okhttp", "libwww", "httpclient", "scrapy", "headless", "monitor", "uptime", "pingdom", "axios", "node-fetch", "feed", "preview"}
)

// IsProbePath reports whether a path matches the sensitive-file list.
func IsProbePath(path string) bool {
	p := strings.ToLower(path)
	if containsAny(p, probe) {
		return true
	}
	for _, e := range probeEnd {
		if strings.HasSuffix(p, e) {
			return true
		}
	}
	return false
}

// Classify fills r.Threat.
func Classify(r *Record) {
	var t Threat
	raw := r.Path
	if r.Query != "" {
		raw = r.Path + "?" + r.Query
	}
	s := decode(raw)
	if r.Query != "" || strings.ContainsAny(raw, "%'<(;`\\$") || strings.Contains(raw, "..") {
		if containsAny(s, sqli) {
			t |= SQLi
		}
		if containsAny(s, xss) {
			t |= XSS
		}
		if containsAny(s, trav) {
			t |= Traversal
		}
	}
	if containsAny(s, rce) {
		t |= RCE
	}
	if IsProbePath(strings.SplitN(s, "?", 2)[0]) {
		t |= Probe
	}
	if ua := r.UA; ua != "" {
		l := strings.ToLower(ua)
		if containsAny(l, tools) {
			t |= Tool | Bot
		} else if containsAny(l, bots) {
			t |= Bot
		}
		if strings.Contains(l, "${jndi:") || strings.Contains(l, "() {") {
			t |= RCE
		}
	} else {
		t |= Bot
	}
	if strings.Contains(strings.ToLower(r.Referer), "${jndi:") {
		t |= RCE
	}
	if r.Status == 401 {
		t |= Login
	} else if r.Method == "POST" {
		p := strings.ToLower(r.Path)
		for _, l := range logins {
			if strings.HasSuffix(p, l) {
				t |= Login
				break
			}
		}
	}
	if r.Query != "" {
		if q, found := maskSecrets(r.Query); found {
			r.Query = q
			t |= Secret
		}
	}
	r.Threat = t
}

var secretKeys = []string{"password", "passwd", "pwd", "pass", "token", "access_token", "auth_token", "id_token", "refresh_token", "api_key", "apikey", "secret", "client_secret", "sessionid", "session_id", "phpsessid", "jsessionid"}

// maskSecrets hides the values of parameters that should never be in a URL,
// so that they are not copied into the monitor's own storage.
func maskSecrets(q string) (string, bool) {
	if len(q) < 5 || !strings.Contains(q, "=") {
		return q, false
	}
	found := false
	parts := strings.Split(q, "&")
	for i, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		if !ok || len(v) < 4 {
			continue
		}
		for _, s := range secretKeys {
			if strings.EqualFold(k, s) {
				parts[i], found = k+"=[hidden]", true
				break
			}
		}
	}
	if !found {
		return q, false
	}
	return strings.Join(parts, "&"), true
}

// decode lower-cases and percent-decodes twice, because double encoding is a
// common way around naive filters.
func decode(s string) string {
	for n := 0; n < 2 && strings.IndexByte(s, '%') >= 0; n++ {
		b := make([]byte, 0, len(s))
		for i := 0; i < len(s); i++ {
			if s[i] == '%' && i+2 < len(s) {
				h, l := hex(s[i+1]), hex(s[i+2])
				if h >= 0 && l >= 0 {
					b = append(b, byte(h<<4|l))
					i += 2
					continue
				}
			}
			b = append(b, s[i])
		}
		s = string(b)
	}
	s = strings.ReplaceAll(s, "+", " ")
	s = strings.ReplaceAll(s, "/**/", " ")
	return strings.ToLower(s)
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
