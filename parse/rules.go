package parse

import (
	"regexp"
	"strings"
)

// A rule recognises one form of attack in a normalised request. The regular
// expression only runs when one of the words is present, which keeps reading
// fast.
type rule struct {
	t    Threat
	need []string
	re   *regexp.Regexp // nil: the word alone is enough
}

func rx(t Threat, need, re string) rule {
	return rule{t, strings.Split(need, "\x00"), regexp.MustCompile(re)}
}

func words(t Threat, w ...string) rule { return rule{t, w, nil} }

func (r *rule) match(s string) bool {
	return containsAny(s, r.need) && (r.re == nil || r.re.MatchString(s))
}

// or joins the words of a rule.
func or(w ...string) string { return strings.Join(w, "\x00") }

var sqlRules = []rule{
	words(SQLi, "union select", "union all select", "' or '", "' or 1", "\" or 1", "or 1=1", "and 1=1", "and 1=2", "'--", "sleep(", "benchmark(", "waitfor delay", "information_schema",
		"extractvalue(", "updatexml(", "xp_cmdshell", "xp_dirtree", "order by 1--", "pg_sleep", "load_file(", "into outfile", "into dumpfile", "group_concat(", "';drop", "; drop table", "dbms_pipe.", "utl_http.", "utl_inaddr.", "procedure analyse", "@@version", "@@datadir", "@@hostname"),
	rx(SQLi, "union", `\bunion ?(all |distinct )?[ (]*select\b`),
	rx(SQLi, or("or", "and", "||", "&&"), `['"][ )]*(or|and|xor|\|\||&&)[ (]*['"(]*\w*['") ]*(=|<|>|like |is |in ?\(|between )`),
	rx(SQLi, or(" or", " and", ")or", ")and"), `[ )'"](or|and|xor)[ (]+(\d+)[ )]*[=<>]+[ (]*\d+`),
	rx(SQLi, or("'", `"`), `['"][ )]*(-- |--$|#$|; ?(select|drop|insert|update|delete|exec|declare|waitfor))`),
	rx(SQLi, "select", `[;(] ?select[ (*]|\bselect .{1,200}\bfrom (information_schema|mysql\.|pg_|sys\.|sysobjects|dual|users?\b|all_tables|sqlite_master)`),
	rx(SQLi, ";", `; ?(drop|truncate|alter|create) (table|database|user|view|function)|; ?(insert into|delete from|update \w+ set|exec(ute)?[ (]|declare @)`),
	rx(SQLi, or("or", "and", "||", "&&", "xor"), `['"][ )]*(or|and|xor|\|\||&&)[ (]*(not )?(true|false|exists ?\(|count ?\()`),
	rx(SQLi, or("true", "false"), `[=(]-?\d+[ )]+(or|and|xor) (not )?(true|false)\b`),
	rx(SQLi, or("&&", "||"), `\d[ )]*(&&|\|\|)[ (]*\d+ ?(=|<|>)`),
	rx(SQLi, "convert", `\bconvert ?\( ?(int|numeric|signed|decimal) ?,`),
	// Directory services have a query language too: user=*)(uid=*
	rx(SQLi, ")(", `\*\)+\([|&!(]*[a-z]{1,30}=`),
	rx(SQLi, "sleep", `\bsleep ?\( ?\d`),
	rx(SQLi, "order by", `(['")] ?|\d )order by \d+ ?(,|--|#|$)`),
	rx(SQLi, "group by", `['")] ?group by .{1,60}(--|#$|having )`),
	rx(SQLi, "having", `['")\d] ?having \d+ ?[=<>]`),
	rx(SQLi, "case when", `\(? ?case when .{1,120} then `),
	// The same idea for document databases: user[$ne]=x
	rx(SQLi, "$", `\[\$(ne|eq|gte?|lte?|n?in|regex|where|exists|or|and|not)\]|["']\$(ne|gte?|lte?|n?in|regex|where|or)["'] ?:`),
}

var rules = []rule{
	words(XSS, "<script", "javascript:", "onerror=", "onload=", "<svg", "<img ", "<iframe", "document.cookie", "alert("),
	rx(XSS, "<", `<(img|object|embed|base|meta|math|video|audio|details|body|input|form|link|style|marquee|isindex|template)[ />][^>]*(=|>)`),
	rx(XSS, "on", `[ /"'<]on[a-z]{3,24} ?= ?["'a-z(\[]*[a-z]+ ?[(.\x60]`),
	rx(XSS, "on", `<[a-z]+[ /][^>]*\bon[a-z]{3,24} ?=`),
	rx(XSS, or("script", "data:"), `j ?a ?v ?a ?s ?c ?r ?i ?p ?t ?:|vbscript:|data:text/html|data:[^,]*;base64,phn`),
	rx(XSS, or("document", "window", "string", "confirm", "prompt", "alert", "srcdoc"), `document\.(cookie|domain|write|location)|window\.(location|name|open)|string\.fromcharcode|(alert|confirm|prompt)[(\x60]\d|\[["'](alert|cookie)["']\]|srcdoc=`),

	words(Traversal, "../", `..\`, "/..;", "/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/group", "win.ini", "/proc/self", "boot.ini", "file://", "php://", "phar://", "glob://", `c:\windows`, "c:/windows", "system32/", `system32\`),
	rx(Traversal, "..", `(^|[/\\=])\.\.($|[/\\?&])`),
	// Making the server fetch something it should not: its own network, or
	// the address where cloud machines keep their credentials.
	words(Traversal, "169.254.169.254", "169.254.170.2", "metadata.google.internal", "100.100.100.200", "2852039166", "0xa9fea9fe", "gopher://", "dict://", "fd00:ec2::254", "/latest/meta-data"),
	rx(Traversal, "://", `=(https?:)?//([^/&@]*@)?(localhost|127\.\d|0\.0\.0\.0|0x7f|0177\.|2130706433|\[::|10\.\d+\.\d+\.\d|192\.168\.\d+\.\d|172\.(1[6-9]|2\d|3[01])\.\d+\.\d)`),
	rx(Traversal, or("://0", "metadata", "localtest.me", "nip.io", "sslip.io", "lvh.me"), `=(https?:)?//([^/&@]*@)?(0+([/:&]|$)|metadata([/:&]|$)|([^/&]*\.)?(localtest\.me|nip\.io|sslip\.io|lvh\.me)([/:&]|$))|/computemetadata/v1`),
	// Files of the system and of common servers, asked for by a parameter.
	rx(Traversal, "=", `=[^=&]{0,60}?/(etc/(issue|crontab|cron\.|ssh/|ssl/private|nginx/|apache2/|httpd/|php|mysql/|my\.cnf|sudoers|fstab|environment|resolv\.conf|os-release|redis|tomcat|hostname|motd|profile|[a-z.*?]*pas[a-z?*]*wd)|proc/(\d+|version|cmdline|mounts|net|cpuinfo|sched_debug)|root/\.|home/[^/&]+/\.|var/log/|var/lib/(mysql|jenkins|docker|kubelet)|var/run/secrets|var/www/[^&]*\.(php|conf|config|env|ini|py|bak)|usr/local/(etc|apache|nginx|tomcat)[^&]*\.(conf|xml|ini))`),
	rx(Traversal, or("web.config", "inetpub", "config.php", "configuration.php", ".ssh", "_history", "id_rsa", "id_ed25519", "authorized_keys", ".conf", "_config", ".env", ".htpasswd", "php.ini", "machine.config", "unattend.xml"), `[?&][^=&]*=[^&]*([=/\\](web\.config|machine\.config|(wp-)?config\.php|configuration\.php|\.ssh|\.[a-z]+_history|id_rsa|id_ed25519|authorized_keys|(nginx|httpd|apache2)\.conf|sshd_config|\.env|\.htpasswd|php\.ini|unattend\.xml)|[a-z]:[/\\]+(inetpub|programdata|users)[/\\])`),
	// The stream behind a file on Windows, which gives away its source.
	rx(Traversal, "::$", `::\$(data|index_allocation)`),
	rx(Traversal, "=ldap", `=ldaps?://`),
	// A page to be fetched from another site and run here.
	rx(Traversal, "://", `=(https?|ftps?)://[^&]+(\.(txt|phtml|sh|ps1|exe)\?*(&|$)|\.php\?+(&|$))`),

	words(RCE, "${jndi:", "() {", "(){", "cmd.exe", "/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "`id`", "$(id", "$(curl", "$(wget", "base64_decode(", "system(", "phpinfo(", "eval(", "passthru(", "shell_exec(", "popen(", "proc_open(", "file_put_contents(", "call_user_func",
		"allow_url_include", "auto_prepend_file", "invokefunction", "#_memberaccess", "class.module.classloader", "expect://", "data://text", "pearcmd", "config-create", "<?php", "<?=", "=ro0ab", "=aaeaaad/////", "__proto__", "constructor[prototype]",
		"__class__", "__mro__", "__subclasses__", "__globals__", "__import__", "java.lang.", "getruntime(", "freemarker.template", "t(java.", "processbuilder", "/dev/tcp/", "<!--#exec", "<!--#include", "<!--#echo", "#set($", "# set($", "@runtime.", "=gpath["),
	// A program named with its folder needs no other proof.
	rx(RCE, "bin/", `(;|\||&&?|\$\(|\x60) ?/?(usr/)?(local/)?s?bin/[a-z0-9_.]+`),
	rx(RCE, "assert", `[=;(]@?assert ?\(`),
	rx(RCE, or("@(", "@{"), `=@[({] ?\d+ ?[-*+ ] ?\d+ ?[)}]`),                  // Razor
	rx(RCE, or("o:", "a:", "c:"), `(^|[=;:{])[oc]:\d+:"[a-z_\\][^"]*":\d+:\{`), // a PHP object
	rx(RCE, or("=system", "=passthru", "=shell_exec", "=exec", "=assert", "=popen", "=proc_open"), `[?&]\d+=(system|passthru|shell_exec|exec|assert|popen|proc_open)(&|$)`),
	rx(RCE, "&i=", `[?&]pwd=[^&]*&i=`), // a common JSP web shell
	rx(RCE, or(";", "|", "&&", "$(", "`", "& ", "&"), "(;|\\||&&?|\\$\\(|`) ?(whoami|uname|wget|curl|nslookup|powershell|pwsh|certutil|busybox|tftp|ifconfig|ncat|netcat|printenv|bitsadmin|mshta)( |$|\\)|`|;|\\||&|\\.exe)"),
	rx(RCE, "|", `\| ?(cat|ping|nc|sleep|bash|sh|perl|php|python[23]?) ?(-|/|\d)`),
	rx(RCE, or(";", "||", "&&", "$(", "`"), "(;|\\|\\||&&|\\$\\(|`) ?(cat|ls|dir|ping|nc|sleep|rm|echo|chmod|bash|sh|zsh|python[23]?|perl|php|ruby|cmd|env|type|cd|kill|touch) [-/$'\"a-z0-9.~]"),
	rx(RCE, or(";", "||", "&&", "$(", "`"), "(;|\\|\\||&&|\\$\\(|`) ?(id|ls|env|dir|pwd|ps|w|set|hostname|netstat|ipconfig)( ?($|;|\\)|`|\\|\\||&&|&)| -)"),
	rx(RCE, or("${ifs", "$ifs"), `\$\{?ifs`),
	rx(RCE, or("cmd=", "exec=", "command=", "execute=", "shell="), `[?&](cmd|exec|command|execute|shell)=(id|whoami|uname|ls|dir|cat|net|pwd|ipconfig|ifconfig|powershell|type|echo|wget|curl|ping)( |$|&|;|\|)`),
	// Expressions that a template or expression language would work out.
	rx(RCE, or("{{", "${", "#{", "%{", "<%", "*{"), `(\{\{|[$#%*]\{|<%=?) ?['"(]?\d+['")]? ?\* ?['"(]?\d+|\{\{[^}]*(config|self\.|request|\.class|import|popen|cycler|lipsum|constructor|\|attr)|[$#%*]\{[^}]*(@java|java\.|runtime|#context|#request|#a ?=|getclass|new java|class\.forname)`),
}

// Line breaks, quotes and backslashes hide a command from a list of words,
// but not from a shell.
var (
	commands   = `(id|whoami|uname|ls|cat|pwd|ps|env|printenv|wget|curl|nslookup|dig|ping|nc|ncat|sleep|bash|sh|python[23]?|perl|php|ruby|powershell|certutil|ipconfig|ifconfig|netstat|hostname|tftp|busybox)`
	afterBreak = regexp.MustCompile(`=[^&=]*\n ?(/?(usr/)?s?bin/[a-z0-9_.]+|` + commands + `( ?($|[;|&\n)\x60])| +[-/$'"~.\d]| +https?:))`)
	unquoted   = regexp.MustCompile(`(;|\||&&?|\$\(|\x60|\n) ?` + commands + `( |$|[;|&\n)\x60])`)
	inWord     = regexp.MustCompile(`([a-z0-9/])(''|""|\x60\x60|\$@|\$\*|\\)([a-z0-9/])`)
)

// commandHidden finds commands behind such disguises. broken is the text with
// its line breaks, or "".
func commandHidden(s, broken string) bool {
	if broken != "" && afterBreak.MatchString(broken) {
		return true
	}
	if !strings.ContainsAny(s, ";|&`$\n") || !strings.Contains(s, "''") && !strings.Contains(s, `""`) && !strings.Contains(s, "$@") && !strings.Contains(s, "$*") && !strings.Contains(s, `\`) {
		return false
	}
	if broken != "" {
		s = broken
	}
	t := s
	for range 8 {
		u := inWord.ReplaceAllString(t, "$1$3")
		if u == t {
			break
		}
		t = u
	}
	return t != s && unquoted.MatchString(t)
}

// WebShell says whether a normalised path has the name of a tool that
// intruders leave behind on a server.
func WebShell(p string) bool {
	if !strings.Contains(p, ".") {
		return false
	}
	return containsAny(p, webShells) || shellElsewhere.MatchString(p) || strings.Contains(p, "/uploads/") && shellInUploads.MatchString(p)
}

var (
	webShells = []string{"/shell.", "/c99.", "/r57.", "/wso.", "/wso2.", "/alfa.", "/alfanew.", "/alfa-rex.", "/b374k", "/cmd.php", "/cmd.asp", "/cmd.jsp", "/webshell", "/backdoor.", "/mini.php", "/marijuana.php", "/indoxploit", "/0byte.", "/gel4y", "/simple-backdoor", "/spinstall", "/human2.aspx", "/aspxspy", "/antsword", "/behinder", "/godzilla.", "/chopper.", "/weevely", "/p0wny", "/adminstuff.php", "/wp_filemanager.php", "/shell20"}
	// Uploaded files are to be downloaded, never to be run.
	shellElsewhere = regexp.MustCompile(`/(\.well-known|wp-includes/(fonts|images|css|certificates)|wp-content/(languages|upgrade|fonts))/.*\.(php\d?|phtml|phar|aspx?|jspx?)($|[/;])`)
	shellInUploads = regexp.MustCompile(`/uploads/.*\.(php\d?|phtml|phar|aspx?|ashx|jspx?)($|[/;])`)
)

// match finds attacks in a normalised path and query. full is false for
// paths too plain to hold one, which then only meet the lists.
func match(s string, full bool) (t Threat) {
	t = products(s)
	if strings.Contains(s, "${") {
		s = unnest(s)
	}
	if !full {
		return
	}
	for i := range rules {
		if r := &rules[i]; t&r.t == 0 && r.match(s) {
			t |= r.t
		}
	}
	q := s
	if strings.Contains(s, "/*") {
		q = uncomment(s)
	}
	for i := range sqlRules {
		if sqlRules[i].match(q) {
			t |= SQLi
			break
		}
	}
	// A line break followed by a header, to forge part of the answer.
	if t&XSS == 0 && (strings.Contains(s, " set-cookie:") || strings.Contains(s, " location: ") || strings.Contains(s, " content-length:") || strings.Contains(s, " http/1.1 200")) {
		t |= XSS
	}
	return
}

// operatorsOnly says whether nothing but the operators of document databases
// was found. Some applications use those in their own addresses, as in
// filters[price][$lt]=50.
func operatorsOnly(s string) bool {
	if strings.Contains(s, "/*") {
		s = uncomment(s)
	}
	for i := range sqlRules[:len(sqlRules)-1] {
		if sqlRules[i].match(s) {
			return false
		}
	}
	return true
}

// matchHeader looks for attacks in a user agent or referrer. Both are free
// text, so only forms that never occur in ordinary ones count.
func matchHeader(h string) (t Threat) {
	if h == "" || !strings.ContainsAny(h, "${(%'<") {
		return 0
	}
	l := normalise(h)
	if strings.Contains(l, "${") {
		l = unnest(l)
	}
	if containsAny(l, []string{"${jndi", "() {", "(){", "<?php", "/bin/sh", "/bin/bash", "$(curl", "$(wget", "$(id"}) {
		t |= RCE
	}
	if strings.Contains(l, "/*") {
		l = uncomment(l)
	}
	if strings.Contains(l, "sleep(") || strings.Contains(l, "waitfor delay") || sqlRules[1].match(l) {
		t |= SQLi
	}
	if strings.Contains(l, "<script") {
		t |= XSS
	}
	return
}
