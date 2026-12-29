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
		"extractvalue(", "updatexml(", "xp_cmdshell", "xp_dirtree", "order by 1--", "pg_sleep", "load_file(", "into outfile", "into dumpfile", "group_concat(", "';drop", "; drop table", "dbms_pipe.", "utl_http.", "utl_inaddr.", "procedure analyse"),
	rx(SQLi, "union", `\bunion ?(all |distinct )?[ (]*select\b`),
	rx(SQLi, or("or", "and", "||", "&&"), `['"][ )]*(or|and|xor|\|\||&&)[ (]*['"(]*\w*['") ]*(=|<|>|like |is |in ?\(|between )`),
	rx(SQLi, or(" or", " and", ")or", ")and"), `[ )'"](or|and|xor)[ (]+(\d+)[ )]*[=<>]+[ (]*\d+`),
	rx(SQLi, or("'", `"`), `['"][ )]*(-- |--$|#$|; ?(select|drop|insert|update|delete|exec|declare|waitfor))`),
	rx(SQLi, "select", `[;(] ?select[ (*]|\bselect .{1,200}\bfrom (information_schema|mysql\.|pg_|sys\.|sysobjects|dual|users?\b|all_tables|sqlite_master)`),
	rx(SQLi, ";", `; ?(drop|truncate|alter|create) (table|database|user|view|function)|; ?(insert into|delete from|update \w+ set|exec(ute)?[ (]|declare @)`),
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
	rx(XSS, or("script", "data:"), `j ?a ?v ?a ?s ?c ?r ?i ?p ?t ?:|vbscript:|data:text/html|data:[^,]*;base64,phn`),
	rx(XSS, or("document", "window", "string", "confirm", "prompt", "alert", "srcdoc"), `document\.(cookie|domain|write|location)|window\.(location|name|open)|string\.fromcharcode|(alert|confirm|prompt)[(\x60]\d|\[["'](alert|cookie)["']\]|srcdoc=`),

	words(Traversal, "../", `..\`, "/..;", "/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/group", "win.ini", "/proc/self", "boot.ini", "file://", "php://", "phar://", "glob://", `c:\windows`, "c:/windows", "system32/", `system32\`),
	rx(Traversal, "..", `(^|[/\\=])\.\.($|[/\\?&])`),
	// Making the server fetch something it should not: its own network, or
	// the address where cloud machines keep their credentials.
	words(Traversal, "169.254.169.254", "169.254.170.2", "metadata.google.internal", "100.100.100.200", "2852039166", "0xa9fea9fe", "gopher://", "dict://", "fd00:ec2::254", "/latest/meta-data"),
	rx(Traversal, "://", `=(https?:)?//([^/&@]*@)?(localhost|127\.\d|0\.0\.0\.0|0x7f|0177\.|2130706433|\[::|10\.\d+\.\d+\.\d|192\.168\.\d+\.\d|172\.(1[6-9]|2\d|3[01])\.\d+\.\d)`),
	rx(Traversal, "=ldap", `=ldaps?://`),
	// A page to be fetched from another site and run here.
	rx(Traversal, "://", `=(https?|ftps?)://[^&]+(\.(txt|phtml|sh|ps1|exe)\?*(&|$)|\.php\?+(&|$))`),

	words(RCE, "${jndi:", "() {", "(){", "cmd.exe", "/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "`id`", "$(id", "$(curl", "$(wget", "base64_decode(", "system(", "phpinfo(", "eval(", "passthru(", "shell_exec(", "popen(", "proc_open(", "file_put_contents(", "call_user_func",
		"allow_url_include", "auto_prepend_file", "invokefunction", "#_memberaccess", "class.module.classloader", "expect://", "data://text", "pearcmd", "config-create", "<?php", "<?=", "=ro0ab", "=aaeaaad/////", "__proto__", "constructor[prototype]",
		"__class__", "__mro__", "__subclasses__", "__globals__", "__import__", "java.lang.", "getruntime(", "freemarker.template", "t(java.", "processbuilder", "/dev/tcp/"),
	rx(RCE, or(";", "|", "&&", "$(", "`", "& ", "&"), "(;|\\||&&?|\\$\\(|`) ?(whoami|uname|wget|curl|nslookup|powershell|pwsh|certutil|busybox|tftp|ifconfig|ncat|netcat|printenv|bitsadmin|mshta)( |$|\\)|`|;|\\||&|\\.exe)"),
	rx(RCE, "|", `\| ?(cat|ping|nc|sleep|bash|sh|perl|php|python[23]?) ?(-|/|\d)`),
	rx(RCE, or(";", "||", "&&", "$(", "`"), "(;|\\|\\||&&|\\$\\(|`) ?(cat|ls|dir|ping|nc|sleep|rm|echo|chmod|bash|sh|zsh|python[23]?|perl|php|ruby|cmd|env|type|cd|kill|touch) [-/$'\"a-z0-9.~]"),
	rx(RCE, or(";", "||", "&&", "$(", "`"), "(;|\\|\\||&&|\\$\\(|`) ?(id|ls|env|dir|pwd|ps|w|set|hostname|netstat|ipconfig)( ?($|;|\\)|`|\\|\\||&&|&)| -)"),
	rx(RCE, or("${ifs", "$ifs"), `\$\{?ifs`),
	rx(RCE, or("cmd=", "exec=", "command=", "execute=", "shell="), `[?&](cmd|exec|command|execute|shell)=(id|whoami|uname|ls|dir|cat|net|pwd|ipconfig|ifconfig|powershell|type|echo|wget|curl|ping)( |$|&|;|\|)`),
	// Expressions that a template or expression language would work out.
	rx(RCE, or("{{", "${", "#{", "%{", "<%", "*{"), `(\{\{|[$#%*]\{|<%=?) ?['"(]?\d+['")]? ?\* ?['"(]?\d+|\{\{[^}]*(config|self\.|request|\.class|import|popen|cycler|lipsum|constructor|\|attr)|[$#%*]\{[^}]*(@java|java\.|runtime|#context|#request|#a ?=|getclass|new java|class\.forname)`),
}

// WebShell says whether a normalised path has the name of a tool that
// intruders leave behind on a server.
func WebShell(p string) bool {
	if !strings.Contains(p, ".") {
		return false
	}
	return containsAny(p, webShells) || strings.Contains(p, "/uploads/") && shellInUploads.MatchString(p)
}

var (
	webShells = []string{"/shell.", "/c99.", "/r57.", "/wso.", "/wso2.", "/alfa.", "/alfanew.", "/alfa-rex.", "/b374k", "/cmd.php", "/cmd.asp", "/cmd.jsp", "/webshell", "/backdoor.", "/mini.php", "/marijuana.php", "/indoxploit", "/0byte.", "/gel4y", "/simple-backdoor", "/spinstall", "/human2.aspx", "/aspxspy", "/antsword", "/behinder", "/godzilla.", "/chopper.", "/weevely", "/p0wny", "/adminstuff.php", "/shell20"}
	// Uploaded files are to be downloaded, never to be run.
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
	if containsAny(l, []string{"${jndi:", "() {", "(){", "<?php", "/bin/sh", "/bin/bash", "$(curl", "$(wget", "$(id"}) {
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
