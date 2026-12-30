package parse

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Passwords, tokens and keys that travel in an address end up in logs. They
// are hidden before anything is stored, wherever they stand.

const hidden = "[hidden]"

// Hidden says whether a value was hidden. For one that was hidden because it
// is long and random, and not because of its name, n is its length.
func Hidden(v string) (n int, ok bool) {
	if v == hidden || strings.HasPrefix(v, "[hidden: ") {
		return 0, true
	}
	if s, found := strings.CutPrefix(v, "[hidden "); found {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "]"))
		return n, err == nil && n > 0
	}
	return 0, false
}

// strong says whether a name is one that should never be in an address at all.
// One-time codes and signatures are ordinary there, though still worth hiding.
func strong(k string) bool {
	return containsAny(strings.ToLower(unescape(k)), []string{"pass", "pwd", "token", "secret", "apikey", "api_key", "api-key", "session"})
}

var secretWords = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`password passwd passphrase passcode pwd pass pw token secret apikey session sessionid sessid sid phpsessid jsessionid
		auth authorization bearer refresh samlart
		passwort kennwort passwoord wachtwoord contrasena motdepasse passe senha parola haslo losenord adgangskode salasana sifre jwt signature sig otp totp credential credentials creds nonce csrf xsrf ticket assertion samlresponse samlrequest`) {
		secretWords[w] = true
	}
}

// The word for password where it is not written in plain letters.
var foreignNames = []string{"contraseña", "contrase\xf1a", "hasło", "lösenord", "şifre", "пароль", "密码", "密碼", "パスワード", "비밀번호"}

// secretName says whether a parameter's name promises a secret. It looks at
// the words in the name: reset_token, X-Amz-Signature, newPassword.
func secretName(k string) bool {
	k = unescape(k)
	switch low := strings.ToLower(k); low {
	case "code", "key", "pin":
		return true
	default:
		if containsAny(low, foreignNames) {
			return true
		}
	}
	var words []string
	var w []byte
	end := func() {
		if len(w) > 0 {
			words, w = append(words, string(w)), nil
		}
	}
	for i := 0; i < len(k) && i < 100; i++ {
		c := k[i]
		switch {
		case c >= 'A' && c <= 'Z':
			if i > 0 && k[i-1] >= 'a' && k[i-1] <= 'z' {
				end()
			}
			w = append(w, c+'a'-'A')
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			w = append(w, c)
		default:
			end()
		}
	}
	end()
	for i, x := range words {
		if secretWords[strings.TrimRight(x, "0123456789")] {
			return true
		}
		if i == 0 {
			continue
		}
		switch before := words[i-1]; x {
		case "key":
			switch before {
			case "api", "access", "secret", "private", "auth", "license", "account", "activation", "reset", "encryption":
				return true
			}
		case "code", "hash", "id", "link":
			switch before {
			case "auth", "authorization", "access", "verification", "verify", "reset", "login", "activation", "confirmation", "confirm", "security", "invite", "invitation", "recovery", "backup", "session":
				return true
			}
		}
	}
	return false
}

// random says whether a value looks made up by a computer: long, without
// spaces or syntax, and with letters and digits all mixed.
func random(v string) bool {
	if strings.HasPrefix(v, "eyJ") && len(v) >= 20 && plainToken(v) {
		return true // a JSON web token
	}
	if len(v) < 32 || !plainToken(v) {
		return false
	}
	upper, lower, digit, turns := 0, 0, 0, 0
	kind := byte(0)
	for i := 0; i < len(v); i++ {
		k := byte('-')
		switch c := v[i]; {
		case c >= 'A' && c <= 'Z':
			upper++
			k = 'A'
		case c >= 'a' && c <= 'z':
			lower++
			k = 'a'
		case c >= '0' && c <= '9':
			digit++
			k = '0'
		}
		if k != kind {
			turns++
		}
		kind = k
	}
	return digit >= 3 && lower >= 3 && turns*4 >= len(v) && (upper >= 3 || digit+lower == len(v))
}

func plainToken(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' || c == '=') {
			return false
		}
	}
	return true
}

// maskValue hides one value, or returns it as it is.
func maskValue(k, v string) string {
	if _, done := Hidden(v); done || len(v) < 4 {
		return v
	}
	if secretName(k) {
		// What somebody did to a value matters more than a code or key that
		// was used up long ago. A password stays hidden, but not the attack.
		if what := hiddenAttack(v); what != "" {
			if strong(k) {
				return "[hidden: " + what + "]"
			}
			return v
		}
		return hidden
	}
	if random(v) {
		return fmt.Sprintf("[hidden %d]", len(v))
	}
	if card(v) {
		return hidden
	}
	return maskInside(v)
}

// hiddenAttack names the kind of attack in a value, or returns "".
func hiddenAttack(v string) string {
	s, broken := normaliseLines("/?x=" + v)
	t := match(s, true)
	if commandHidden(s, broken) {
		t |= RCE
	}
	for _, n := range ThreatNames {
		if t&Attack&n.T != 0 {
			return strings.ToLower(n.Name[:1]) + n.Name[1:]
		}
	}
	return ""
}

// card says whether a value is the number of a payment card: the usual first
// digits and length, and the right check digit.
func card(v string) bool {
	if len(v) < 14 || len(v) > 23 || v[0] < '2' || v[0] > '6' {
		return false
	}
	n, sum := 0, 0
	for i := len(v) - 1; i >= 0; i-- {
		c := v[i]
		if c == '-' || c == '+' || c == ' ' {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if n%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		n++
	}
	if sum%10 != 0 {
		return false
	}
	switch v[0] {
	case '4':
		return n == 16
	case '3':
		return n == 15 && (v[1] == '4' || v[1] == '7')
	case '5':
		return n == 16 && v[1] >= '1' && v[1] <= '5'
	case '2':
		return n == 16 && v[1] >= '2' && v[1] <= '7'
	}
	return n == 16 && (strings.HasPrefix(v, "6011") || v[1] == '5')
}

// A name and its value inside a value: JSON, or parameters separated by ;
var (
	inJSON = regexp.MustCompile(`(?i)((?:%22|\\?")([a-z0-9_\-]{2,40})(?:%22|\\?")(?:%20|\+| )*(?:%3a|:)(?:%20|\+| )*(?:%22|\\?"))((?:[^%"\\]|%[013-9a-f][0-9a-f]|%2[013-9a-f])+)`)
	inList = regexp.MustCompile(`(?i)((?:;|%3b)([a-z0-9_\-]{2,40})=)([^;&%]{4,})`)
)

func maskInside(v string) string {
	for _, re := range []*regexp.Regexp{inJSON, inList} {
		if len(v) < 8 || !strings.ContainsAny(v, `%";`) {
			break
		}
		v = re.ReplaceAllStringFunc(v, func(x string) string {
			if m := re.FindStringSubmatch(x); secretName(m[2]) && len(m[3]) >= 4 {
				return m[1] + maskValue(m[2], m[3])
			}
			return x
		})
	}
	return v
}

// maskSecrets hides values in a query. named says whether one of them had a
// name that promises a secret.
func maskSecrets(q string) (out string, named bool) {
	if len(q) < 5 {
		return q, false
	}
	parts := strings.Split(q, "&")
	changed := false
	for i, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			if m := maskValue("", p); m != p {
				parts[i], changed = m, true
			}
			continue
		}
		if m := maskValue(k, v); m != v {
			parts[i], changed = k+"="+m, true
			named = named || m == hidden && strong(k)
		}
	}
	if !changed {
		return q, false
	}
	return strings.Join(parts, "&"), named
}

var botToken = regexp.MustCompile(`^bot\d{6,}:[A-Za-z0-9_-]{30,}$`)

var secretFolders = map[string]bool{"reset": true, "reset-password": true, "password-reset": true, "password_reset": true, "resetpassword": true, "token": true, "verify": true, "verify-email": true, "confirm": true, "confirmation": true, "activate": true, "activation": true, "invite": true, "invitation": true, "invitations": true, "magic": true, "magic-link": true, "unsubscribe": true, "recover": true}

// maskPath hides tokens that are part of a path, such as /reset/3f9a….
func maskPath(p string) string {
	if len(p) < 16 {
		return p
	}
	seg := strings.Split(p, "/")
	changed := false
	for i, x := range seg {
		if i == 0 || len(x) < 12 {
			continue
		}
		n := 0
		for j := 0; j < len(x); j++ {
			if x[j] >= '0' && x[j] <= '9' {
				n++
			}
		}
		if n >= 2 && plainToken(x) && secretFolders[strings.ToLower(seg[i-1])] {
			seg[i], changed = hidden, true
			continue
		}
		if strings.HasPrefix(x, "bot") && botToken.MatchString(x) {
			seg[i], changed = hidden, true
			continue
		}
		// Plain hexadecimal numbers are the ids of many shops and files.
		if strings.Trim(strings.ToLower(x), "0123456789abcdef-") != "" && !strings.Contains(strings.TrimPrefix(x, "eyJ"), ".") && random(x) || strings.HasPrefix(x, "eyJ") && random(x) {
			seg[i], changed = hidden, true
		}
	}
	if !changed {
		return p
	}
	return strings.Join(seg, "/")
}

// maskURL does the same for a whole address, such as the referrer.
func maskURL(u string) string {
	if len(u) < 8 {
		return u
	}
	u, frag, hasFrag := strings.Cut(u, "#")
	u, q, hasQ := strings.Cut(u, "?")
	if i := strings.Index(u, "://"); i >= 0 {
		host, path, ok := strings.Cut(u[i+3:], "/")
		if at := strings.LastIndexByte(host, '@'); at >= 0 {
			host = hidden + host[at:]
		}
		u = u[:i+3] + host
		if ok {
			u += maskPath("/" + path)
		}
	} else {
		u = maskPath(u)
	}
	if hasQ {
		q, _ = maskSecrets(q)
		u += "?" + q
	}
	if hasFrag {
		frag, _ = maskSecrets(frag)
		u += "#" + frag
	}
	return u
}

// MaskText hides secrets in a line of any form, for examples of lines that
// could not be read.
func MaskText(l string) string {
	const ends = " \t\"'&?;,|<>(){}"
	var b strings.Builder
	for len(l) > 0 {
		i := strings.IndexAny(l, ends)
		if i < 0 {
			i = len(l)
		}
		w := l[:i]
		if k, v, ok := strings.Cut(w, "="); ok && k != "" {
			b.WriteString(k + "=" + maskValue(k, v))
		} else if k, v, ok := strings.Cut(w, ":"); ok && len(k) < 40 && secretName(k) {
			b.WriteString(k + ":" + maskValue(k, v))
		} else if strings.Contains(w, "/") {
			b.WriteString(maskPath(w))
		} else {
			b.WriteString(maskValue("", w))
		}
		if i < len(l) {
			b.WriteByte(l[i])
			i++
		}
		l = l[i:]
	}
	return b.String()
}
