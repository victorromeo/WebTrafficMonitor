package parse

import (
	"regexp"
	"strings"
)

// normalise undoes the ways a request can be disguised, so that one pattern
// recognises all of its spellings: repeated percent-encoding, %uXXXX, the
// \xHH that servers write for odd bytes, overlong and full-width characters,
// upper case, and any kind or amount of white space.
func normalise(s string) string {
	t, _ := normaliseLines(s)
	return t
}

// normaliseLines also returns the text with its line breaks as they were, or
// "" if it has none. To a shell, a line break ends one command and starts
// the next; everywhere else it is just white space.
func normaliseLines(s string) (string, string) {
	for n := 0; n < 6 && strings.ContainsAny(s, `%\`); n++ {
		t := unescape(s)
		if t == s {
			break
		}
		s = t
	}
	plain := true
	for i := 0; i < len(s) && plain; i++ {
		c := s[i]
		plain = c > ' ' && c < 0x7f && c != '+' && (c < 'A' || c > 'Z')
	}
	if plain {
		return s, ""
	}
	broken := ""
	if strings.ContainsAny(s, "\n\r") {
		broken = plainText(s, true)
	}
	return plainText(s, false), broken
}

// plainText is the last step of normalise. With breaks it keeps line breaks.
func plainText(s string, breaks bool) string {
	b := make([]byte, 0, len(s))
	put := func(c byte) {
		switch {
		case c == 0:
			return
		case breaks && (c == '\n' || c == '\r'):
			c = '\n'
		case c <= ' ' || c == 0x7f || c == '+':
			if len(b) > 0 && b[len(b)-1] == ' ' {
				return
			}
			c = ' '
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		}
		b = append(b, c)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		at := func(j int) byte {
			if i+j < len(s) {
				return s[i+j]
			}
			return 0
		}
		tail := func(j int) bool { return at(j)&0xc0 == 0x80 }
		switch {
		case c == 0xc2 && at(1) == 0xa0: // no-break space
			put(' ')
			i++
		case (c == 0xc0 || c == 0xc1) && tail(1): // ASCII written in two bytes
			put(c<<6 | at(1)&0x3f)
			i++
		case c == 0xe0 && at(1) == 0x80 && tail(2):
			put(at(2) & 0x3f)
			i += 2
		case c == 0xe0 && at(1) == 0x81 && tail(2):
			put(0x40 | at(2)&0x3f)
			i += 2
		case c == 0xef && at(1) == 0xbc && tail(2) && at(2) > 0x80: // full-width ! to ?
			put(at(2) - 0x60)
			i += 2
		case c == 0xef && at(1) == 0xbd && tail(2) && at(2) < 0x9f:
			put(at(2) - 0x20)
			i += 2
		default:
			put(c)
		}
	}
	return string(b)
}

func unescape(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '%' || c == '\\' {
			j := i + 1
			if j < len(s) && (c == '\\' && s[j] == 'x' || c == '%' && (s[j] == 'u' || s[j] == 'U')) {
				j++
			} else if c == '\\' {
				b = append(b, c)
				continue
			}
			if c == '%' && j == i+2 { // %u002e; anything beyond Latin becomes ?
				if h := hexes(s, j, 4); h >= 0 {
					if h >= 0xff01 && h <= 0xff5e {
						h -= 0xfee0
					}
					if h > 0xff {
						h = '?'
					}
					b = append(b, byte(h))
					i = j + 3
					continue
				}
			} else if h := hexes(s, j, 2); h >= 0 {
				b = append(b, byte(h))
				i = j + 1
				continue
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

// hexes reads n hexadecimal digits at s[i:], or returns -1.
func hexes(s string, i, n int) int {
	if i+n > len(s) {
		return -1
	}
	v := 0
	for _, c := range []byte(s[i : i+n]) {
		h := hex(c)
		if h < 0 {
			return -1
		}
		v = v<<4 | h
	}
	return v
}

// uncomment replaces SQL comments by a space, which is what they mean to a
// database. MySQL runs the text of /*!50000 ... */, so that stays.
func uncomment(s string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "/*")
		if i < 0 {
			break
		}
		e := strings.Index(s[i+2:], "*/")
		if e < 0 {
			break
		}
		b.WriteString(s[:i])
		b.WriteByte(' ')
		if in := s[i+2 : i+2+e]; strings.HasPrefix(in, "!") {
			b.WriteString(strings.TrimLeft(in[1:], "0123456789"))
			b.WriteByte(' ')
		}
		s = s[i+2+e+2:]
	}
	b.WriteString(s)
	return spaces.ReplaceAllString(b.String(), " ")
}

var (
	spaces   = regexp.MustCompile(` {2,}`)
	lookupOf = regexp.MustCompile(`\$\{(?:lower|upper):([^${}]*)\}`)
	lookupOr = regexp.MustCompile(`\$\{[^${}]*:-([^${}]*)\}`)
)

// unnest resolves the Log4j lookups that are used to hide the word jndi,
// as in ${${lower:j}ndi:...}.
func unnest(s string) string {
	for n := 0; n < 20 && strings.Count(s, "${") > 1; n++ {
		t := lookupOr.ReplaceAllString(lookupOf.ReplaceAllString(s, "$1"), "$1")
		if t == s {
			break
		}
		s = t
	}
	return s
}
