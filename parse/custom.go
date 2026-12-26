package parse

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// setter stores a captured value.
type setter func(r *Record, v string)

type piece struct {
	lit string // literal text that must come before the field
	set setter // nil at the end of the format or for ignored fields
	cap bool
}

type custom struct {
	name   string
	pieces []piece
	tail   string
}

func (c *custom) Name() string { return c.name }

func (c *custom) Parse(line string, r *Record) bool {
	*r = Record{LatencyUS: -1}
	s := line
	for i, p := range c.pieces {
		if !strings.HasPrefix(s, p.lit) {
			return false
		}
		s = s[len(p.lit):]
		if !p.cap {
			continue
		}
		next := c.tail
		if i+1 < len(c.pieces) {
			next = c.pieces[i+1].lit
		}
		var v string
		if next == "" {
			v, s = s, ""
		} else {
			e := indexUnescaped(s, next)
			if e < 0 {
				return false
			}
			v, s = s[:e], s[e:]
		}
		if p.set != nil {
			p.set(r, v)
		}
	}
	return finish(r)
}

func indexUnescaped(s, sub string) int {
	from := 0
	for {
		i := strings.Index(s[from:], sub)
		if i < 0 {
			return -1
		}
		i += from
		n := 0
		for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
			n++
		}
		if sub[0] != '"' || n%2 == 0 {
			return i
		}
		from = i + 1
	}
}

func latency(unit float64) setter {
	return func(r *Record, v string) {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 {
			r.LatencyUS = int64(f * unit)
		}
	}
}

func setBytes(r *Record, v string) { r.Bytes = atoi64(v) }
func setStatus(r *Record, v string) {
	n, ok := atoi(v)
	if !ok {
		n = -1
	}
	r.Status = n
}
func setURI(r *Record, v string) {
	q := r.Query
	splitURI(r, v)
	if r.Query == "" {
		r.Query = q
	}
}
func setXFF(on bool) setter {
	return func(r *Record, v string) {
		if on {
			if ip := firstForwarded(dash(v)); ip != "" {
				r.IP = ip
			}
		}
	}
}
func setTLS(r *Record, v string) { r.TLS = tlsLevel(v) }
func setIP(r *Record, v string) {
	if r.IP == "" {
		r.IP = cleanIP(v)
	}
}

// Compile builds a parser from an Nginx log_format string ($variables) or an
// Apache LogFormat string (%directives).
func Compile(format string, forwarded bool) (Parser, error) {
	format = strings.TrimSpace(format)
	if strings.Contains(format, "$") {
		return compileNginx(format, forwarded)
	}
	if strings.Contains(format, "%") {
		return compileApache(strings.ReplaceAll(format, `\"`, `"`), forwarded)
	}
	return nil, fmt.Errorf("format %q has neither Nginx $variables nor Apache %%directives", format)
}

func (c *custom) check() (Parser, error) {
	var have Record
	have.LatencyUS = -1
	for i, p := range c.pieces {
		if i > 0 && p.lit == "" && c.pieces[i-1].cap && p.cap {
			return nil, fmt.Errorf("two fields with nothing between them cannot be told apart")
		}
		if p.set != nil {
			p.set(&have, "1")
		}
	}
	if have.IP == "" {
		return nil, fmt.Errorf("the format has no client address")
	}
	if have.Status == 0 {
		return nil, fmt.Errorf("the format has no status code")
	}
	return c, nil
}

func compileNginx(f string, forwarded bool) (Parser, error) {
	c := &custom{name: "custom (nginx)"}
	hasTime, lit := false, ""
	for i := 0; i < len(f); {
		if f[i] != '$' {
			lit += f[i : i+1]
			i++
			continue
		}
		j := i + 1
		brace := j < len(f) && f[j] == '{'
		if brace {
			j++
		}
		k := j
		for k < len(f) && (f[k] == '_' || f[k] >= 'a' && f[k] <= 'z' || f[k] >= 'A' && f[k] <= 'Z' || f[k] >= '0' && f[k] <= '9') {
			k++
		}
		name := f[j:k]
		if brace && k < len(f) {
			k++
		}
		i = k
		var set setter
		switch name {
		case "remote_addr", "realip_remote_addr":
			set = setIP
		case "http_x_forwarded_for", "proxy_add_x_forwarded_for":
			set = setXFF(forwarded)
		case "remote_user":
			set = func(r *Record, v string) { r.User = dash(v) }
		case "time_local", "time_iso8601", "msec":
			hasTime = true
			set = func(r *Record, v string) { r.Time = parseAnyTime(v) }
		case "request":
			set = splitRequest
		case "request_method":
			set = func(r *Record, v string) { r.Method = v }
		case "request_uri", "uri", "document_uri":
			set = setURI
		case "args", "query_string":
			set = func(r *Record, v string) { r.Query = dash(v) }
		case "status":
			set = setStatus
		case "body_bytes_sent", "bytes_sent":
			set = setBytes
		case "http_referer":
			set = func(r *Record, v string) { r.Referer = dash(v) }
		case "http_user_agent":
			set = func(r *Record, v string) { r.UA = dash(v) }
		case "host", "http_host", "server_name":
			set = func(r *Record, v string) { r.Host = dash(v) }
		case "request_time":
			set = latency(1e6)
		case "ssl_protocol":
			set = setTLS
		case "scheme":
			set = func(r *Record, v string) {
				if v == "http" {
					r.TLS = TLSNone
				}
			}
		}
		c.pieces = append(c.pieces, piece{lit, set, true})
		lit = ""
	}
	c.tail = lit
	if !hasTime {
		return nil, fmt.Errorf("the format has no time ($time_local, $time_iso8601 or $msec)")
	}
	return c.check()
}

func compileApache(f string, forwarded bool) (Parser, error) {
	c := &custom{name: "custom (apache)"}
	hasTime, lit := false, ""
	add := func(s setter) { c.pieces = append(c.pieces, piece{lit, s, true}); lit = "" }
	for i := 0; i < len(f); i++ {
		if f[i] != '%' {
			lit += f[i : i+1]
			continue
		}
		i++
		for i < len(f) && (f[i] == '>' || f[i] == '<' || f[i] == '!' || f[i] == ',' || f[i] >= '0' && f[i] <= '9') {
			i++
		}
		arg := ""
		if i < len(f) && f[i] == '{' {
			e := strings.IndexByte(f[i:], '}')
			if e < 0 {
				return nil, fmt.Errorf("unclosed { in format")
			}
			arg = f[i+1 : i+e]
			i += e + 1
		}
		if i >= len(f) {
			return nil, fmt.Errorf("format ends in the middle of a directive")
		}
		switch f[i] {
		case '%':
			lit += "%"
		case 'h', 'a':
			add(setIP)
		case 'u':
			add(func(r *Record, v string) { r.User = dash(v) })
		case 't':
			hasTime = true
			switch arg {
			case "":
				lit += "["
				add(func(r *Record, v string) { r.Time = parseCLFTime(v) })
				lit = "]"
			case "sec", "msec", "usec":
				add(func(r *Record, v string) { r.Time = parseAnyTime(v) })
			default:
				layout, err := strftime(arg)
				if err != nil {
					return nil, err
				}
				add(func(r *Record, v string) {
					if t, err := time.ParseInLocation(layout, v, time.Local); err == nil {
						r.Time = t.UnixMilli()
					}
				})
			}
		case 'r':
			add(splitRequest)
		case 'm':
			add(func(r *Record, v string) { r.Method = v })
		case 'U':
			add(setURI)
		case 'q':
			// %q is empty or starts with "?", and usually follows %U directly.
			if lit == "" && len(c.pieces) > 0 {
				continue
			}
			add(func(r *Record, v string) { r.Query = strings.TrimPrefix(v, "?") })
		case 's':
			add(setStatus)
		case 'b', 'B', 'O':
			add(setBytes)
		case 'v', 'V':
			add(func(r *Record, v string) { r.Host = dash(v) })
		case 'D':
			add(latency(1))
		case 'T':
			switch arg {
			case "ms":
				add(latency(1e3))
			case "us":
				add(latency(1))
			default:
				add(latency(1e6))
			}
		case 'x':
			if arg == "SSL_PROTOCOL" {
				add(setTLS)
			} else {
				add(nil)
			}
		case 'i':
			switch strings.ToLower(arg) {
			case "referer":
				add(func(r *Record, v string) { r.Referer = dash(v) })
			case "user-agent":
				add(func(r *Record, v string) { r.UA = dash(v) })
			case "x-forwarded-for":
				add(setXFF(forwarded))
			case "host":
				add(func(r *Record, v string) { r.Host = dash(v) })
			default:
				add(nil)
			}
		default:
			add(nil)
		}
	}
	c.tail = lit
	if !hasTime {
		return nil, fmt.Errorf("the format has no time (%%t)")
	}
	return c.check()
}

func strftime(f string) (string, error) {
	m := map[byte]string{'Y': "2006", 'm': "01", 'd': "02", 'H': "15", 'M': "04", 'S': "05", 'z': "-0700", 'b': "Jan", 'T': "15:04:05", 'F': "2006-01-02", 'y': "06", 'e': "_2"}
	var b strings.Builder
	for i := 0; i < len(f); i++ {
		if f[i] == '%' && i+1 < len(f) {
			i++
			l, ok := m[f[i]]
			if !ok {
				return "", fmt.Errorf("time directive %%%c is not supported", f[i])
			}
			b.WriteString(l)
			continue
		}
		b.WriteByte(f[i])
	}
	return b.String(), nil
}
