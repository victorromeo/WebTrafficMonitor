package parse

import (
	"strconv"
	"strings"
)

// clf parses the Common and Combined log formats written by Nginx, Apache,
// LiteSpeed, Lighttpd, Tomcat and Traefik, with an optional leading virtual
// host (Apache vhost_combined) and extra trailing fields.
type clf struct {
	vhost   bool
	traefik bool
	proxies *Proxies
}

func (p clf) Name() string {
	switch {
	case p.traefik:
		return "traefik"
	case p.vhost:
		return "vhost_combined"
	}
	return "combined"
}

func nextField(s string) (string, string) {
	i := strings.IndexByte(s, ' ')
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i+1:]
}

// quoted reads a "..." field, honouring backslash escapes.
func quoted(s string) (string, string, bool) {
	if s == "" || s[0] != '"' {
		return "", s, false
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return s[1:i], strings.TrimPrefix(s[i+1:], " "), true
		}
	}
	return "", s, false
}

// timeField finds the brackets around the time. They cannot be looked for
// from the left, because the user name before them is whatever the visitor
// typed, brackets included. A quote in it would be escaped, so the time is
// what stands right before the first real quote.
func timeField(s string) (int, int) {
	for q := 1; q < len(s); q++ {
		if s[q] != '"' {
			continue
		}
		e := q - 1
		if s[e] == ' ' && e > 0 {
			e--
		}
		if s[e] != ']' {
			continue
		}
		from := max(e-60, 0) // times are short
		if b := from + strings.LastIndexByte(s[from:e], '['); b >= from && parseCLFTime(s[b+1:e]) > 0 {
			return b, e
		}
	}
	return -1, -1
}

func (p clf) Parse(line string, r *Record) bool {
	*r = Record{LatencyUS: -1}
	s := line
	var f string
	if p.vhost {
		f, s = nextField(s)
		if i := strings.LastIndexByte(f, ':'); i > 0 {
			f = f[:i]
		}
		r.Host = f
	}
	f, s = nextField(s)
	r.IP = cleanIP(f)
	b, e := timeField(s)
	if b < 0 {
		return false
	}
	// "ident user [": user names may contain spaces.
	ident, u := nextField(strings.TrimSpace(s[:b]))
	if strings.ContainsAny(ident, ".:") {
		return false // an address here means a virtual host came first
	}
	if u != "" {
		r.User = dash(u)
	} else if b < 2 {
		return false
	}
	r.Time = parseCLFTime(s[b+1 : e])
	s = strings.TrimPrefix(s[e+1:], " ")
	req, s, ok := quoted(s)
	if !ok {
		return false
	}
	splitRequest(r, req)
	f, s = nextField(s)
	st, ok := atoi(f)
	if !ok {
		return false
	}
	r.Status = st
	f, s = nextField(s)
	if f != "-" {
		if f == "" || f[0] < '0' || f[0] > '9' {
			return false
		}
		r.Bytes = atoi64(f)
	}
	if ref, rest, ok := quoted(s); ok {
		r.Referer = dash(ref)
		s = rest
		if ua, rest, ok := quoted(s); ok {
			r.UA = dash(ua)
			s = rest
		}
	}
	p.trailer(s, r)
	return finish(r)
}

// trailer picks up well-known additions after the combined format.
func (p clf) trailer(s string, r *Record) {
	if s == "" {
		return
	}
	if p.traefik { // 12 "router" "http://backend" 34ms
		if i := strings.LastIndexByte(s, ' '); i >= 0 && strings.HasSuffix(s, "ms") {
			r.LatencyUS = atoi64(s[i+1:len(s)-2]) * 1000
		}
		return
	}
	if q, rest, ok := quoted(s); ok { // nginx "main": "$http_x_forwarded_for"
		p.proxies.visitor(r, dash(q))
		s = rest
	}
	for s != "" {
		var f string
		f, s = nextField(s)
		if i := strings.IndexByte(f, '='); i > 0 {
			switch f[:i] {
			case "rt_ms": // written by the Apache format this program recommends
				r.LatencyUS = atoi64(f[i+1:]) * 1000
				continue
			case "tls":
				r.TLS = tlsLevel(f[i+1:])
				continue
			case "rt", "request_time":
				f = f[i+1:]
			default:
				continue
			}
		}
		// A bare decimal after the user agent is nginx's $request_time (seconds).
		// A bare integer is ambiguous, so it is left alone.
		f = strings.Trim(f, `"`)
		if strings.IndexByte(f, '.') > 0 && r.LatencyUS < 0 {
			if v, err := strconv.ParseFloat(f, 64); err == nil && v >= 0 && v < 86400 {
				r.LatencyUS = int64(v * 1e6)
			}
		}
	}
}
