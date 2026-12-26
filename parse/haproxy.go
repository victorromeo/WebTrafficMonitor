package parse

import "strings"

// haproxy parses HAProxy's "option httplog" lines, with or without the
// syslog prefix.
type haproxy struct{}

func (haproxy) Name() string { return "haproxy" }

func (haproxy) Parse(line string, r *Record) bool {
	*r = Record{LatencyUS: -1}
	// ... 10.0.1.2:33317 [06/Feb/2009:12:14:14.655] fe be/srv 10/0/30/69/109 200 2750 - - ---- 1/1/1/1/0 0/0 {..} "GET / HTTP/1.1"
	b := strings.IndexByte(line, '[')
	for b >= 0 { // the syslog tag is haproxy[123]:
		if b+21 < len(line) && line[b+3] == '/' && line[b+7] == '/' {
			break
		}
		n := strings.IndexByte(line[b+1:], '[')
		if n < 0 {
			return false
		}
		b += 1 + n
	}
	if b < 2 {
		return false
	}
	pre := strings.Fields(line[:b])
	if len(pre) == 0 {
		return false
	}
	r.IP = cleanIP(pre[len(pre)-1])
	s := line[b+1:]
	e := strings.IndexByte(s, ']')
	if e < 0 {
		return false
	}
	r.Time = parseCLFTime(s[:e])
	s = s[e+1:]
	q := strings.IndexByte(s, '"')
	if q < 0 {
		return false
	}
	f := strings.Fields(s[:q])
	if len(f) < 8 || strings.Count(f[2], "/") != 4 {
		return false
	}
	st, ok := atoi(f[3])
	if !ok {
		if f[3] != "-1" { // -1: closed before a status was sent
			return false
		}
	}
	r.Status = st
	r.Bytes = atoi64(strings.TrimPrefix(f[4], "+"))
	t := f[2][strings.LastIndexByte(f[2], '/')+1:]
	r.LatencyUS = atoi64(strings.TrimPrefix(t, "+")) * 1000
	splitRequest(r, strings.TrimSuffix(s[q+1:], `"`))
	return finish(r)
}
