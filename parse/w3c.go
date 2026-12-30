package parse

import (
	"strings"
	"time"
)

// W3C parses W3C Extended logs (IIS). The columns come from a #Fields line.
type W3C struct{ idx map[string]int }

// NewW3C builds a parser from a "#Fields: ..." directive.
func NewW3C(directive string) *W3C {
	f := strings.Fields(strings.TrimPrefix(directive, "#Fields:"))
	m := make(map[string]int, len(f))
	for i, n := range f {
		m[strings.ToLower(n)] = i
	}
	if _, ok := m["c-ip"]; !ok {
		return nil
	}
	if _, ok := m["sc-status"]; !ok {
		return nil
	}
	return &W3C{m}
}

func (p *W3C) Name() string { return "iis" }

func (p *W3C) Parse(line string, r *Record) bool {
	*r = Record{LatencyUS: -1}
	if line == "" || line[0] == '#' {
		return false
	}
	f := strings.Fields(line)
	get := func(n string) string {
		if i, ok := p.idx[n]; ok && i < len(f) {
			return dash(f[i])
		}
		return ""
	}
	// IIS writes UTC.
	t, err := time.Parse("2006-01-02 15:04:05", get("date")+" "+get("time"))
	if err != nil {
		return false
	}
	r.Time = t.UnixMilli()
	r.IP = cleanIP(get("c-ip"))
	r.Method = get("cs-method")
	r.Path = get("cs-uri-stem")
	r.Query = get("cs-uri-query")
	st, ok := atoi(get("sc-status"))
	if !ok {
		return false
	}
	r.Status = st
	_, sized := p.idx["sc-bytes"]
	r.Bytes, r.Unsized = atoi64(get("sc-bytes")), !sized
	if v := get("time-taken"); v != "" {
		r.LatencyUS = atoi64(v) * 1000
	}
	if get("s-port") == "80" {
		r.TLS = TLSNone
	} else if get("s-port") == "443" {
		r.TLS = TLS12 // the log does not name the version
	}
	r.Host = get("cs-host")
	r.User = get("cs-username")
	r.UA = strings.ReplaceAll(get("cs(user-agent)"), "+", " ")
	r.Referer = get("cs(referer)")
	return finish(r)
}
