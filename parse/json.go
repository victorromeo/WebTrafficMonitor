package parse

import (
	"encoding/json"
	"strconv"
	"strings"
)

// jsonLog parses one JSON object per line: Caddy, Traefik JSON, and Nginx or
// Apache configured to write JSON under common field names.
type jsonLog struct{ proxies *Proxies }

func (jsonLog) Name() string { return "json" }

type caddyLine struct {
	TS      json.RawMessage `json:"ts"`
	Request *struct {
		RemoteIP   string              `json:"remote_ip"`
		RemoteAddr string              `json:"remote_addr"`
		ClientIP   string              `json:"client_ip"`
		Method     string              `json:"method"`
		Host       string              `json:"host"`
		URI        string              `json:"uri"`
		Headers    map[string][]string `json:"headers"`
		TLS        *struct {
			Version int `json:"version"`
		} `json:"tls"`
	} `json:"request"`
	UserID   string          `json:"user_id"`
	Duration json.RawMessage `json:"duration"`
	Size     int64           `json:"size"`
	Status   int             `json:"status"`
}

func (p jsonLog) Parse(line string, r *Record) bool {
	*r = Record{LatencyUS: -1}
	if len(line) < 2 || line[0] != '{' {
		return false
	}
	if strings.Contains(line, `"request":{`) || strings.Contains(line, `"request": {`) {
		return p.caddy(line, r)
	}
	m := fields(line)
	if m == nil {
		// Nginx writes \x22 for odd bytes unless told to use escape=json, and
		// that is not JSON. A visitor could hide a request by sending one.
		if m = fields(jsonEscapes(line)); m == nil {
			return false
		}
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			switch v := m[k].(type) {
			case string:
				if v != "" && v != "-" {
					return v
				}
			case json.Number:
				return v.String()
			}
		}
		return ""
	}
	r.Time = parseAnyTime(str("time", "timestamp", "@timestamp", "time_iso8601", "time_local", "StartUTC", "msec", "ts", "date"))
	r.IP = cleanIP(str("remote_addr", "remote_ip", "ClientHost", "client_ip", "clientip", "client", "remoteIP", "ip", "c-ip"))
	p.proxies.visitor(r, str("http_x_forwarded_for", "x_forwarded_for", "xff", "request_X-Forwarded-For"))
	r.Host = str("host", "http_host", "RequestHost", "server_name", "vhost", "virtualHost")
	r.Method = str("request_method", "method", "RequestMethod", "verb")
	uri := str("request_uri", "RequestPath", "uri", "url", "path")
	if req := str("request"); req != "" && (r.Method == "" || uri == "") {
		splitRequest(r, req)
	} else if uri != "" {
		splitURI(r, uri)
	}
	if q := str("query_string", "args", "query"); q != "" && r.Query == "" {
		r.Query = strings.TrimPrefix(q, "?")
	}
	st, ok := atoi(str("status", "DownstreamStatus", "response", "status_code", "code"))
	if !ok {
		return false
	}
	r.Status = st
	bytes := str("body_bytes_sent", "bytes_sent", "DownstreamContentSize", "bytes", "size", "response_size")
	r.Bytes, r.Unsized = atoi64(bytes), bytes == ""
	r.UA = str("http_user_agent", "user_agent", "request_User-Agent", "agent", "userAgent")
	r.Referer = str("http_referer", "referer", "referrer", "request_Referer")
	r.User = str("remote_user", "user", "ClientUsername")
	for _, k := range []string{"ssl_protocol", "tls_version", "TLSVersion", "tls_protocol"} {
		if v, ok := m[k].(string); ok {
			r.TLS = tlsLevel(v)
		}
	}
	if v := str("request_time"); v != "" { // nginx: seconds
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			r.LatencyUS = int64(f * 1e6)
		}
	} else if v := str("Duration"); v != "" { // Traefik: nanoseconds
		r.LatencyUS = atoi64(v) / 1000
	} else if v := str("duration_ms", "latency_ms", "response_time_ms"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			r.LatencyUS = int64(f * 1000)
		}
	}
	return finish(r)
}

func fields(line string) (m map[string]any) {
	d := json.NewDecoder(strings.NewReader(line))
	d.UseNumber()
	if d.Decode(&m) != nil {
		return nil
	}
	return m
}

// jsonEscapes turns \xHH into \u00HH.
func jsonEscapes(s string) string {
	b := make([]byte, 0, len(s)+16)
	for i := 0; i < len(s); i++ {
		b = append(b, s[i])
		if s[i] == '\\' && i+1 < len(s) {
			if i++; s[i] == 'x' {
				b = append(b, "u00"...)
			} else {
				b = append(b, s[i])
			}
		}
	}
	return string(b)
}

func (p jsonLog) caddy(line string, r *Record) bool {
	var c caddyLine
	if json.Unmarshal([]byte(line), &c) != nil || c.Request == nil || c.Request.Method == "" {
		return false
	}
	q := c.Request
	r.Time = parseAnyTime(strings.Trim(string(c.TS), `"`))
	r.IP = q.RemoteIP
	if q.RemoteIP == "" {
		r.IP = q.RemoteAddr
	}
	// client_ip only differs from remote_ip when Caddy trusts the proxy.
	if q.ClientIP != "" {
		r.IP = q.ClientIP
	}
	r.IP = cleanIP(r.IP)
	r.Method, r.Host = q.Method, q.Host
	splitURI(r, q.URI)
	hdr := func(k string) string {
		if v := q.Headers[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	r.UA, r.Referer = hdr("User-Agent"), hdr("Referer")
	p.proxies.visitor(r, strings.Join(q.Headers["X-Forwarded-For"], ","))
	r.TLS = TLSNone
	if q.TLS != nil {
		r.TLS = tlsLevel(strconv.Itoa(q.TLS.Version))
	}
	r.User, r.Bytes, r.Status = c.UserID, c.Size, c.Status
	if d := strings.Trim(string(c.Duration), `"`); d != "" {
		if f, err := strconv.ParseFloat(d, 64); err == nil {
			r.LatencyUS = int64(f * 1e6)
		} else if f, err := strconv.ParseFloat(strings.TrimSuffix(d, "ms"), 64); err == nil {
			r.LatencyUS = int64(f * 1000)
		}
	}
	return finish(r)
}
