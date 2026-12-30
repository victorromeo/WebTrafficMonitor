// Package parse turns web server access log lines into Records.
package parse

import (
	"strconv"
	"strings"
	"time"
)

// Record is one HTTP request.
type Record struct {
	Time      int64 // Unix milliseconds
	IP        string
	Host      string
	Method    string
	Path      string // without the query string
	Query     string
	Status    int
	Bytes     int64
	LatencyUS int64 // microseconds, -1 when the log does not carry it
	Referer   string
	UA        string
	User      string
	Threat    Threat // set by Classify
	Weak      bool   // the signs of SQL injection also occur in ordinary filters; not stored
	Asked     string // technologies that do not fit the site; not stored
	Note      string // why the query is unusual
	Change    string // which security habit the request breaks
	TLS       TLS
	Unsized   bool   // the log does not say how large answers are
	Unproxied bool   // the forwarded address was ignored, because it did not come from a known proxy
	forwarded string // X-Forwarded-For, until the address of the connection is known
}

// TLS is how the connection was encrypted.
type TLS uint8

const (
	TLSUnknown TLS = iota // the log does not say
	TLSNone
	TLSOld // SSL 3, TLS 1.0 or 1.1
	TLS12
	TLS13
)

// tlsLevel reads the names servers use: TLSv1.3, TLS 1.2, 1.2, 772, https.
func tlsLevel(s string) TLS {
	s = strings.ToLower(strings.Trim(s, `"`))
	switch strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(s, "tls"), "v"), " ") {
	case "1.3", "772", "13":
		return TLS13
	case "1.2", "771", "12":
		return TLS12
	case "1", "1.0", "1.1", "770", "769", "10", "11", "sslv3", "sslv2", "768":
		return TLSOld
	case "-", "", "http", "off":
		return TLSNone
	}
	return TLSUnknown
}

// Parser parses single lines of one format. Implementations are immutable,
// so one Parser can be used by several goroutines.
type Parser interface {
	Name() string
	Parse(line string, r *Record) bool
}

// splitURI separates path and query, and reduces absolute-form request
// targets (http://host/path) to their path.
func splitURI(r *Record, uri string) {
	if len(uri) > 7 && uri[0] != '/' {
		if i := strings.Index(uri, "://"); i > 0 && i < 8 {
			rest := uri[i+3:]
			if j := strings.IndexByte(rest, '/'); j >= 0 {
				if r.Host == "" {
					r.Host = rest[:j]
				}
				uri = rest[j:]
			} else {
				if r.Host == "" {
					r.Host = rest
				}
				uri = "/"
			}
		}
	}
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		r.Path, r.Query = uri[:i], uri[i+1:]
	} else {
		r.Path = uri
	}
}

// Invalid is the method of what cannot be a request at all.
const Invalid = "INVALID"

// splitRequest handles `GET /path HTTP/1.1` and the garbage scanners send.
func splitRequest(r *Record, req string) {
	i := strings.IndexByte(req, ' ')
	if i <= 0 || !(i <= 16 && isMethod(req[:i])) && !(isToken(req[:i]) && isTarget(req[i+1:])) {
		// Classify shortens it, after looking at all of it.
		r.Method = Invalid
		r.Path = req
		if r.Path == "" || r.Path == "-" {
			r.Path = "(empty request)"
		}
		return
	}
	r.Method = req[:min(i, 32)]
	uri := req[i+1:]
	if j := strings.LastIndex(uri, " HTTP/"); j >= 0 {
		uri = uri[:j]
	}
	splitURI(r, uri)
}

func isMethod(s string) bool {
	for i := 0; i < len(s); i++ {
		if (s[i] < 'A' || s[i] > 'Z') && s[i] != '_' && s[i] != '-' {
			return false
		}
	}
	return s != "" && s != "-"
}

// isToken says whether s could be a method of any kind. Some servers pass on
// what they do not know, such as "get", and the page behind it still runs.
func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return s != ""
}

// isTarget says whether s starts like the address of a request.
func isTarget(s string) bool {
	return strings.HasPrefix(s, "/") || len(s) > 8 && strings.Contains(s[:9], "://")
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// cleanIP strips ports, brackets and IPv4-in-IPv6 prefixes.
func cleanIP(s string) string {
	if s == "" || s == "-" {
		return ""
	}
	if s[0] == '[' {
		if i := strings.IndexByte(s, ']'); i > 0 {
			s = s[1:i]
		}
	} else if i := strings.IndexByte(s, ':'); i >= 0 && strings.IndexByte(s[i+1:], ':') < 0 {
		s = s[:i]
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "::ffff:") && strings.IndexByte(s, '.') > 0 {
		s = s[7:]
	}
	return s
}

func finish(r *Record) bool {
	return r.Time > 0 && r.IP != "" && r.Status >= 0 && r.Status < 1000
}

func atoi(s string) (int, bool) {
	if s == "" || len(s) > 9 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

func atoi64(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func month(s string) int {
	switch s {
	case "Jan":
		return 1
	case "Feb":
		return 2
	case "Mar":
		return 3
	case "Apr":
		return 4
	case "May":
		return 5
	case "Jun":
		return 6
	case "Jul":
		return 7
	case "Aug":
		return 8
	case "Sep":
		return 9
	case "Oct":
		return 10
	case "Nov":
		return 11
	case "Dec":
		return 12
	}
	return 0
}

// daysFromCivil is the standard proleptic Gregorian day count.
func daysFromCivil(y, m, d int) int64 {
	if m <= 2 {
		y--
	}
	era := y / 400
	yoe := y - era*400
	mp := (m + 9) % 12
	doy := (153*mp+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return int64(era)*146097 + int64(doe) - 719468
}

// parseCLFTime reads 10/Oct/2000:13:55:36 -0700, with optional milliseconds
// and with the zone optional (the machine's local zone is used without one).
func parseCLFTime(s string) int64 {
	if len(s) < 20 || s[2] != '/' || s[6] != '/' || s[11] != ':' {
		return 0
	}
	d, ok1 := atoi(s[0:2])
	mo := month(s[3:6])
	y, ok2 := atoi(s[7:11])
	h, ok3 := atoi(s[12:14])
	mi, ok4 := atoi(s[15:17])
	se, ok5 := atoi(s[18:20])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || mo == 0 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 60 {
		return 0
	}
	ms, rest := 0, s[20:]
	if len(rest) >= 4 && rest[0] == '.' {
		ms, _ = atoi(rest[1:4])
		rest = strings.TrimLeft(rest[1:], "0123456789")
	}
	rest = strings.TrimSpace(rest)
	if strings.ContainsAny(rest, "[]") {
		return 0
	}
	if len(rest) == 5 && (rest[0] == '+' || rest[0] == '-') {
		oh, _ := atoi(rest[1:3])
		om, _ := atoi(rest[3:5])
		off := int64(oh*3600 + om*60)
		if rest[0] == '-' {
			off = -off
		}
		return (daysFromCivil(y, mo, d)*86400+int64(h*3600+mi*60+se)-off)*1000 + int64(ms)
	}
	return time.Date(y, time.Month(mo), d, h, mi, se, ms*1e6, time.Local).UnixMilli()
}

// parseAnyTime reads the time shapes seen in JSON logs.
func parseAnyTime(s string) int64 {
	if s == "" {
		return 0
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return epochMS(f)
	}
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999-0700", "2006-01-02 15:04:05.999 -0700", "2006-01-02T15:04:05.999-07"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.UnixMilli()
		}
	}
	for _, l := range []string{"2006-01-02 15:04:05.999", "2006-01-02T15:04:05.999", "2006/01/02 15:04:05.999"} {
		if t, err := time.ParseInLocation(l, s, time.Local); err == nil {
			return t.UnixMilli()
		}
	}
	return parseCLFTime(strings.Trim(s, "[]"))
}

// epochMS accepts seconds, milliseconds, microseconds or nanoseconds.
func epochMS(f float64) int64 {
	switch {
	case f <= 0:
		return 0
	case f < 1e11:
		return int64(f * 1000)
	case f < 1e14:
		return int64(f)
	case f < 1e17:
		return int64(f / 1e3)
	}
	return int64(f / 1e6)
}
