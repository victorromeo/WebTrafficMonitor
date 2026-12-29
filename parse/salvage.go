package parse

import (
	"net/netip"
	"strings"
)

// Unreadable is the method of a request whose line does not fit the log
// format, but that shows who sent it and when.
const Unreadable = "UNREADABLE"

const unreadablePath = "(unreadable line)"

// Salvage makes the best of a line its parser refused, so that it can be
// searched and so that nobody can hide by breaking the format. near is the
// time of the request before it, or 0.
func Salvage(line string, near int64, r *Record) bool {
	*r = Record{LatencyUS: -1, Method: Unreadable, Path: unreadablePath, Query: line}
	if len(r.Query) > 4000 {
		r.Query = r.Query[:4000]
	}
	for i, f := range strings.FieldsFunc(line[:min(len(line), 1000)], func(c rune) bool { return strings.ContainsRune(" \t\"',={}", c) }) {
		if a, err := netip.ParseAddr(cleanIP(f)); err == nil {
			r.IP = a.Unmap().WithZone("").String()
			break
		}
		if i > 40 {
			break
		}
	}
	if r.IP == "" {
		return false
	}
	for i := 0; i+19 <= len(line) && r.Time == 0; i++ {
		switch {
		case i+20 <= len(line) && line[i+2] == '/' && line[i+6] == '/':
			if i+26 <= len(line) && (line[i+21] == '+' || line[i+21] == '-') {
				r.Time = parseCLFTime(line[i : i+26])
			} else {
				r.Time = parseCLFTime(line[i : i+20])
			}
		case line[i+4] == '-' && line[i+7] == '-' && line[i+13] == ':':
			for _, n := range []int{25, 20, 19} {
				if i+n <= len(line) && r.Time == 0 {
					r.Time = parseAnyTime(line[i : i+n])
				}
			}
		}
	}
	// A time that is far off was put there by the visitor.
	if near > 0 && (r.Time < near-3_600_000 || r.Time > near+3_600_000) {
		r.Time = near
	}
	return finish(r)
}
