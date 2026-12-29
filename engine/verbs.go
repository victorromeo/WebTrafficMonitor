package engine

import (
	"fmt"
	"slices"
	"strings"

	"webtrafficmonitor/parse"
)

// Verb is how a request method is normally used across a source.
type Verb struct {
	N       int64
	Clients []uint32
}

// normal says whether a method is an ordinary part of this site's traffic.
func (v *Verb) normal(total int64) bool {
	return v != nil && (v.N*1000 >= total && len(v.Clients) >= 3 || len(v.Clients) >= clientsTraced)
}

// checkMethod explains what is unusual about a request's method, or "".
// It must run before check, which learns the page's methods.
func (ps *Posture) checkMethod(r *parse.Record) string {
	if ps.Verbs == nil {
		ps.Verbs = map[string]*Verb{}
	}
	why := ""
	refused := r.Status == 405 || r.Status == 501
	v := ps.Verbs[r.Method]
	switch r.Method {
	case "GET", "HEAD":
	case "TRACE", "TRACK", "DEBUG", "CONNECT":
		why = r.Method + " is a method only scanners and proxy hunters send to a site"
	case parse.Unreadable:
		why = "the line does not fit the log format"
	case "INVALID":
		why = "not a valid HTTP request"
	default:
		pg := ps.Pages[pageKey(r.Path)]
		switch {
		case refused:
			why = fmt.Sprintf("%s was refused by the server", clip(r.Method, 16))
		case ps.Total >= 2000 && !v.normal(ps.Total):
			why = fmt.Sprintf("%s is hardly ever used on this site", clip(r.Method, 16))
		case r.Method != "OPTIONS" && pg != nil && pg.Hits >= readyQueries && len(pg.Clients) >= readyClients && pg.Methods[r.Method] == 0:
			why = fmt.Sprintf("%s is not normally used on this page", clip(r.Method, 16))
		}
	}
	ps.Total++
	if refused || r.Threat&parse.Attack != 0 {
		return why
	}
	if v == nil {
		if len(ps.Verbs) >= 40 {
			return why
		}
		v = &Verb{}
		ps.Verbs[strings.Clone(clip(r.Method, 16))] = v
	}
	v.N++
	v.Clients = note(v.Clients, uint32(hash64(r.IP)), clientsTraced)
	return why
}

// usualMethods lists the methods this site really uses.
func (ps *Posture) usualMethods() []string {
	out := []string{}
	for k, v := range ps.Verbs {
		if v.normal(ps.Total) && !slices.Contains([]string{"TRACE", "TRACK", "DEBUG", "CONNECT", "INVALID", parse.Unreadable}, k) && safeName.MatchString(k) {
			out = append(out, k)
		}
	}
	for _, k := range []string{"GET", "HEAD"} {
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func methodMix(m map[string]uint32, total uint32) string {
	var o []string
	for _, kv := range topKV(m, 4) {
		o = append(o, kv.K+" "+pct(kv.N, total))
	}
	return strings.Join(o, ", ")
}
