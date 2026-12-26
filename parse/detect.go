package parse

import (
	"fmt"
	"strings"
)

// Options select how a source is parsed.
type Options struct {
	Format    string // "" or "auto", a built-in name, or a format string
	Forwarded bool   // use X-Forwarded-For as the client address
}

// Named returns a built-in parser.
func Named(name string, forwarded bool) (Parser, error) {
	switch strings.ToLower(name) {
	case "combined", "common", "nginx", "apache", "tomcat", "litespeed", "lighttpd":
		return clf{forwarded: forwarded}, nil
	case "vhost_combined":
		return clf{vhost: true, forwarded: forwarded}, nil
	case "traefik":
		return clf{traefik: true}, nil
	case "json", "caddy":
		return jsonLog{forwarded: forwarded}, nil
	case "haproxy":
		return haproxy{}, nil
	}
	if strings.ContainsAny(name, "$%") {
		return Compile(name, forwarded)
	}
	return nil, fmt.Errorf("unknown log format %q", name)
}

// Detect chooses a parser from sample lines, or nil when none fits.
func Detect(sample []string, o Options) (Parser, error) {
	fields := ""
	for _, l := range sample {
		if strings.HasPrefix(l, "#Fields:") {
			fields = l
		}
	}
	name := strings.ToLower(o.Format)
	if name == "iis" || name == "w3c" || (name == "" || name == "auto") && fields != "" {
		if p := NewW3C(fields); p != nil {
			return p, nil
		}
		if name != "" && name != "auto" {
			return nil, nil // the #Fields line has not been seen yet
		}
	}
	if name != "" && name != "auto" {
		return Named(o.Format, o.Forwarded)
	}
	cands := []Parser{
		clf{traefik: true}, clf{forwarded: o.Forwarded}, clf{vhost: true, forwarded: o.Forwarded},
		jsonLog{forwarded: o.Forwarded}, haproxy{},
	}
	var best Parser
	bestN, total := 0, 0
	for _, l := range sample {
		if l != "" && l[0] != '#' {
			total++
		}
	}
	for _, c := range cands {
		n := 0
		var r Record
		for _, l := range sample {
			if c.Parse(l, &r) {
				if t, ok := c.(clf); ok && t.traefik && !(strings.HasSuffix(l, "ms") && strings.Count(l, `"`) >= 8) {
					continue
				}
				n++
			}
		}
		if n > bestN {
			best, bestN = c, n
		}
	}
	if best == nil || bestN*2 < total {
		return nil, nil
	}
	return best, nil
}
