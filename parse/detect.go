package parse

import (
	"fmt"
	"net/netip"
	"strings"
)

// Options select how a source is parsed.
type Options struct {
	Format    string         // "" or "auto", a built-in name, or a format string
	Forwarded bool           // the visitor's address is in X-Forwarded-For
	Proxies   []netip.Prefix // whose word is taken for that; see Proxies
}

// Named returns a built-in parser.
func Named(o Options) (Parser, error) {
	name, proxies := o.Format, o.proxies()
	switch strings.ToLower(name) {
	case "combined", "common", "nginx", "apache", "tomcat", "litespeed", "lighttpd":
		return clf{proxies: proxies}, nil
	case "vhost_combined":
		return clf{vhost: true, proxies: proxies}, nil
	case "traefik":
		return clf{traefik: true}, nil
	case "json", "caddy":
		return jsonLog{proxies: proxies}, nil
	case "haproxy":
		return haproxy{}, nil
	}
	if strings.ContainsAny(name, "$%") {
		return Compile(name, proxies)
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
		return Named(o)
	}
	proxies := o.proxies()
	cands := []Parser{
		clf{traefik: true}, clf{proxies: proxies}, clf{vhost: true, proxies: proxies},
		jsonLog{proxies: proxies}, haproxy{},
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
