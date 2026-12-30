package parse

import (
	"fmt"
	"net/netip"
	"strings"
)

// Proxies are the machines in front of the web server whose word is taken
// for who the visitor is. X-Forwarded-For is a list that every proxy adds
// to at the end, and that a visitor can start with anything. So it is read
// from the end, for as long as the machine that wrote an entry is known.
//
// A nil *Proxies ignores the header.
type Proxies struct{ nets []netip.Prefix } // none: any private address

func (o Options) proxies() *Proxies {
	if !o.Forwarded {
		return nil
	}
	return &Proxies{o.Proxies}
}

func (p *Proxies) known(a netip.Addr) bool {
	if len(p.nets) == 0 {
		return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || carrier.Contains(a)
	}
	for _, n := range p.nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

var carrier = netip.MustParsePrefix("100.64.0.0/10") // used inside clouds

// visitor sets the record's address from the header, if it can be trusted.
func (p *Proxies) visitor(r *Record, header string) {
	if p == nil || header == "" {
		return
	}
	if a, err := netip.ParseAddr(r.IP); err == nil {
		if !p.known(a.Unmap()) {
			r.Unproxied = true
			return
		}
	} else if r.IP != "" && r.IP != "unix" && r.IP != "localhost" { // a Unix socket is this machine
		return
	}
	for header != "" {
		i := strings.LastIndexByte(header, ',')
		a, err := netip.ParseAddr(cleanIP(strings.TrimSpace(header[i+1:])))
		if err != nil {
			return // whoever wrote this did not name a visitor
		}
		a = a.Unmap().WithZone("")
		r.IP = a.String()
		if i < 0 || !p.known(a) {
			return
		}
		header = header[:i]
	}
}

// NewProxies are the machines in these ranges, and no others.
func NewProxies(nets []netip.Prefix) *Proxies {
	if len(nets) == 0 {
		return nil
	}
	return &Proxies{nets}
}

// Knows says whether an address belongs to one of the proxies.
func (p *Proxies) Knows(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return p != nil && err == nil && p.known(a.Unmap().WithZone(""))
}

// Visitor is who a connection from ip was made for, going by the header.
func (p *Proxies) Visitor(ip, header string) string {
	r := Record{IP: ip}
	p.visitor(&r, header)
	return r.IP
}

// Plain undoes percent-encoding, upper case and other disguises in a path.
func Plain(path string) string { return normalise(path) }

// PageName reduces a path to the name of its last part, however it is
// spelled, so that /a/.env, /.ENV;x and /%2eenv are one page.
func PageName(path string) string {
	p := normalise(path)
	if i := strings.IndexAny(p, ";:?#"); i >= 0 {
		p = p[:i]
	}
	p = strings.TrimRight(strings.ReplaceAll(p, `\`, "/"), "/. ")
	return p[strings.LastIndexByte(p, '/')+1:]
}

// ParseProxy reads an address or a CIDR block.
func ParseProxy(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return a.Unmap().Prefix(a.Unmap().BitLen())
}

// ParseProxies reads a list separated by commas or spaces.
func ParseProxies(s string) (l []netip.Prefix, err error) {
	for _, x := range strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == ' ' || c == ';' || c == '\n' || c == '\t' }) {
		p, err := ParseProxy(x)
		if err != nil {
			return nil, fmt.Errorf("%q is not the address of a proxy, or a range such as 10.0.0.0/8", x)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%s would believe anyone; name your own proxies", x)
		}
		l = append(l, p.Masked())
	}
	return l, nil
}
