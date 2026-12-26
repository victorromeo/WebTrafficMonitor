// Package geo finds the country an address is registered or used in, from a
// database file. It reads the MMDB and CSV forms that DB-IP and others
// publish, compressed or not. It never downloads anything.
package geo

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The bundled database is DB-IP's IP to Country Lite, https://db-ip.com,
// licensed under Creative Commons Attribution 4.0.
//
//go:embed country.mmdb.gz
var bundled []byte

const (
	Unknown = ""   // not in the database
	Private = "--" // an address that is not on the public internet
	maxFile = 512 << 20
)

type addr struct{ hi, lo uint64 }

func (a addr) less(b addr) bool { return a.hi < b.hi || a.hi == b.hi && a.lo < b.lo }

// DB is an immutable set of address ranges.
type DB struct {
	Name      string    // where it came from, for people
	Built     time.Time // when the data was made
	Countries int
	Provider  string // dbip, maxmind or empty

	v4   []uint32 // start of each range; it runs to the next start
	v4cc []cc
	v6   []addr
	v6cc []cc
	raw  []byte // the uncompressed file
}

type cc [2]byte // zero when unknown

func (c cc) String() string { return canon[string(c[:])] }

// Bundled reads the database built into the program.
var Bundled = sync.OnceValues(func() (*DB, error) {
	d, err := Read(bytes.NewReader(bundled), "", time.Time{})
	if err == nil {
		d.Name, d.Provider, d.raw = "built in", "dbip", nil
	}
	return d, err
})

// Ranges is how many address ranges the database holds.
func (d *DB) Ranges() int { return len(d.v4) + len(d.v6) }

func to128(a netip.Addr) addr {
	b := a.As16()
	return addr{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

// Lookup returns a two-letter country code, Private or Unknown.
func (d *DB) Lookup(ip string) string {
	if d == nil {
		return Unknown
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return Unknown
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return Private
	}
	if a.Is4() {
		b := a.As4()
		x := binary.BigEndian.Uint32(b[:])
		i := sort.Search(len(d.v4), func(i int) bool { return d.v4[i] > x })
		if i == 0 {
			return Unknown
		}
		return d.v4cc[i-1].String()
	}
	x := to128(a)
	i := sort.Search(len(d.v6), func(i int) bool { return x.less(d.v6[i]) })
	if i == 0 {
		return Unknown
	}
	return d.v6cc[i-1].String()
}

// CountryName turns a code into an English name.
func CountryName(cc string) string {
	switch cc {
	case Unknown:
		return "Unknown"
	case Private:
		return "Private network"
	}
	if n := names[cc]; n != "" {
		return n
	}
	return cc
}

// Range returns the country of a range such as 192.0.2.0/24, or Unknown if
// it is not all in one.
func (d *DB) Range(p netip.Prefix) string {
	if d == nil || !p.IsValid() {
		return Unknown
	}
	p = p.Masked()
	first := d.Lookup(p.Addr().String())
	if a := p.Addr(); a.Is4() {
		b := a.As4()
		x := binary.BigEndian.Uint32(b[:])
		end := uint64(x) + 1<<(32-p.Bits())
		i := sort.Search(len(d.v4), func(i int) bool { return d.v4[i] > x })
		if i < len(d.v4) && uint64(d.v4[i]) < end {
			return Unknown
		}
		return first
	}
	x := to128(p.Addr())
	i := sort.Search(len(d.v6), func(i int) bool { return x.less(d.v6[i]) })
	if i < len(d.v6) {
		b := d.v6[i]
		var raw [16]byte
		binary.BigEndian.PutUint64(raw[:8], b.hi)
		binary.BigEndian.PutUint64(raw[8:], b.lo)
		if p.Contains(netip.AddrFrom16(raw)) {
			return Unknown
		}
	}
	return first
}

// code accepts only real two-letter codes.
func code(s string) (c cc) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if _, ok := names[s]; ok {
		copy(c[:], s)
	}
	return
}

// Find turns a code or a name, as a person types it, into a code. The second
// result is false if there is no such country.
func Find(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if x := code(s); x != none {
		return x.String(), true
	}
	for _, c := range []string{Unknown, Private} {
		if s == c || strings.EqualFold(s, CountryName(c)) {
			return c, true
		}
	}
	for c, n := range names {
		if strings.EqualFold(s, n) {
			return c, true
		}
	}
	return "", false
}

// Names lists every country name in order.
func Names() []string {
	l := make([]string, 0, len(names))
	for _, n := range names {
		l = append(l, n)
	}
	sort.Strings(l)
	return l
}

var none cc

var canon = func() map[string]string {
	m := make(map[string]string, len(names))
	for k := range names {
		m[k] = k
	}
	return m
}()

var month = regexp.MustCompile(`(20\d\d)-(\d\d)`)

// Read loads a database in any supported form. name is the file's name; the
// CSV form has no date inside, so it is taken from the name if it has one
// such as 2026-12, or else from modified.
func Read(r io.Reader, name string, modified time.Time) (*DB, error) {
	br := bufio.NewReader(r)
	var src io.Reader = br
	var packed time.Time
	if h, _ := br.Peek(4); len(h) >= 2 && h[0] == 0x1f && h[1] == 0x8b {
		z, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		src = z
		if packed = z.ModTime; name == "" || filepath.Base(name) == StoredName {
			name = z.Name
		}
	} else if len(h) == 4 && string(h) == "PK\x03\x04" {
		return nil, errors.New("this is a zip archive; extract it first")
	}
	b, err := io.ReadAll(io.LimitReader(src, maxFile+1))
	if err != nil {
		return nil, fmt.Errorf("the file is damaged: %w", err)
	}
	if len(b) > maxFile {
		return nil, errors.New("the file is too large for a country database")
	}
	var d *DB
	if i := bytes.LastIndex(b, marker); i >= 0 {
		d, err = readMMDB(b, i)
	} else {
		d, err = readCSV(b)
		if err == nil {
			if d.Built = modified; !packed.IsZero() {
				d.Built = packed
			}
			if m := month.FindStringSubmatch(name); m != nil {
				if t, e := time.Parse("2006-01", m[0]); e == nil {
					d.Built = t
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}
	d.raw = b
	if t := strings.ToLower(d.Provider + " " + name); strings.Contains(t, "dbip") || strings.Contains(t, "db-ip") {
		d.Provider = "dbip"
	} else if strings.Contains(t, "geolite") || strings.Contains(t, "geoip2") {
		d.Provider = "maxmind"
	} else {
		d.Provider = ""
	}
	seen := map[cc]bool{}
	for _, l := range [][]cc{d.v4cc, d.v6cc} {
		for _, c := range l {
			if c != none {
				seen[c] = true
			}
		}
	}
	d.Name, d.Countries = name, len(seen)
	return d, nil
}

// Check rejects files that cannot be a full country database.
func (d *DB) Check() error {
	if d.Countries < 150 || len(d.v4) < 50_000 {
		return fmt.Errorf("this does not look like a complete country database: it has %d countries and %d IPv4 ranges", d.Countries, len(d.v4))
	}
	return nil
}

// put appends a range, joining it to the previous one if the country is the
// same. Ranges must arrive in order.
func (d *DB) put4(at uint32, c cc) {
	if n := len(d.v4); n > 0 && d.v4[n-1] == at {
		d.v4cc[n-1] = c
		return
	} else if n > 0 && d.v4cc[n-1] == c || n == 0 && c == none {
		return
	}
	d.v4, d.v4cc = append(d.v4, at), append(d.v4cc, c)
}

func (d *DB) put6(at addr, c cc) {
	if n := len(d.v6); n > 0 && d.v6[n-1] == at {
		d.v6cc[n-1] = c
		return
	} else if n > 0 && d.v6cc[n-1] == c || n == 0 && c == none {
		return
	}
	d.v6, d.v6cc = append(d.v6, at), append(d.v6cc, c)
}

// readCSV reads "first address,last address,country" lines.
func readCSV(b []byte) (*DB, error) {
	type row struct {
		a, z netip.Addr
		c    cc
	}
	var rows []row
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord, r.ReuseRecord, r.LazyQuotes = -1, true, true
	bad := 0
	for {
		f, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			bad++
		} else if len(f) >= 3 {
			a, e1 := netip.ParseAddr(f[0])
			z, e2 := netip.ParseAddr(f[1])
			if e1 == nil && e2 == nil && a.Is4() == z.Is4() && !z.Less(a) && len(f[2]) == 2 {
				rows = append(rows, row{a, z, code(f[2])})
				continue
			}
			bad++
		} else {
			bad++
		}
		if bad > 100 && bad > len(rows) {
			break
		}
	}
	if len(rows) == 0 || bad > len(rows)/10+5 {
		return nil, errors.New("not a country database: expected an MMDB file, or a CSV file with first address, last address and country code")
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].a.Less(rows[j].a) })
	d := &DB{}
	for _, x := range rows {
		n := x.z.Next()
		if x.a.Is4() {
			a := x.a.As4()
			d.put4(binary.BigEndian.Uint32(a[:]), x.c)
			if n.IsValid() {
				z := n.As4()
				d.put4(binary.BigEndian.Uint32(z[:]), none)
			}
		} else {
			d.put6(to128(x.a), x.c)
			if n.IsValid() {
				d.put6(to128(n), none)
			}
		}
	}
	return d, nil
}

// ---- MMDB, https://maxmind.github.io/MaxMind-DB/ ----

var marker = []byte("\xab\xcd\xefMaxMind.com")

type mmdb struct {
	b      []byte // data section, or metadata
	budget int
}

var errMMDB = errors.New("the database file is damaged")

// value decodes one value and returns it with the offset after it.
func (m *mmdb) value(at, depth int) (any, int) {
	if m.budget--; m.budget < 0 || depth > 12 {
		panic(errMMDB)
	}
	c := m.b[at]
	at++
	kind, n := int(c>>5), int(c&31)
	if kind == 1 { // pointer
		sz := n >> 3
		p := 0
		if sz < 3 {
			p = n & 7
		}
		for range sz + 1 {
			p = p<<8 | int(m.b[at])
			at++
		}
		v, _ := m.value(p+[]int{0, 2048, 526336, 0}[sz], depth+1)
		return v, at
	}
	if kind == 0 {
		kind = 7 + int(m.b[at])
		at++
	}
	switch n {
	case 29:
		n = 29 + int(m.b[at])
		at++
	case 30:
		n = 285 + int(m.b[at])<<8 + int(m.b[at+1])
		at += 2
	case 31:
		n = 65821 + int(m.b[at])<<16 + int(m.b[at+1])<<8 + int(m.b[at+2])
		at += 3
	}
	switch kind {
	case 2:
		return string(m.b[at : at+n]), at + n
	case 5, 6, 8, 9, 10: // integers
		var v uint64
		for _, x := range m.b[at : at+n] {
			v = v<<8 | uint64(x)
		}
		return v, at + n
	case 7:
		o := map[string]any{}
		for range n {
			var k, v any
			k, at = m.value(at, depth+1)
			v, at = m.value(at, depth+1)
			if s, ok := k.(string); ok {
				o[s] = v
			}
		}
		return o, at
	case 11:
		for range n {
			_, at = m.value(at, depth+1)
		}
		return nil, at
	case 14:
		return n != 0, at
	}
	_ = m.b[at : at+n]
	return nil, at + n
}

func countryOf(v any) cc {
	m, _ := v.(map[string]any)
	for _, k := range []string{"country", "registered_country"} {
		switch c := m[k].(type) {
		case map[string]any:
			if s, ok := c["iso_code"].(string); ok {
				return code(s)
			}
		case string:
			return code(c)
		}
	}
	if s, ok := m["country_code"].(string); ok {
		return code(s)
	}
	return none
}

func readMMDB(b []byte, at int) (d *DB, err error) {
	defer func() { // every index into a damaged file ends up here
		if r := recover(); r != nil {
			d, err = nil, errMMDB
		}
	}()
	mv, _ := (&mmdb{b: b[at+len(marker):], budget: 10_000}).value(0, 0)
	meta, _ := mv.(map[string]any)
	num := func(k string) int { v, _ := meta[k].(uint64); return int(v) }
	nodes, rec, ver := num("node_count"), num("record_size"), num("ip_version")
	if nodes <= 0 || rec != 24 && rec != 28 && rec != 32 || ver != 4 && ver != 6 || nodes*rec/4+16 > at {
		return nil, errMMDB
	}
	w := rec / 4
	data := b[nodes*w+16 : at]
	child := func(n, bit int) int {
		p := b[n*w:]
		switch rec {
		case 24:
			p = p[bit*3:]
			return int(p[0])<<16 | int(p[1])<<8 | int(p[2])
		case 28:
			if bit == 0 {
				return int(p[3]>>4)<<24 | int(p[0])<<16 | int(p[1])<<8 | int(p[2])
			}
			return int(p[3]&15)<<24 | int(p[4])<<16 | int(p[5])<<8 | int(p[6])
		}
		return int(binary.BigEndian.Uint32(p[bit*4:]))
	}
	cache := map[int]cc{}
	leaf := func(v int) cc {
		if v == nodes {
			return none
		}
		o := v - nodes - 16
		c, ok := cache[o]
		if !ok {
			x, _ := (&mmdb{b: data, budget: 10_000}).value(o, 0)
			c = countryOf(x)
			cache[o] = c
		}
		return c
	}
	kind, _ := meta["database_type"].(string)
	d = &DB{Provider: kind, Built: time.Unix(int64(num("build_epoch")), 0).UTC()}
	steps := 0
	var walk func(n, depth, bits int, at addr, put func(addr, cc), skip int)
	walk = func(n, depth, bits int, at addr, put func(addr, cc), skip int) {
		if steps++; steps > 4*nodes+1000 {
			panic(errMMDB)
		}
		if n >= nodes {
			put(at, leaf(n))
			return
		}
		if n == skip { // IPv4 addresses appear in several places of the IPv6 tree
			put(at, none)
			return
		}
		if depth == bits {
			panic(errMMDB)
		}
		walk(child(n, 0), depth+1, bits, at, put, skip)
		if s := bits - depth - 1; s >= 64 {
			at.hi |= 1 << (s - 64)
		} else {
			at.lo |= 1 << s
		}
		walk(child(n, 1), depth+1, bits, at, put, skip)
	}
	four := func(a addr, c cc) { d.put4(uint32(a.lo), c) }
	if ver == 4 {
		walk(0, 0, 32, addr{}, four, -1)
		return d, nil
	}
	v4 := 0
	for range 96 {
		if v4 < nodes {
			v4 = child(v4, 0)
		}
	}
	if v4 < nodes {
		walk(v4, 0, 32, addr{}, four, -1)
	}
	walk(0, 0, 128, addr{}, func(a addr, c cc) { d.put6(a, c) }, v4)
	return d, nil
}

// Age says how old the data is, in whole months.
func (d *DB) Age(now time.Time) int { return max(int(now.Sub(d.Built).Hours()/24/30.4), 0) }

// Month is the data's date as people write it.
func (d *DB) Month() string {
	if d.Built.IsZero() {
		return "date unknown"
	}
	return d.Built.Format("January ") + strconv.Itoa(d.Built.Year())
}

// StoredName is the file in the data folder that replaces the built-in data.
const StoredName = "countries.db"

// Install checks a database file and puts it in the data folder, where a
// running monitor picks it up. The old one stays if anything is wrong.
func Install(dir string, r io.Reader, name string, modified time.Time) (*DB, error) {
	d, err := Read(r, filepath.Base(name), modified)
	if err != nil {
		return nil, err
	}
	if err := d.Check(); err != nil {
		return nil, err
	}
	if b, err := Bundled(); err == nil && d.Provider == b.Provider && d.Built.Before(b.Built) {
		return nil, fmt.Errorf("this file is from %s, older than the %s data already built in", d.Month(), b.Month())
	}
	f, err := os.CreateTemp(dir, StoredName+".*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	z := gzip.NewWriter(f)
	z.Name, z.ModTime = latin(d.Name), d.Built
	_, err = z.Write(d.raw)
	// Readable by the monitor even if someone else ran the update.
	if err = errors.Join(err, z.Close(), f.Chmod(0o644), f.Sync(), f.Close()); err != nil {
		return nil, err
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, StoredName)); err != nil {
		return nil, err
	}
	d.raw = nil
	return d, nil
}

func latin(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '_'
		}
		return r
	}, s)
}

// Load returns the installed database, or the built-in one if none is
// installed or a newer release of the program brought newer data.
func Load(dir string) (*DB, error) {
	b, berr := Bundled()
	f, err := os.Open(filepath.Join(dir, StoredName))
	if errors.Is(err, os.ErrNotExist) {
		return b, berr
	}
	if err != nil {
		return b, errors.Join(berr, err)
	}
	defer f.Close()
	d, err := Read(f, StoredName, time.Time{})
	if err == nil {
		err = d.Check()
	}
	if err != nil {
		return b, errors.Join(berr, fmt.Errorf("%s: %w", StoredName, err))
	}
	d.raw = nil
	if berr == nil && d.Provider == b.Provider && d.Built.Before(b.Built) {
		return b, nil
	}
	return d, nil
}
