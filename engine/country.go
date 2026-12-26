package engine

import (
	"cmp"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"webtrafficmonitor/geo"
)

// Countries are looked up when something is shown, not when it is stored, so
// a newer database also corrects the history.

// CountryInfo describes the country database in use.
type CountryInfo struct {
	Name     string `json:"name"`
	Month    string `json:"month"`
	Age      int    `json:"age"` // whole months
	Count    int    `json:"count"`
	Provider string `json:"provider"` // dbip, maxmind, demo or empty
	BuiltIn  bool   `json:"builtIn"`
	Credit   string `json:"credit"` // what its licence asks to be shown
	Link     string `json:"link"`
}

func (e *Engine) country(ip string) string { return e.geo.Load().Lookup(ip) }

// place is a country's name, or "" when there is nothing useful to say.
func place(cc string) string {
	if cc == geo.Unknown {
		return ""
	}
	return geo.CountryName(cc)
}

func (e *Engine) countryInfo() CountryInfo {
	d := e.geo.Load()
	if d == nil {
		return CountryInfo{}
	}
	c := CountryInfo{Name: d.Name, Month: d.Month(), Age: d.Age(time.Now()), Count: d.Countries, Provider: d.Provider, BuiltIn: d.Name == "built in"}
	switch d.Provider {
	case "dbip":
		c.Credit, c.Link = "IP Geolocation by DB-IP", "https://db-ip.com"
	case "maxmind":
		c.Credit, c.Link = "This product includes GeoLite Data created by MaxMind", "https://www.maxmind.com"
	case "demo":
		c.Credit = "Countries in this demo are simulated"
	}
	return c
}

// UseCountries replaces the database for this run only.
func (e *Engine) UseCountries(d *geo.DB) {
	e.geoFixed = true
	e.geo.Store(d)
}

// InstallCountries takes a newer database file into use.
func (e *Engine) InstallCountries(r io.Reader, name string, modified time.Time) (CountryInfo, error) {
	d, err := geo.Install(e.dir, r, name, modified)
	if err != nil {
		return CountryInfo{}, err
	}
	e.adopt(d)
	return e.countryInfo(), nil
}

// BuiltInCountries goes back to the data that came with the program.
func (e *Engine) BuiltInCountries() error {
	if err := os.Remove(filepath.Join(e.dir, geo.StoredName)); err != nil && !os.IsNotExist(err) {
		return err
	}
	e.reloadCountries()
	return nil
}

func (e *Engine) adopt(d *geo.DB) {
	e.geoMu.Lock()
	e.geoStamp = e.countryStamp()
	e.geoMu.Unlock()
	if !e.geoFixed {
		e.geo.Store(d)
	}
}

func (e *Engine) countryStamp() string {
	fi, err := os.Stat(filepath.Join(e.dir, geo.StoredName))
	if err != nil {
		return ""
	}
	return fi.ModTime().String() + "/" + num(float64(fi.Size()))
}

// reloadCountries notices a file that "wtm countries" or a scheduled job put
// in the data folder.
func (e *Engine) reloadCountries() {
	e.geoMu.Lock()
	defer e.geoMu.Unlock()
	st := e.countryStamp()
	if st == e.geoStamp && e.geo.Load() != nil || e.geoFixed {
		return
	}
	e.geoStamp = st
	d, err := geo.Load(e.dir)
	if err != nil && e.Warn != nil {
		e.Warn("country database: " + err.Error())
	}
	if d != nil {
		e.geo.Store(d)
	}
}

// Place is where an address named in an alert is.
type Place struct {
	Address string `json:"address"`
	Country string `json:"country"`
}

// places finds the addresses an alert is about. Examples of requests are left
// out, because their text comes from whoever sent them.
func (e *Engine) places(a *Alert) []Place {
	text := []string{a.Client}
	if a.Kind == "pair" || a.Kind == "range" {
		text = append(text, a.Detail)
	}
	for _, x := range a.Evidence {
		for _, p := range []string{"First seen from ", "Most recent: ", "For example "} {
			if s, ok := strings.CutPrefix(x, p); ok {
				text = append(text, s)
			}
		}
	}
	db := e.geo.Load()
	var out []Place
	for _, t := range text {
		for _, w := range strings.FieldsFunc(t, func(r rune) bool { return r == ' ' || r == ',' || r == ';' }) {
			cc := ""
			if p, err := netip.ParsePrefix(w); err == nil {
				cc = db.Range(p)
			} else {
				cc = db.Lookup(w)
			}
			if n := place(cc); n != "" && len(out) < 5 && !slices.ContainsFunc(out, func(p Place) bool { return p.Address == w }) {
				out = append(out, Place{w, n})
			}
		}
	}
	return out
}

// byCountry adds up clients. Busy hours keep only the most active clients by
// address; the others were counted by country when the hour was closed.
func (e *Engine) byCountry(m *maps) []Row {
	db := e.geo.Load()
	if db == nil {
		return []Row{}
	}
	by := map[string]*Row{}
	of := func(cc string) *Row {
		r := by[cc]
		if r == nil {
			r = &Row{Name: geo.CountryName(cc), Country: cc}
			by[cc] = r
		}
		return r
	}
	for cc, n := range m.rest {
		of(cc).Req += n
	}
	for ip, s := range m.ips {
		r := of(db.Lookup(ip))
		r.Req += s.Req
		r.E4 += s.E4
		r.E5 += s.E5
		r.Bytes += s.Bytes
		r.Attack += s.Attacks()
		r.Visitors++
	}
	out := make([]Row, 0, len(by))
	for _, r := range by {
		out = append(out, *r)
	}
	slices.SortFunc(out, func(a, b Row) int { return cmp.Or(cmp.Compare(b.Req, a.Req), strings.Compare(a.Name, b.Name)) })
	return out
}

// mainCountry says where a burst of requests came from, if one country
// stands out.
func (e *Engine) mainCountry(m *maps) string {
	var all uint32
	rows := e.byCountry(m)
	for _, r := range rows {
		all += r.Req
	}
	for _, r := range rows {
		if r.Country != geo.Unknown && r.Req*5 >= all*2 && all >= 20 {
			return pct(r.Req, all) + " of requests came from " + r.Name
		}
	}
	return ""
}

const (
	staleMonths = 3
	oldMonths   = 12
)

// countryAdvice is a reminder to bring a newer file. The month is in the ID,
// so dismissing it only lasts until the next data also gets old.
func (e *Engine) countryAdvice() (Advice, bool) {
	c := e.countryInfo()
	if e.geoFixed || c.Age < staleMonths {
		return Advice{}, false
	}
	a := Advice{ID: "countries-" + strings.ReplaceAll(strings.ToLower(c.Month), " ", "-"), Area: "monitor", Priority: "low", Title: "Update the country database", Snippets: []Snippet{}, Sources: []string{},
		Why: "the data is from " + c.Month + ", " + count(uint32(c.Age), "month") + " ago. Address ranges change hands, so more and more countries will be wrong.",
		How: "Download a newer file on any computer and add it under Settings, Countries. The monitor never downloads anything itself."}
	if c.Age >= oldMonths {
		a.Priority = "medium"
	}
	return a, true
}

// CountryOf names the country of an address, or returns "".
func (e *Engine) CountryOf(ip string) string { return place(e.country(ip)) }
