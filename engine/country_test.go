package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"webtrafficmonitor/geo"
	"webtrafficmonitor/parse"
)

func use(t *testing.T, e *Engine, csv string) {
	d, err := geo.Read(strings.NewReader(csv), "test.csv", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e.UseCountries(d)
}

// A new database must also correct what was stored before it arrived.
func TestCountriesApplyToHistory(t *testing.T) {
	var b strings.Builder
	t0 := time.Now().Add(-3 * time.Hour)
	for i := range 300 {
		ip := fmt.Sprintf("240.1.0.%d", i%30)
		if i%3 == 0 {
			ip = fmt.Sprintf("241.1.0.%d", i%30)
		}
		b.WriteString(logLine(t0.Add(time.Duration(i)*20*time.Second), ip, "-", "GET", "/a", 200))
	}
	e := imported(t, b.String())
	sum := func() []Row { f, to, _ := e.DataRange(""); return e.Summarise("", f, to+60_000).Countries }
	if r := sum(); len(r) != 1 || r[0].Name != "Unknown" {
		t.Fatalf("%+v", r)
	}
	use(t, e, "240.0.0.0,240.255.255.255,AU\n241.0.0.0,241.255.255.255,NZ\n")
	if r := sum(); len(r) != 2 || r[0].Name != "Australia" || r[0].Req != 200 || r[1].Req != 100 || r[1].Visitors != 10 {
		t.Fatalf("%+v", r)
	}
	for in, want := range map[string]int64{"NZ": 100, "australia": 200, "unknown": 0} {
		f, err := e.Search(Filter{Country: in, To: time.Now().UnixMilli()})
		if err != nil || f.Matched != want {
			t.Errorf("%s: %d, want %d (%v)", in, f.Matched, want, err)
		}
	}
	if _, err := e.Search(Filter{Country: "Atlantis", To: time.Now().UnixMilli()}); err == nil {
		t.Error("an unknown name must be refused, not match nothing")
	}
}

func TestAccountFromNewCountry(t *testing.T) {
	e := open(t, t.TempDir(), nil)
	defer e.Close()
	use(t, e, "240.0.0.0,240.255.255.255,AU\n241.0.0.0,241.255.255.255,BR\n")
	p := t.TempDir() + "/a.log"
	var b strings.Builder
	t0 := time.Now().Add(-2 * time.Hour)
	for i := range 60 {
		b.WriteString(logLine(t0.Add(time.Duration(i)*time.Minute), "240.1.0.1", "maria", "GET", "/admin", 200))
	}
	b.WriteString(strings.Replace(logLine(t0.Add(61*time.Minute), "241.1.0.1", "maria", "GET", "/admin", 200), ua, "curl/8", 1))
	os.WriteFile(p, []byte(b.String()), 0o600)
	s, err := e.AddSource("A", []string{p}, parse.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_ = s
	for range 100 {
		if a := alerts(e); len(a) > 0 && strings.Contains(a[0].Detail, "from Brazil for the first time (before: Australia)") {
			if len(a[0].Places) != 1 || a[0].Places[0].Country != "Brazil" {
				t.Errorf("%+v", a[0].Places)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%+v", alerts(e))
}

// "wtm countries" writes the file while the monitor runs.
func TestCountryFileIsPickedUp(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir, nil)
	defer e.Close()
	if i := e.State().Geo; !i.BuiltIn || i.Credit == "" || i.Link == "" {
		t.Fatalf("%+v", i)
	}
	if e.CountryOf("139.130.4.5") != "Australia" || e.CountryOf("10.0.0.1") != "Private network" {
		t.Error("built-in data is not in use")
	}
	os.WriteFile(filepath.Join(dir, geo.StoredName), []byte("damaged"), 0o600)
	e.reloadCountries()
	if e.CountryOf("139.130.4.5") != "Australia" {
		t.Error("a damaged file must not take the countries away")
	}
	if err := e.BuiltInCountries(); err != nil {
		t.Fatal(err)
	}
}
