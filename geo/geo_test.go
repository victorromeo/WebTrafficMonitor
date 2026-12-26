package geo

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t testing.TB) *DB {
	d, err := Bundled()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestBundled(t *testing.T) {
	d := load(t)
	if err := d.Check(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: %d countries, %d IPv4 and %d IPv6 ranges", d.Month(), d.Countries, len(d.v4), len(d.v6))
	for ip, want := range map[string]string{
		"1.1.1.1": "AU", "139.130.4.5": "AU", "193.0.6.139": "NL", "202.12.29.175": "AU", "133.11.0.1": "JP", "200.160.2.3": "BR", "2001:67c:2e8:22::c100:68b": "NL", "2001:dc0:2001:11::211": "AU", "::ffff:193.0.6.139": "NL",
		"10.1.2.3": Private, "127.0.0.1": Private, "::1": Private, "fd00::1": Private, "240.0.0.1": Unknown, "203.0.113.9": Unknown, "not an address": Unknown, "": Unknown} {
		if got := d.Lookup(ip); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
}

func TestCSV(t *testing.T) {
	in := "2.0.0.0,2.0.0.255,FR\n1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.1.255,AU\n2001:db8::,2001:db8::ffff,NZ\n255.255.255.0,255.255.255.255,US\n"
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write([]byte(in))
	w.Close()
	for _, r := range []io.Reader{strings.NewReader(in), &z} {
		d, err := Read(r, "dbip-country-lite-2026-12.csv", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for ip, want := range map[string]string{"1.0.0.0": "AU", "1.0.1.255": "AU", "1.0.2.0": "", "0.9.9.9": "", "2.0.0.7": "FR", "255.255.255.255": "US", "2001:db8::1": "NZ", "2001:db8::1:0": ""} {
			if got := d.Lookup(ip); got != want {
				t.Errorf("%s: %q, want %q", ip, got, want)
			}
		}
		if d.Month() != "December 2026" {
			t.Error(d.Month())
		}
		if d.Check() == nil {
			t.Error("a tiny file passed as complete")
		}
	}
}

func TestRejects(t *testing.T) {
	raw, _ := gzip.NewReader(bytes.NewReader(bundled))
	b, _ := io.ReadAll(raw)
	for name, in := range map[string][]byte{"empty": nil, "text": []byte("hello\nworld\n"), "web page": []byte("<html><body>Not found</body></html>"), "cut off": bundled[:len(bundled)/2], "headless": b[len(b)-3000:]} {
		if d, err := Read(bytes.NewReader(in), name, time.Now()); err == nil && d.Check() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestInstall(t *testing.T) {
	dir := t.TempDir()
	if d, err := Load(dir); err != nil || d.Name != "built in" {
		t.Fatal(d, err)
	}
	full := func(cc string) *bytes.Buffer { // every /16 in turn, so it passes as complete
		var b bytes.Buffer
		codes := make([]string, 0, len(names))
		for c := range names {
			codes = append(codes, c)
		}
		for i := range 60_000 {
			c := codes[i%len(codes)]
			if i == 0 {
				c = cc
			}
			fmt.Fprintf(&b, "%d.%d.%d.0,%d.%d.%d.255,%s\n", 1+i>>16, i>>8&255, i&255, 1+i>>16, i>>8&255, i&255, c)
		}
		return &b
	}
	if _, err := Install(dir, full("AU"), "dbip-country-lite-2020-01.csv", time.Now()); err == nil {
		t.Error("older data from the same provider was accepted")
	}
	if _, err := Install(dir, full("NZ"), "dbip-country-lite-2031-02.csv", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(dir, strings.NewReader("junk"), "dbip-country-lite-2031-03.csv", time.Now()); err == nil {
		t.Error("junk was accepted")
	}
	d, err := Load(dir)
	if err != nil || d.Lookup("1.0.0.9") != "NZ" || d.Month() != "February 2031" || d.Provider != "dbip" {
		t.Fatal(d.Name, d.Month(), d.Provider, err)
	}
	if l, _ := os.ReadDir(dir); len(l) != 1 {
		t.Error("temporary files were left behind")
	}
	os.WriteFile(filepath.Join(dir, StoredName), []byte("damaged"), 0o600)
	if d, err := Load(dir); err == nil || d == nil || d.Name != "built in" {
		t.Error("a damaged file must fall back to the built-in data and say so")
	}
}

func TestRangeAndFind(t *testing.T) {
	d, _ := Read(strings.NewReader("1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.1.255,NZ\n2001:db8::,2001:db8:0:ffff:ffff:ffff:ffff:ffff,FR\n"), "x.csv", time.Now())
	for p, want := range map[string]string{"1.0.0.0/24": "AU", "1.0.0.128/25": "AU", "1.0.0.0/16": "", "9.0.0.0/8": "", "2001:db8::/48": "FR", "2001:db8::/32": ""} {
		if got := d.Range(netip.MustParsePrefix(p)); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	for in, want := range map[string]string{"au": "AU", " New Zealand ": "NZ", "unknown": Unknown, "private network": Private} {
		if got, ok := Find(in); !ok || got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
	if _, ok := Find("Atlantis"); ok {
		t.Error("found Atlantis")
	}
}

func FuzzMMDB(f *testing.F) {
	raw, _ := gzip.NewReader(bytes.NewReader(bundled))
	b, _ := io.ReadAll(raw)
	f.Add(b[len(b)-600:])
	f.Add([]byte("\x00\x00\x01\x00\x00\x02" + strings.Repeat("\x00", 16) + "\xab\xcd\xefMaxMind.com\xe3Jnode_count\xa1\x01Krecord_size\xa1\x18Jip_version\xa1\x04"))
	f.Fuzz(func(t *testing.T, b []byte) { Read(bytes.NewReader(b), "x", time.Time{}) })
}

func BenchmarkLookup(b *testing.B) {
	d := load(b)
	for b.Loop() {
		d.Lookup("139.130.4.5")
	}
}

func BenchmarkLoad(b *testing.B) {
	for b.Loop() {
		Read(bytes.NewReader(bundled), "", time.Time{})
	}
}
