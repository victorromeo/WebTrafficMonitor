package engine

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"webtrafficmonitor/parse"
)

// Reading page by page has to give the same list as reading all at once,
// although many requests share a second and new ones keep arriving.
func TestPages(t *testing.T) {
	e := open(t, t.TempDir(), nil)
	defer e.Close()
	late := map[string]bool{}
	t0, n := time.Now().Add(-5*time.Hour).Truncate(time.Hour), 0
	send := func(name string, at time.Time, count, perSecond int) {
		t.Helper()
		var s *Source
		for _, x := range e.sources {
			if x.Name == name {
				s = x
			}
		}
		if s == nil {
			var err error
			if s, err = e.AddSource(name, nil, parse.Options{}); err != nil {
				t.Fatal(err)
			}
		}
		var b strings.Builder
		for i := range count {
			n++
			st := 200
			if n%3 == 0 {
				st = 404
			}
			b.WriteString(logLine(at.Add(time.Duration(i/perSecond)*time.Second), "240.0.0.1", "-", "GET", fmt.Sprintf("/p/%d", n), st))
		}
		if _, err := e.Import(context.Background(), s, []string{fmt.Sprint(n)}, func(string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(b.String())), nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	send("A", t0, 9000, 1)
	send("B", t0.Add(20*time.Minute), 5000, 40)
	add := func(l []string, f Found) []string {
		for _, r := range f.Requests {
			if !late[r.URI] {
				l = append(l, r.URI)
			}
		}
		return l
	}
	end := t0.Add(4 * time.Hour).UnixMilli()
	for _, f := range []Filter{{To: end}, {To: end, Status: "404"}, {To: end, Path: "/p/77"}, {To: end, Path: "/none"}, {To: end, Level: "ok", From: t0.Add(time.Hour).UnixMilli()}} {
		f.Limit = 100_000
		full, err := e.Search(f)
		if err != nil || full.Next != "" || full.Partial || int(full.Matched) != len(full.Requests) {
			t.Fatal(err, full.Next, full.Partial, full.Matched, len(full.Requests))
		}
		want := add(nil, full)
		for _, f.Limit = range []int{97, 4500} {
			var got []string
			f.After = ""
			for page := 0; ; page++ {
				p, err := e.Search(f)
				if err != nil || page > 300 {
					t.Fatal(err, page)
				}
				if page == 0 && !p.Partial && (p.Matched < full.Matched || p.Matched > full.Matched+int64(len(late))) {
					t.Errorf("counted %d, want %d", p.Matched, full.Matched)
				}
				got = add(got, p)
				if f.After = p.Next; p.Next == "" {
					break
				}
				if page == 2 { // newer, and as old as what was just shown
					for i := range 12 {
						late[fmt.Sprintf("/p/%d", n+1+i)] = true
					}
					send("A", time.Now().Add(-time.Minute), 10, 1)
					send("A", time.UnixMilli(p.Requests[len(p.Requests)-1].T), 1, 1)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%+v: %d requests in pages, want %d", f, len(got), len(want))
			}
		}
	}
	for _, bad := range []string{"x", "1_2", "a_1_s", "1_b_s"} {
		if _, err := e.Search(Filter{To: end, After: bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func BenchmarkPage(b *testing.B) {
	e, err := Open(b.TempDir(), nil, func(string) {})
	if err != nil {
		b.Fatal(err)
	}
	defer e.Close()
	s, _ := e.AddSource("A", nil, parse.Options{})
	t0 := time.Now().Add(-3 * time.Hour).Truncate(time.Hour)
	var l strings.Builder
	for i := range 360_000 { // one hour at 100 a second
		l.WriteString(logLine(t0.Add(time.Duration(i/100)*time.Second), fmt.Sprintf("240.0.%d.%d", i%250, i%200), "-", "GET", fmt.Sprintf("/p/%d", i%500), 200))
	}
	if _, err := e.Import(context.Background(), s, []string{"x"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(l.String())), nil }); err != nil {
		b.Fatal(err)
	}
	f := Filter{To: time.Now().UnixMilli(), Limit: 200}
	b.Run("first", func(b *testing.B) {
		for b.Loop() {
			e.Search(f)
		}
	})
	p, _ := e.Search(f)
	f.After = p.Next
	b.Run("next", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if p, err := e.Search(f); err != nil || len(p.Requests) != 200 {
				b.Fatal(err)
			}
		}
	})
}
