package engine

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"webtrafficmonitor/parse"
)

// Shapes learns the normal structure of query strings, page by page: which
// parameters a page takes and what their values look like. Requests that do
// not fit are marked, with the reason. Nothing here needs a list of known
// attacks.
type Shapes struct {
	Pages map[string]*PageShape
	Names map[string]int // on how many pages a parameter is known
	Seen  int64
	told  func(at int64, page, detail, severity string)
}

// PageShape is what one page's queries normally look like.
type PageShape struct {
	N       int      // requests with a query
	Clients []uint32 // hashes of the first few different clients
	Params  map[string]*ParamShape
}

// ParamShape describes one parameter.
type ParamShape struct {
	N       int
	Clients []uint32
	Known   bool
	Class   valueClass // the widest class that is normal here
	MaxLen  int
	Wider   Drift // who sends wider values than normal
	New     bool  // seen only since the page's shape was known
	Early   Drift // and who uses it
	Odd     int   // values refused as not fitting
}

type valueClass uint8

const (
	clEmpty  valueClass = iota
	clNumber            // digits, sign, decimal point
	clWord              // letters, digits, - _ . ,  : / @ and similar
	clText              // anything a person might type
	clCode              // quotes, brackets, semicolons and other syntax
)

var classNames = [...]string{"empty", "a number", "a simple word", "plain text", "text with symbols"}

const (
	maxPages      = 4000
	maxParams     = 80
	readyQueries  = 200 // before a page's shape is trusted
	readyClients  = 8
	readyValues   = 50 // before a parameter's values are trusted
	adoptNets     = 5  // this many different networks can make something normal
	clientsTraced = 10
)

func classOf(v string) valueClass {
	if v == "" {
		return clEmpty
	}
	c := clNumber
	for i, r := range v {
		switch {
		case r >= '0' && r <= '9' || r == '.' || i == 0 && r == '-':
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || strings.ContainsRune("-_.,:/@~+", r):
			c = max(c, clWord)
		case r == ' ' || r == '&' || r == '!' || r == '?' || r == '#' || r == '%' || r > 127 && r != utf8.RuneError:
			c = max(c, clText)
		default:
			return clCode
		}
	}
	return c
}

func note(set []uint32, h uint32, lim int) []uint32 {
	if len(set) >= lim || slices.Contains(set, h) {
		return set
	}
	return append(set, h)
}

// pageKey folds numeric path segments, so /item/12 and /item/99 share a shape.
func pageKey(p string) string {
	if !strings.ContainsAny(p, "0123456789") {
		return clip(p, 200)
	}
	seg := strings.Split(clip(p, 200), "/")
	for i, s := range seg {
		if s != "" && strings.Trim(s, "0123456789") == "" || len(s) >= 16 && strings.Trim(strings.ToLower(s), "0123456789abcdef-") == "" {
			seg[i] = "#"
		}
	}
	return strings.Join(seg, "/")
}

func quoteName(s string) string { return fmt.Sprintf("%q", clip(s, 40)) }

// check judges a request against what is known, then learns from it.
// It returns why the query is unusual, or "".
func (sh *Shapes) check(r *parse.Record) string {
	if r.Query == "" {
		return ""
	}
	if sh.Pages == nil {
		sh.Pages, sh.Names = map[string]*PageShape{}, map[string]int{}
	}
	sh.Seen++
	why := ""
	say := func(f string, a ...any) {
		if why == "" {
			why = fmt.Sprintf(f, a...)
		}
	}
	type pair struct{ k, v string }
	raw := strings.Split(r.Query, "&")
	if len(raw) > 100 {
		say("has %d parameters", len(raw))
		raw = raw[:100]
	}
	pairs := make([]pair, 0, len(raw))
	broken := false
	for _, p := range raw {
		if p == "" {
			continue
		}
		k, v, _ := strings.Cut(p, "=")
		dk, e1 := url.QueryUnescape(k)
		dv, e2 := url.QueryUnescape(v)
		if e1 != nil || e2 != nil {
			broken = true
			dk, dv = k, v
		}
		if strings.ContainsFunc(dk+dv, func(c rune) bool { return c < 32 && c != '\t' && c != '\n' && c != '\r' }) {
			say("contains control characters")
		}
		pairs = append(pairs, pair{dk, dv})
	}

	key := pageKey(r.Path)
	pg := sh.Pages[key]
	client := uint32(hash64(r.IP))
	// Only successful, harmless requests teach what is normal.
	teach := r.Status < 400 && r.Threat&parse.Attack == 0
	if pg == nil {
		if !teach {
			return why
		}
		if len(sh.Pages) >= maxPages {
			sh.trim()
		}
		pg = &PageShape{Params: map[string]*ParamShape{}}
		sh.Pages[strings.Clone(key)] = pg
	}
	ready := pg.N >= readyQueries && len(pg.Clients) >= readyClients
	if ready && broken {
		say("has broken %% encoding")
	}
	count := map[string]int{}
	for _, p := range pairs {
		count[p.k]++
	}
	for _, p := range pairs {
		k, v := p.k, p.v
		ps := pg.Params[k]
		if ready && (ps == nil || !ps.Known) && sh.Names[k] < 5 {
			say("parameter %s is not normally used here", quoteName(k))
		}
		if ready && ps != nil && ps.Known && count[k] > 1 && !strings.HasSuffix(k, "]") && ps.N > readyValues && ps.N < pg.N*11/10 && count[k] > 5 {
			say("parameter %s is repeated %d times", quoteName(k), count[k])
		}
		c := classOf(v)
		size := len(v)
		if n, ok := parse.Hidden(v); ok {
			if c, size = clEmpty, 0; n > 0 { // a long random value: only its text is unknown
				c, size = clWord, n
			}
		}
		odd := false
		if ps != nil && ps.Known && ps.N >= readyValues {
			if c > ps.Class && ps.Class > clEmpty {
				odd = true
				say("parameter %s is normally %s", quoteName(k), classNames[ps.Class])
			} else if size > 100 && size > 4*ps.MaxLen {
				odd = true
				say("parameter %s has %d characters, normally up to %d", quoteName(k), size, ps.MaxLen)
			}
		}
		if odd && ps.Odd < 1<<30 {
			ps.Odd++
		}
		if !teach {
			continue
		}
		if ps == nil {
			if len(pg.Params) >= maxParams || len(k) > 60 {
				continue
			}
			ps = &ParamShape{New: ready}
			pg.Params[strings.Clone(k)] = ps
		}
		if odd {
			// One network cannot change what is normal, several can in time.
			if ps.Wider.add(r.IP, r.Time, adoptNets, habitTime) {
				sh.tell(r.Time, key, fmt.Sprintf("Parameter %s on %s was normally %s of up to %d characters. Other values from %d networks, over more than a day, now count as normal too.", quoteName(k), key, classNames[ps.Class], ps.MaxLen, adoptNets))
				ps.Class, ps.MaxLen, ps.Wider = max(ps.Class, c), max(ps.MaxLen, size), Drift{}
			}
			continue
		}
		ps.N++
		ps.Clients = note(ps.Clients, client, clientsTraced)
		ps.Class, ps.MaxLen = max(ps.Class, c), max(ps.MaxLen, size)
		if !ps.Known && ps.New {
			if ps.Early.add(r.IP, r.Time, adoptNets, habitTime) {
				ps.Known, ps.Early = true, Drift{}
				sh.Names[k]++
				sh.tell(r.Time, key, fmt.Sprintf("Parameter %s was not used on %s before. Visitors from %d networks sent it over more than a day, so it now counts as normal.", quoteName(k), key, adoptNets))
			}
		} else if !ps.Known && ps.N >= 3 && len(ps.Clients) >= 2 {
			ps.Known = true
			sh.Names[k]++
		}
	}
	if teach {
		pg.N++
		pg.Clients = note(pg.Clients, client, clientsTraced)
	}
	return why
}

func (sh *Shapes) tell(at int64, page, detail string) {
	if sh.told != nil {
		sh.told(at, page, detail, "info")
	}
}

// trim forgets the least used pages.
func (sh *Shapes) trim() {
	keys := make([]string, 0, len(sh.Pages))
	for k := range sh.Pages {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Compare(sh.Pages[a].N, sh.Pages[b].N) })
	for _, k := range keys[:len(keys)/4] {
		for n, p := range sh.Pages[k].Params {
			if p.Known {
				if sh.Names[n]--; sh.Names[n] <= 0 {
					delete(sh.Names, n)
				}
			}
		}
		delete(sh.Pages, k)
	}
}

type numericParam struct {
	path, name string
	odd, n     int
}

// numbersUnderAttack lists parameters that are always numbers for real
// visitors but have been sent something else.
func (sh *Shapes) numbersUnderAttack() []numericParam {
	var out []numericParam
	for path, pg := range sh.Pages {
		if pg.N < readyQueries || strings.Contains(path, "#") || !safePath.MatchString(path) {
			continue
		}
		for k, p := range pg.Params {
			if p.Known && p.Class == clNumber && p.N >= readyQueries && p.Odd >= 3 && safeName.MatchString(k) {
				out = append(out, numericParam{path, k, p.Odd, p.N})
			}
		}
	}
	slices.SortFunc(out, func(a, b numericParam) int {
		return cmp.Or(cmp.Compare(b.odd, a.odd), strings.Compare(a.path+a.name, b.path+b.name))
	})
	return out
}
