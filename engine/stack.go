package engine

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"webtrafficmonitor/parse"
)

// Stack learns which technologies a site is built with, from the pages it
// serves. A request for another one, such as a .php page on an ASP.NET site,
// comes from someone who does not know the site.
type Stack struct {
	N       int64
	Clients []uint32
	Home    []int64 // recent sizes of the front page
	Techs   map[string]*TechUse
	Files   map[string]*FileUse
	Sized   bool // some answer had a size, so the log records them
	same    sameSizes
	told    func(at int64, page, detail, severity string)
}

// sameSizes finds the page a site sends for addresses that do not exist, if
// it answers those with success: answers of one size to requests for files
// that have nothing in common.
type sameSizes map[int64][]uint32

const (
	catchAllPages = 3  // different files with one size before it counts
	unsizedPages  = 10 // different files served, when nobody knows their size
)

// enough is how many different files say that a size means nothing.
func enough(size int64) int {
	if size == sizeNone {
		return unsizedPages
	}
	return catchAllPages
}

func (m sameSizes) note(size int64, path string) {
	if l := m[size]; len(l) < enough(size) {
		if len(m) >= 500 {
			clear(m)
		}
		m[size] = note(l, uint32(hash64(parse.PageName(path))), enough(size))
	}
}

func (m sameSizes) has(size int64) bool { return len(m[size]) >= enough(size) }

func (m sameSizes) any() bool {
	for n, l := range m {
		if n > 0 && len(l) >= catchAllPages {
			return true
		}
	}
	return false
}

// TechUse is what happened to requests for one technology.
type TechUse struct {
	Served  int64
	Clients []uint32
	Last    int64 // when it was last served, ms
	Foreign int64 // requests while the site did not use it
}

// FileUse counts who is served a file that is on the sensitive list.
type FileUse struct {
	Drift
	Told bool
}

const (
	stackReady   = 500 // requests before a site's technology is judged
	stackPeople  = 20  // and different clients
	techClients  = 5
	techRequests = 10
	techForget   = 30 * 24 * hourMS // a technology not served this long has been replaced
	fileNets     = 25
)

func (u *TechUse) used(now int64) bool {
	return u != nil && len(u.Clients) >= techClients && u.Served >= techRequests && now-u.Last < techForget
}

// fallback says whether an answer is just the front page. Sites that are one
// application in the browser send it for every address, .php included.
func (st *Stack) fallback(r *parse.Record) bool {
	return r.Bytes > 0 && slices.Contains(st.Home, r.Bytes)
}

// landed says whether an attack that needs no second try was answered with
// success, by something other than the page the site sends for everything.
func (st *Stack) landed(r *parse.Record) bool {
	what := r.Threat & (parse.RCE | parse.SQLi | parse.Traversal)
	if what == parse.SQLi && r.Weak || what == 0 || r.Status < 200 || r.Status > 299 {
		return false
	}
	if r.Status != 200 {
		return true
	}
	if r.Path == "/" { // the usual front page: nothing came of it, as far as one can see
		return what&parse.RCE != 0 || r.Threat&parse.Unsized != 0 || !st.fallback(r)
	}
	n := r.Bytes
	if r.Threat&parse.Unsized != 0 {
		n = sizeNone
	}
	st.sizes().note(n, r.Path)
	return !st.fallback(r) && !st.same.has(n)
}

// half says whether a command injection got an answer after which it can
// still have run: a page that broke, or one that sent the visitor on.
func (st *Stack) half(r *parse.Record) bool {
	if r.Threat&parse.RCE == 0 {
		return false
	}
	switch r.Status {
	case 500, 502, 504:
		return true
	case 302, 303, 307:
		// Some sites send every address to their sign-in page.
		n := -1000 - int64(r.Status)
		st.sizes().note(n, r.Path)
		return !st.same.has(n)
	}
	return false
}

func (st *Stack) sizes() sameSizes {
	if st.same == nil {
		st.same = sameSizes{}
	}
	return st.same
}

// named says whether the user listed a technology, or a product built on it.
func named(known []string, key string) bool {
	return slices.ContainsFunc(known, func(k string) bool {
		return k == key || slices.ContainsFunc(parse.Techs, func(t parse.Tech) bool { return t.Key == k && t.Base == key })
	})
}

// askedNames is what a request asked for. Records read back from storage do
// not have it any more, so it is worked out from the path.
func askedNames(r *parse.Record) string {
	if r.Asked != "" {
		return r.Asked
	}
	if k := parse.TechsOf(r.Path); len(k) > 0 {
		return parse.TechName(k[0])
	}
	return ""
}

func isIndex(p string) bool {
	p = strings.ToLower(p[strings.LastIndexByte(p, '/')+1:])
	return strings.HasPrefix(p, "index.") || strings.HasPrefix(p, "default.")
}

// check returns the technologies a request asks for that this site does not
// use, as in "PHP, WordPress", or "". known are the ones the user named.
func (st *Stack) check(r *parse.Record, known []string) string {
	if st.Techs == nil {
		st.Techs, st.Files = map[string]*TechUse{}, map[string]*FileUse{}
	}
	client := uint32(hash64(r.IP))
	st.N++
	st.Clients = note(st.Clients, client, stackPeople)
	served := r.Status >= 200 && r.Status < 300 || r.Status == 304
	if r.Path == "/" && r.Query == "" && r.Status == 200 && r.Method == "GET" && r.Bytes > 0 && !slices.Contains(st.Home, r.Bytes) {
		if len(st.Home) >= 8 {
			st.Home = st.Home[1:]
		}
		st.Home = append(st.Home, r.Bytes)
	}
	keys := parse.TechsOf(r.Path)
	if len(keys) == 0 {
		return ""
	}
	// Redirects say nothing: many sites send every address to HTTPS or to a
	// new home, whether it exists or not.
	if r.Status >= 300 && r.Status < 400 && !served {
		return ""
	}
	hostile := r.Threat&(parse.Attack&^parse.Probe) != 0
	fall := served && st.fallback(r)
	var out []string
	for _, k := range keys {
		u := st.Techs[k]
		if u == nil {
			u = &TechUse{}
			st.Techs[k] = u
		}
		if served && !fall && !hostile {
			u.Served++
			was := u.used(r.Time)
			u.Last = max(u.Last, r.Time)
			u.Clients = note(u.Clients, crowd(r.IP), techClients)
			if !was && u.Foreign > 0 && u.used(r.Time) && !named(known, k) && st.told != nil {
				st.told(r.Time, "", fmt.Sprintf("Pages made with %s are now part of this site: %d networks were served them. Earlier requests for them were marked as not fitting.", parse.TechName(k), techClients), "warning")
			}
		}
		if named(known, k) || u.used(r.Time) || fall && isIndex(r.Path) {
			continue
		}
		if st.N < stackReady || len(st.Clients) < stackPeople {
			continue
		}
		u.Foreign++
		out = append(out, parse.TechName(k))
	}
	// PHP goes without saying once WordPress has been named.
	if len(out) == 2 && len(keys) == 2 {
		out = out[:1]
	}
	return strings.Join(out, ", ")
}

// habitual says whether a path on the sensitive list is an ordinary part of
// this site, because many visitors are served it: a real Jenkins, or the
// settings file a Blazor application loads. Real secrets never qualify.
func (st *Stack) habitual(r *parse.Record) bool {
	if secretFile(r.Path) && !strings.Contains(strings.ToLower(r.Path), "/appsettings.") {
		return false
	}
	k := pageKey(r.Path)
	f := st.Files[k]
	if f != nil && f.Told {
		return true
	}
	if r.Status >= 200 && r.Status < 300 && r.Threat&(parse.Attack&^parse.Probe) == 0 && !st.fallback(r) {
		if f == nil {
			if st.Files == nil {
				st.Files = map[string]*FileUse{}
			}
			if len(st.Files) >= 300 {
				clear(st.Files)
			}
			f = &FileUse{}
			st.Files[strings.Clone(k)] = f
		}
		if f.add(r.IP, r.Time, fileNets, adminTime) {
			f.Told = true
			if st.told != nil {
				st.told(r.Time, k, fmt.Sprintf("%s is on the list of sensitive pages, but visitors from %d networks were served it over three days. Requests for it no longer count as probing.", k, fileNets), "warning")
			}
		}
	}
	return false
}

// uses lists the technologies the site was seen to use, products first.
func (st *Stack) uses(now int64) []string {
	out := []string{}
	for _, t := range parse.Techs {
		if st.Techs[t.Key].used(now) {
			out = append(out, t.Name)
		}
	}
	return out
}

type techAsk struct {
	key string
	n   int64
}

// asked lists technologies that were requested but are not used, most first.
func (st *Stack) asked(now int64, known []string) []techAsk {
	var out []techAsk
	for k, u := range st.Techs {
		if u.Foreign > 0 && !u.used(now) && !named(known, k) {
			out = append(out, techAsk{k, u.Foreign})
		}
	}
	slices.SortFunc(out, func(a, b techAsk) int { return cmp.Or(cmp.Compare(b.n, a.n), strings.Compare(a.key, b.key)) })
	return out
}
