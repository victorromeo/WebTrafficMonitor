package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The whitelist and the blacklist decide what the monitor stays silent
// about, so every change to them goes into the hash chain, like changes to
// configuration files. A change that did not come through the monitor is
// reported as critical.

// Paths under which the lists appear in the history.
const (
	whitePath = "whitelist"
	blackPath = "blacklist"
	filePath  = ListFolder + "/"
)

type ipSpan struct{ lo, hi netip.Addr }

func (s ipSpan) has(a netip.Addr) bool { return !a.Less(s.lo) && !s.hi.Less(a) }

// trustSet answers whether an address is whitelisted. If both of the user's
// lists name it, the narrower entry wins, and the blacklist wins a tie.
type trustSet struct {
	quick        *blackSet
	white, black []ipSpan
}

func spans(entries []string) (out []ipSpan) {
	for _, x := range entries {
		x, _, _ = strings.Cut(x, "#")
		if lo, hi, ok := parseSpan(strings.TrimSpace(x)); ok {
			out = append(out, ipSpan{lo, hi})
		}
	}
	return
}

func (s *Settings) trusted() *trustSet {
	return &trustSet{quick: manualSet(s.TrustedIPs), white: spans(s.TrustedIPs), black: spans(s.Blacklist)}
}

func (t *trustSet) empty() bool { return t == nil || len(t.white) == 0 }

func (t *trustSet) has(ip string) bool {
	if t.empty() || t.quick.find(ip) == "" {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return slices.ContainsFunc(t.white, func(w ipSpan) bool {
		return w.has(a) && !slices.ContainsFunc(t.black, func(b ipSpan) bool {
			return b.has(a) && !(b.has(w.lo) && b.has(w.hi) && w != b)
		})
	})
}

// covers says whether a whole range is whitelisted, without exceptions.
func (t *trustSet) covers(p netip.Prefix) bool {
	if t.empty() {
		return false
	}
	lo, hi := p.Masked().Addr().Unmap(), last(p.Masked()).Unmap()
	return slices.ContainsFunc(t.white, func(w ipSpan) bool { return w.has(lo) && w.has(hi) }) &&
		!slices.ContainsFunc(t.black, func(b ipSpan) bool { return !hi.Less(b.lo) && !b.hi.Less(lo) })
}

func less(a *uint32, n uint32) { *a -= min(*a, n) }

// without returns a minute as it would have been without the whitelisted
// clients. Response times cannot be split and stay as they are.
func (t *trustSet) without(m *Minute) *Minute {
	if m == nil || t.empty() {
		return m
	}
	var c *Minute
	for _, r := range m.ipRows() {
		if !t.has(r.K) {
			continue
		}
		if c == nil {
			x := *m
			c = &x
		}
		less(&c.Req, r.Req)
		less(&c.Uniq, 1)
		c.Bytes = max(c.Bytes-r.Bytes, 0)
		less(&c.Class[4], r.E4)
		less(&c.Class[5], r.E5)
		less(&c.Login, r.Login)
		less(&c.NonGet, r.NonGet)
		less(&c.Attack, min(r.Attacks(), r.Req))
		less(&c.Odd, r.Threat[oddQuery])
		less(&c.Alien, r.Threat[oddTech])
		less(&c.AlienOnly, r.Threat[oddTech])
		if r.Bot {
			less(&c.Bots, r.Req)
		}
	}
	if c == nil {
		return m
	}
	return c
}

// quietNets is what whitelisted clients add to each address range.
func (t *trustSet) quietNets(m *Minute) map[string]*NetStat {
	if t.empty() {
		return nil
	}
	out := map[string]*NetStat{}
	for _, r := range m.ipRows() {
		k, at, ok := netOf(r.K)
		if !ok || !t.has(r.K) {
			continue
		}
		n := out[k]
		if n == nil {
			n = &NetStat{}
			out[k] = n
		}
		bad := r.E4 + r.Login
		for _, v := range r.Threat {
			bad += v
		}
		n.Seen[at/64] |= 1 << (at % 64)
		n.Req += r.Req
		n.Bad += min(bad, r.Req)
	}
	return out
}

func (n NetStat) minus(o *NetStat) NetStat {
	if o != nil {
		for i := range n.Seen {
			n.Seen[i] &^= o.Seen[i]
		}
		less(&n.Req, o.Req)
		less(&n.Bad, o.Bad)
	}
	return n
}

// ---- editing ----

func entryAddr(x string) string {
	x, _, _ = strings.Cut(x, "#")
	return strings.TrimSpace(x)
}

// cleanEntries normalises a list, or names the entry that is wrong.
func cleanEntries(list string, in []string) ([]string, error) {
	out := []string{}
	for _, x := range in {
		x = strings.TrimSpace(strings.Map(func(r rune) rune {
			if r < 32 || r == 127 {
				return ' '
			}
			return r
		}, x))
		if x == "" {
			continue
		}
		if _, _, ok := parseSpan(entryAddr(x)); !ok {
			return nil, fmt.Errorf("%s: %q is not an address or range", list, entryAddr(x))
		}
		out = append(out, x)
	}
	return out, nil
}

// Whitelist edits the servers whose requests are ignored.
func (e *Engine) Whitelist(entry string, on bool) error { return e.editList(true, entry, on) }

// Blacklist edits the addresses that always raise an alert. An entry is an
// address or range, optionally followed by # and a note.
func (e *Engine) Blacklist(entry string, on bool) error { return e.editList(false, entry, on) }

func (e *Engine) editList(white bool, entry string, on bool) error {
	addr, note := entryAddr(entry), ""
	if _, n, ok := strings.Cut(entry, "#"); ok {
		note = strings.TrimSpace(n)
	}
	lo, hi, ok := parseSpan(addr)
	if !ok {
		return fmt.Errorf("%q is not an address or range", addr)
	}
	s := e.Settings()
	list, other, name := &s.Blacklist, s.TrustedIPs, "whitelist"
	if white {
		list, other, name = &s.TrustedIPs, s.Blacklist, "blacklist"
	}
	same := func(x string) bool { a, b, _ := parseSpan(entryAddr(x)); return a == lo && b == hi }
	if on && slices.ContainsFunc(other, same) {
		return fmt.Errorf("%s is on your %s. Remove it there first", addr, name)
	}
	if on && white && tooWide(lo, hi) {
		return fmt.Errorf("%s is too large to ignore. A whitelist entry can be at most a /16, or a /32 for IPv6. Name the servers you mean", addr)
	}
	at := slices.IndexFunc(*list, same)
	*list = slices.DeleteFunc(slices.Clone(*list), same)
	if on {
		if note != "" {
			addr += " # " + clip(note, 200)
		}
		if at < 0 || at > len(*list) {
			at = len(*list)
		}
		*list = slices.Insert(*list, at, addr)
	} else if at < 0 {
		return fmt.Errorf("%s is not on the list", addr)
	}
	return e.SetSettings(s)
}

// tooWide says whether a range is larger than anyone's own servers need.
func tooWide(lo, hi netip.Addr) bool {
	bits := 16
	if lo.Is6() {
		bits = 32
	}
	p, err := lo.Prefix(bits)
	return err != nil || !p.Contains(hi)
}

// ---- the history ----

type listState struct {
	SHA  string `json:"sha256"`
	N    int64  `json:"entries"`
	Seq  int64  `json:"seq"`
	Time string `json:"time"`
}

func listHash(entries []string) string {
	l := slices.Clone(entries)
	slices.Sort(l)
	return sum256([]byte(strings.Join(l, "\n")))
}

func diffNote(was, now []string) string {
	say := func(verb string, a, b []string) string {
		var l []string
		for _, x := range a {
			if !slices.Contains(b, x) {
				l = append(l, x)
			}
		}
		if len(l) == 0 {
			return ""
		}
		more := ""
		if len(l) > 10 {
			more = fmt.Sprintf(" and %d more", len(l)-10)
			l = l[:10]
		}
		return verb + " " + strings.Join(l, ", ") + more
	}
	return strings.Trim(say("added", now, was)+"; "+say("removed", was, now), "; ")
}

// recorded is what the history last said about the user's own lists. The
// history only holds their hash; this copy lets a record name the entries.
type recorded struct {
	Seen         bool // whether this data folder has recorded lists before
	White, Black []string
	Set          settingsMap `json:",omitempty"` // the other settings
}

// noteLists adds a record for every list that differs from the history.
func (e *Engine) noteLists(outside bool) {
	c := &e.cfg
	c.scan.Lock()
	defer c.scan.Unlock()
	if c.lists == nil {
		return // still opening
	}
	e.mu.RLock()
	set, rec := e.set, e.recorded
	e.mu.RUnlock()
	var add []ConfigRecord
	own := func(path string, was, now []string) {
		sha, old := listHash(now), c.lists[path]
		if old.SHA == sha || old.SHA == "" && len(now) == 0 {
			return
		}
		r := ConfigRecord{Event: "list-changed", Path: path, SHA256: sha, Size: int64(len(now)), Was: old.SHA, Outside: outside}
		if old.SHA == "" && !rec.Seen {
			r.Event, r.Outside = "list", false // from before lists were recorded
		} else if old.SHA != "" && listHash(was) != old.SHA {
			r.Note = "the earlier entries are not known"
		} else {
			r.Note = diffNote(was, now)
		}
		add = append(add, r)
	}
	own(whitePath, rec.White, set.TrustedIPs)
	own(blackPath, rec.Black, set.Blacklist)
	here := map[string]bool{}
	if b := e.black.Load(); b != nil && b.lists != nil {
		for _, f := range b.lists.info {
			p := filePath + f.Name
			here[p] = true
			old := c.lists[p]
			if f.SHA256 == "" || f.SHA256 == old.SHA {
				continue
			}
			r := ConfigRecord{Event: "list-changed", Path: p, SHA256: f.SHA256, Size: int64(f.Entries), Was: old.SHA, Outside: outside}
			if old.SHA == "" {
				r.Note = "new file"
				if !rec.Seen {
					r.Event, r.Outside = "list", false
				}
			} else {
				r.Note = fmt.Sprintf("from %d to %d entries", old.N, f.Entries)
			}
			add = append(add, r)
		}
		for p, old := range c.lists {
			if strings.HasPrefix(p, filePath) && !here[p] {
				add = append(add, ConfigRecord{Event: "list-removed", Path: p, Was: old.SHA, Size: old.N, Outside: outside})
			}
		}
	}
	now := set.others()
	if r, ok := settingsRecord(rec.Set, now, c.lists[settingsPath], outside, len(c.rep.Breaks) > 0); ok {
		add = append(add, r)
	}
	slices.SortStableFunc(add, func(a, b ConfigRecord) int { return strings.Compare(a.Path, b.Path) })
	e.record(add)
	e.mu.Lock()
	e.recorded = recorded{true, set.TrustedIPs, set.Blacklist, now}
	e.mu.Unlock()
}

// record writes to the history and passes on the alerts. Call with c.scan
// held.
func (e *Engine) record(add []ConfigRecord) {
	if len(add) == 0 {
		return
	}
	c := &e.cfg
	set := e.Settings()
	c.mu.Lock()
	if c.stat != fileStamp(e.chainPath()) { // someone else wrote to it: check first
		if err := e.loadChain(); err != nil {
			c.mu.Unlock()
			e.Warn("the history of changes cannot be read: " + err.Error())
			return
		}
	}
	if err := e.extend(add); err != nil {
		e.Warn("the history of changes cannot be written: " + err.Error())
	}
	news := configAlerts(c.recs[c.told:], &set)
	c.told = len(c.recs)
	c.mu.Unlock()
	for i := range news {
		if e.notify != nil {
			e.notify(&news[i])
		}
	}
	e.publish()
}

// foreign finds list changes made directly in settings.json while the
// monitor runs. Call with e.saveMu held.
func (e *Engine) foreign() (add []ConfigRecord) {
	b, err := os.ReadFile(filepath.Join(e.dir, "settings.json"))
	if err != nil {
		return nil
	}
	set, disk := e.Settings(), DefaultSettings()
	ours := set.others()
	broken := json.Unmarshal(b, &disk) != nil || disk.Validate() != nil
	if broken {
		return []ConfigRecord{{Event: "settings-restored", Path: settingsPath, SHA256: ours.hash(), Was: sum256(b), Outside: true, Note: "the file could not be read"}}
	}
	if theirs := disk.others(); theirs.hash() != ours.hash() {
		add = append(add, ConfigRecord{Event: "settings-restored", Path: settingsPath, SHA256: ours.hash(), Was: theirs.hash(), Outside: true, Note: ours.diff(theirs)})
	}
	for _, x := range []struct {
		path       string
		disk, ours []string
	}{{whitePath, disk.TrustedIPs, set.TrustedIPs}, {blackPath, disk.Blacklist, set.Blacklist}} {
		if a, b := listHash(x.disk), listHash(x.ours); a != b {
			add = append(add, ConfigRecord{Event: "list-restored", Path: x.path, SHA256: b, Size: int64(len(x.ours)), Was: a, Outside: true, Note: clip(diffNote(x.ours, x.disk), 2000)})
		}
	}
	return add
}

// guardLists puts back lists that were edited in the file behind our back.
func (e *Engine) guardLists() {
	e.saveMu.Lock()
	add := e.foreign()
	if len(add) > 0 {
		if err := e.writeSettings(e.Settings()); err != nil {
			e.Warn("could not restore settings.json: " + err.Error())
			add = nil // try again next time rather than report it every time
		}
	}
	e.saveMu.Unlock()
	if len(add) > 0 {
		e.cfg.scan.Lock()
		e.record(add)
		e.cfg.scan.Unlock()
	}
}

func isList(r *ConfigRecord) bool { return strings.HasPrefix(r.Event, "list") }

// listAlert describes one change to a list.
func listAlert(r *ConfigRecord) (Alert, bool) {
	if a, ok := settingsAlert(r); ok {
		return a, true
	}
	if !isList(r) || r.Event == "list" {
		return Alert{}, false
	}
	file, isFile := strings.CutPrefix(r.Path, filePath)
	name := strings.ToUpper(r.Path[:1]) + r.Path[1:]
	if isFile {
		name = "Blacklist file " + file
	}
	a := Alert{Rules: []string{"lists"}, ID: r.Hash[:16], SourceName: "Whitelist and blacklist", Kind: "list", Metric: "lists", Severity: "info", Title: name + " changed", Start: r.at(), Last: r.at(), Peak: 1, Evidence: []string{},
		Advice: "If you made this change, there is nothing to do. The history under Lists keeps the hash of every version."}
	was := r.Was
	if was == "" {
		was = "nothing"
	}
	if r.Event == "list-removed" {
		a.Title, a.Detail = name+" removed", fmt.Sprintf("Its %d entries no longer apply.", r.Size)
	} else {
		a.Detail = fmt.Sprintf("It now has %s.", strings.Replace(count(uint32(r.Size), "entry"), "entrys", "entries", 1))
		a.Evidence = append(a.Evidence, fmt.Sprintf("SHA-256 went from %.12s to %.12s", was, r.SHA256))
	}
	if r.Note != "" {
		a.Evidence = append([]string{strings.ToUpper(r.Note[:1]) + r.Note[1:]}, a.Evidence...)
	}
	switch {
	case r.Event == "list-restored":
		a.Severity, a.Title = "critical", name+" was edited outside the monitor and put back"
		a.Detail = "Someone changed settings.json directly while the monitor was running. The monitor restored its own copy."
		a.Advice = "If this was you, make the change under Lists instead. If not, someone tried to hide traffic from you or stop you from seeing it: find out who can write to the data folder."
	case r.Outside && !isFile:
		a.Severity, a.Title = "critical", name+" was changed outside the monitor"
		a.Detail += " The change was made while the monitor was not running, and it is in effect."
		a.Advice = "If this was not you, check the entries under Lists and remove the ones you do not know, then find out who can write to the data folder."
	case r.Outside:
		// Lists are often replaced by a scheduled copy. Losing much of one is
		// another matter.
		var from, to int64
		fmt.Sscanf(r.Note, "from %d to %d", &from, &to)
		if r.Event == "list-removed" || to*2 < from {
			a.Severity = "warning"
		}
		a.Advice = "Expected if you replace this file yourself or on a schedule. If not, find out who can write to the data folder."
	}
	return a, true
}

// ListsState is what the interface shows about both lists.
type ListsState struct {
	White   []string             `json:"white"`
	Own     []string             `json:"own"`
	Files   []BlackList          `json:"files"`
	Hashes  map[string]listState `json:"hashes"`
	Records []ConfigRecord       `json:"records"` // newest first
	Intact  bool                 `json:"intact"`
}

// Lists returns both lists with their history.
func (e *Engine) Lists() ListsState {
	s := e.Settings()
	st := ListsState{White: append([]string{}, s.TrustedIPs...), Own: append([]string{}, s.Blacklist...), Files: []BlackList{}, Hashes: map[string]listState{}, Records: []ConfigRecord{}}
	if b := e.black.Load(); b != nil && b.lists != nil {
		st.Files = append(st.Files, b.lists.info...)
	}
	c := &e.cfg
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range c.lists {
		st.Hashes[k] = v
	}
	st.Intact = len(c.rep.Breaks) == 0
	for i := len(c.recs) - 1; i >= 0 && len(st.Records) < 100; i-- {
		if isList(&c.recs[i]) {
			st.Records = append(st.Records, c.recs[i])
		}
	}
	return st
}

// ReadLists takes the user's own lists from another data folder.
func ReadLists(dir string) (white, black []string, err error) {
	b, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var s struct{ TrustedIPs, Blacklist []string }
	err = json.Unmarshal(b, &s)
	return s.TrustedIPs, s.Blacklist, err
}
