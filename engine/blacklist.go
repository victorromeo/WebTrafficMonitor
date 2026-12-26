package engine

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Blacklisted addresses come from the settings and from list files in the
// blacklists folder. The monitor never fetches a list itself.

// ListFolder is the subfolder of the data folder for list files.
const ListFolder = "blacklists"

type span4 struct {
	lo, hi netip.Addr
	list   uint16
}

// blackSet is an immutable, sorted set of address ranges.
type blackSet struct {
	names  []string
	ranges []span4
	info   []BlackList
}

// BlackList describes one loaded file.
type BlackList struct {
	Name    string `json:"name"`
	Entries int    `json:"entries"`
	Skipped int    `json:"skipped"`
	Problem string `json:"problem"`
	SHA256  string `json:"sha256"`
}

func last(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func parseSpan(s string) (lo, hi netip.Addr, ok bool) {
	if a, b, two := strings.Cut(s, "-"); two {
		x, e1 := netip.ParseAddr(strings.TrimSpace(a))
		y, e2 := netip.ParseAddr(strings.TrimSpace(b))
		x, y = x.Unmap(), y.Unmap()
		return x, y, e1 == nil && e2 == nil && x.Is4() == y.Is4() && !y.Less(x)
	}
	p, err := parsePrefix(s)
	if err != nil {
		return
	}
	p = p.Masked()
	return p.Addr().Unmap(), last(p).Unmap(), true
}

// readList reads the usual forms: one address, range or CIDR block a line,
// possibly followed by other columns or a comment.
func readList(r io.Reader, add func(lo, hi netip.Addr)) (n, skipped int, err error) {
	br := bufio.NewReader(r)
	if h, _ := br.Peek(2); len(h) == 2 && h[0] == 0x1f && h[1] == 0x8b {
		z, err := gzip.NewReader(br)
		if err != nil {
			return 0, 0, err
		}
		br = bufio.NewReader(io.LimitReader(z, 1<<30))
	}
	sc := bufio.NewScanner(br)
	for sc.Scan() {
		l := sc.Text()
		if i := strings.IndexAny(l, "#;"); i >= 0 {
			l = l[:i]
		}
		f := strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == '"' || r == '\r' })
		if len(f) == 0 {
			continue
		}
		if len(f) >= 3 && f[1] == "-" {
			f[0] += "-" + f[2]
		}
		if lo, hi, ok := parseSpan(f[0]); ok {
			if n++; n > 5_000_000 {
				return n, skipped, errors.New("the list is too long")
			}
			add(lo, hi)
		} else {
			skipped++
		}
	}
	return n, skipped, sc.Err()
}

func (b *blackSet) finish() {
	slices.SortFunc(b.ranges, func(x, y span4) int { return x.lo.Compare(y.lo) })
	out := b.ranges[:0]
	for _, r := range b.ranges {
		if n := len(out); n > 0 && r.lo.Compare(out[n-1].hi) <= 0 {
			if out[n-1].hi.Less(r.hi) {
				out[n-1].hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	b.ranges = out
}

// find returns the name of the list an address is on, or "".
func (b *blackSet) find(ip string) string {
	if b == nil || len(b.ranges) == 0 {
		return ""
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	i := sort.Search(len(b.ranges), func(i int) bool { return a.Less(b.ranges[i].lo) })
	if i == 0 || b.ranges[i-1].hi.Less(a) {
		return ""
	}
	return b.names[b.ranges[i-1].list]
}

type blacklist struct{ manual, lists *blackSet }

const manualList = "your own list"

func (b *blacklist) find(ip string) string {
	if b == nil {
		return ""
	}
	if n := b.manual.find(ip); n != "" {
		return n
	}
	n := b.lists.find(ip)
	if n != "" {
		// Public lists often include private ranges, to stop spoofing.
		if a, err := netip.ParseAddr(ip); err == nil && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()) {
			return ""
		}
	}
	return n
}

func manualSet(entries []string) *blackSet {
	b := &blackSet{names: []string{manualList}}
	for _, x := range entries {
		x, _, _ = strings.Cut(x, "#")
		if lo, hi, ok := parseSpan(strings.TrimSpace(x)); ok {
			b.ranges = append(b.ranges, span4{lo, hi, 0})
		}
	}
	b.finish()
	return b
}

func (e *Engine) listStamp() string {
	l, _ := os.ReadDir(filepath.Join(e.dir, ListFolder))
	var b strings.Builder
	for _, f := range l {
		if fi, err := f.Info(); err == nil && !strings.HasPrefix(f.Name(), ".") {
			fmt.Fprint(&b, f.Name(), fi.Size(), fi.ModTime().UnixNano(), ";")
		}
	}
	return b.String()
}

// listsDiffer compares content, for edits that kept the size and the date.
func (e *Engine) listsDiffer(b *blackSet) bool {
	for _, i := range b.info {
		if l := lookAt(filepath.Join(e.dir, ListFolder, i.Name), 1<<30); l.err == nil && l.sha != i.SHA256 {
			return true
		}
	}
	return false
}

// reloadLists reads the folder again if anything in it changed, and reports
// whether it did.
func (e *Engine) reloadLists(deep bool) bool {
	st := e.listStamp()
	if cur := e.black.Load(); cur != nil && cur.lists != nil && st == e.blackStamp && !(deep && e.listsDiffer(cur.lists)) {
		return false
	}
	e.blackStamp = st
	b := &blackSet{info: []BlackList{}}
	files, _ := os.ReadDir(filepath.Join(e.dir, ListFolder))
	for _, f := range files {
		if f.IsDir() || strings.HasPrefix(f.Name(), ".") || len(b.names) > 1000 {
			continue
		}
		i := BlackList{Name: f.Name()}
		r, err := os.Open(filepath.Join(e.dir, ListFolder, f.Name()))
		if err == nil {
			id := uint16(len(b.names))
			b.names = append(b.names, f.Name())
			h := sha256.New()
			t := io.TeeReader(r, h)
			i.Entries, i.Skipped, err = readList(t, func(lo, hi netip.Addr) { b.ranges = append(b.ranges, span4{lo, hi, id}) })
			if _, er := io.Copy(io.Discard, t); er == nil {
				i.SHA256 = hex.EncodeToString(h.Sum(nil))
			}
			r.Close()
		}
		if err != nil {
			i.Problem = err.Error()
		}
		b.info = append(b.info, i)
	}
	b.finish()
	e.black.Store(&blacklist{manualSet(e.Settings().Blacklist), b})
	return true
}

func (e *Engine) reexamine() {
	e.mu.RLock()
	src := slices.Clone(e.sources)
	e.mu.RUnlock()
	for _, s := range src {
		e.detectAll(s)
	}
	e.publish()
}

var listName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// AddList stores a list file, replacing one of the same name.
func (e *Engine) AddList(name string, r io.Reader) (BlackList, error) {
	name = strings.TrimLeft(listName.ReplaceAllString(filepath.Base(name), "_"), ".")
	if name = clip(name, 80); name == "" {
		name = "list.txt"
	}
	dir := filepath.Join(e.dir, ListFolder)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return BlackList{}, err
	}
	f, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return BlackList{}, err
	}
	defer os.Remove(f.Name())
	_, err = io.Copy(f, r)
	if err == nil {
		_, err = f.Seek(0, 0)
	}
	n, bad := 0, 0
	if err == nil {
		n, bad, err = readList(f, func(_, _ netip.Addr) {})
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return BlackList{}, err
	}
	if n == 0 || bad > n {
		return BlackList{}, fmt.Errorf("%s does not look like a list of addresses: %d lines could be read and %d could not", name, n, bad)
	}
	if err := e.changeLists(false, func() error { return os.Rename(f.Name(), filepath.Join(dir, name)) }); err != nil {
		return BlackList{}, err
	}
	return BlackList{Name: name, Entries: n, Skipped: bad}, nil
}

// RemoveList deletes a list file.
func (e *Engine) RemoveList(name string) error {
	if name != filepath.Base(name) || strings.HasPrefix(name, ".") {
		return errors.New("no such list")
	}
	return e.changeLists(false, func() error { return os.Remove(filepath.Join(e.dir, ListFolder, name)) })
}

// checkLists notices files that were changed by someone else. A deep check
// compares their content.
func (e *Engine) checkLists(deep bool) { e.changeLists(deep, nil) }

func (e *Engine) changeLists(deep bool, do func() error) error {
	e.blackMu.Lock()
	theirs := e.reloadLists(deep || do != nil)
	if theirs {
		e.noteLists(true)
	}
	ours := false
	var err error
	if do != nil {
		if err = do(); err == nil {
			if ours = e.reloadLists(true); ours {
				e.noteLists(false)
			}
		}
	}
	e.blackMu.Unlock()
	if theirs || ours {
		e.reexamine()
	}
	return err
}
