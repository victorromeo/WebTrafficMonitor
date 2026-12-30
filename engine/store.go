package engine

import (
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"webtrafficmonitor/geo"
	"webtrafficmonitor/parse"
)

const maxOpenHours = 6

// Cursor remembers how far a log file has been read. Files are recognised by
// their first bytes, so renaming, rotating or compressing one does not make
// it count twice.
type Cursor struct {
	Path    string
	Head    uint64
	HeadLen int
	Offset  int64
	Size    int64 // size and mtime at the last complete read
	MTime   int64
	Fields  string // last W3C #Fields line
}

// Source is one web site or server.
type Source struct {
	ID        string
	Name      string
	Format    string
	Forwarded bool
	Proxies   []string // whose X-Forwarded-For is believed; none: private addresses
	Unproxied int64    // requests whose X-Forwarded-For was not
	Paths     []string // files or patterns to follow
	Detected  string   // name of the parser in use
	Lines     int64
	Skipped   int64
	BadLine   string // an example of a skipped line
	Cursors   []*Cursor
	Segments  map[int64]int64 // only filled in for the checkpoint
	Shapes    Shapes
	Posture   Posture
	Stack     Stack
	Events    []Event

	pairs   pairs
	hours   map[int64]*Hour
	newest  int64 // ms
	oldest  int64
	pulse   map[int64]*Pulse
	busy    int // imports or first reads in progress
	files   int // files matched by Paths
	problem string
	det     *detector
	alerts  []*Alert
	stale   bool // data changed behind the detector
	fresh   bool // Events has something new
	trouble trouble
	lastRe  time.Time
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// Pulse is one second of live traffic.
type Pulse struct {
	T   int64  `json:"t"`
	Req uint32 `json:"req"`
	Err uint32 `json:"err"`
}

type ackKey = string

// Engine is the whole monitor apart from its user interface.
type Engine struct {
	mu         sync.RWMutex
	dir        string
	set        Settings
	sources    []*Source
	acks       map[ackKey]int // how serious each one was when it was dealt with; see grade
	recent     []Live
	notify     func(*Alert)
	subs       map[chan struct{}]bool
	ctx        context.Context
	stop       context.CancelFunc
	bg         sync.WaitGroup
	ckMu       sync.Mutex
	lock       *os.File
	geo        atomic.Pointer[geo.DB]
	geoMu      sync.Mutex
	cfg        configs
	black      atomic.Pointer[blacklist]
	blackMu    sync.Mutex
	saveMu     sync.Mutex // held while settings.json is written
	white      *trustSet  // of the current settings
	recorded   recorded
	blackStamp string
	sealer     *sealing
	suspects   map[string][]mark // by address
	times      blockTimes
	learnedAt  time.Time
	chainHead  chainHead
	geoStamp   string // the installed file last read
	geoFixed   bool   // set by the demo
	prodStamp  string // the file with further attacks last read
	Warn       func(string)
}

// Live is a request shown in the live feed.
type Live struct {
	Seq    int64
	Source string
	parse.Record
	Level int
}

type checkpoint struct {
	Version int
	Sources []*Source
	Acks    []string
	Chain   chainHead // last record of the configuration history
	Lists   recorded
}

// Open loads (or creates) a data directory. onAlert is called for new
// alerts about current traffic; it must not block.
func Open(dir string, onAlert func(*Alert), warn func(string)) (*Engine, error) {
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o700); err != nil {
		return nil, err
	}
	lock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	e := &Engine{dir: dir, set: DefaultSettings(), acks: map[string]int{}, notify: onAlert, subs: map[chan struct{}]bool{}, suspects: map[string][]mark{}, lock: lock, Warn: warn}
	e.ctx, e.stop = context.WithCancel(context.Background())
	if b, err := os.ReadFile(filepath.Join(dir, "settings.json")); err == nil {
		s := DefaultSettings()
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("settings.json: %w", err)
		}
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("settings.json: %w", err)
		}
		e.set = s
	}
	e.sealer = e.sealing()
	e.reloadCountries()
	e.reloadProducts()
	e.reloadLists(false)
	e.white = e.set.trusted()
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		var c checkpoint
		if err := json.Unmarshal(b, &c); err != nil {
			return nil, fmt.Errorf("state.json: %w", err)
		}
		e.sources = c.Sources
		e.chainHead, e.recorded = c.Chain, c.Lists
		for _, a := range c.Acks {
			id, g, ok := strings.Cut(a, "|")
			n, err := strconv.Atoi(g)
			if !ok || err != nil {
				n = math.MaxInt // from before 1.4
			}
			e.acks[id] = n
		}
	}
	for _, s := range e.sources {
		e.load(s)
	}
	e.findSuspects()
	for _, s := range e.sources {
		e.detectAll(s)
		e.follow(s)
	}
	e.cfg.kick = make(chan struct{}, 1)
	e.cfg.mu.Lock()
	err = e.loadChain()
	e.cfg.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ChainName, err)
	}
	e.noteLists(true) // whatever differs now was changed while we were away
	e.bg.Add(2)
	go e.housekeeping()
	go e.watchConfigs()
	return e, nil
}

func (e *Engine) srcDir(s *Source) string { return filepath.Join(e.dir, "data", s.ID) }
func (e *Engine) segPath(s *Source, h int64) string {
	return filepath.Join(e.srcDir(s), fmt.Sprintf("%d.seg", h))
}
func (e *Engine) rollPath(s *Source, h int64) string {
	return filepath.Join(e.srcDir(s), fmt.Sprintf("%d.roll", h))
}

const rollVersion = 6

type rollup struct {
	Version int
	SegLen  int64
	Idx     []int
	Min     []Minute
	D       Dims
}

// load restores a source. Segments are the record; rollups are a cache that
// is rebuilt whenever it does not match its segment.
func (e *Engine) load(s *Source) {
	s.hours, s.pulse = map[int64]*Hour{}, map[int64]*Pulse{}
	type job struct{ h, n int64 }
	jobs := make(chan job)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range runtime.NumCPU() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				h := e.loadHour(s, j.h, j.n)
				mu.Lock()
				s.hours[j.h] = h
				mu.Unlock()
			}
		}()
	}
	for h, n := range s.Segments {
		jobs <- job{h, n}
	}
	close(jobs)
	wg.Wait()
	s.Segments = nil
	s.span()
	e.loadLearned(s)
}

func (e *Engine) loadHour(s *Source, start, n int64) *Hour {
	if f, err := os.Open(e.rollPath(s, start)); err == nil {
		var r rollup
		err := gob.NewDecoder(f).Decode(&r)
		f.Close()
		if err == nil && r.Version == rollVersion && r.SegLen == n && len(r.Idx) == len(r.Min) {
			h := &Hour{Start: start, D: &r.D, segLen: n}
			for i, x := range r.Idx {
				if x >= 0 && x < 60 {
					h.Min[x] = &r.Min[i]
				}
			}
			return h
		}
	}
	h := e.replay(s, start, n)
	h.compactHour(e.sealer)
	e.writeRollup(s, h)
	return h
}

// replay rebuilds an hour, open for writing, from its segment.
func (e *Engine) replay(s *Source, start, n int64) *Hour {
	h := &Hour{Start: start, m: newMaps(hourKeys), segLen: n}
	if n == 0 {
		return h
	}
	good, err := readSegment(e.segPath(s, start), n, func(r *parse.Record) bool {
		h.add(r, parse.Agent(r.UA), e.sealer)
		return true
	})
	if err != nil {
		h.segLen = good
		e.Warn(fmt.Sprintf("%s: some stored requests for %s could not be read (%v)", s.Name, time.Unix(start*3600, 0).Format("2 Jan 15:04"), err))
	}
	return h
}

func (e *Engine) writeRollup(s *Source, h *Hour) {
	r := rollup{Version: rollVersion, SegLen: h.segLen, D: *h.D}
	if h.rough {
		os.Remove(e.rollPath(s, h.Start)) // rebuilt exactly after a restart
		return
	}
	for i, m := range h.Min {
		if m != nil {
			r.Idx = append(r.Idx, i)
			r.Min = append(r.Min, *m)
		}
	}
	err := atomicWrite(e.rollPath(s, h.Start), func(f *os.File) error { return gob.NewEncoder(f).Encode(&r) })
	if err != nil {
		e.Warn("could not save summary: " + err.Error())
	}
}

func atomicWrite(path string, fn func(*os.File) error) error {
	f, err := os.OpenFile(path+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = fn(f)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(path + ".tmp")
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (s *Source) span() {
	s.newest, s.oldest = 0, 0
	for _, h := range s.hours {
		for i, m := range h.Min {
			if m == nil {
				continue
			}
			t := h.Start*hourMS + int64(i)*minuteMS
			if s.oldest == 0 || t < s.oldest {
				s.oldest = t
			}
			s.newest = max(s.newest, t)
		}
	}
}

func (s *Source) minute(t int64) *Minute { // t in Unix minutes
	if h := s.hours[t/60]; h != nil {
		return h.Min[t%60]
	}
	return nil
}

// hourFor returns the hour for writing, reopening it if it was sealed.
func (e *Engine) hourFor(s *Source, start int64) *Hour {
	h := s.hours[start]
	if h != nil && h.m != nil {
		return h
	}
	open, now := []*Hour{}, time.Now().UnixNano()
	for _, x := range s.hours {
		if x.m != nil {
			open = append(open, x)
		}
	}
	if len(open) >= maxOpenHours {
		slices.SortFunc(open, func(a, b *Hour) int { return int((a.touch - b.touch) / 1000) })
		e.seal(s, open[0])
	}
	if h == nil {
		h = &Hour{Start: start, m: newMaps(hourKeys)}
	} else {
		// Reading the hour back in full would be exact, but logs that cover
		// the same days would do it over and over. settle does it once later.
		h.m = newMaps(hourKeys)
		h.m.mergeDims(h.D)
		h.D, h.last, h.rough = nil, 0, true
	}
	h.touch = now
	s.hours[start] = h
	return h
}

// settle makes the detail of reopened hours exact again.
func (e *Engine) settle(s *Source) {
	e.mu.RLock()
	var todo []int64
	for k, h := range s.hours {
		if h.rough {
			todo = append(todo, k)
		}
	}
	e.mu.RUnlock()
	for _, k := range todo {
		e.mu.Lock()
		if h := s.hours[k]; h != nil && h.rough && e.flush(s, h) == nil {
			x := e.replay(s, k, h.segLen)
			x.touch = h.touch
			for i, m := range h.Min {
				if m != nil && x.Min[i] != nil {
					x.Min[i].Exp = m.Exp
				}
			}
			s.hours[k] = x
			e.seal(s, x)
		}
		e.mu.Unlock()
	}
}

func (e *Engine) flush(s *Source, h *Hour) error {
	if len(h.pend) == 0 {
		return nil
	}
	if err := os.MkdirAll(e.srcDir(s), 0o700); err != nil {
		return err
	}
	n, err := appendBlock(e.segPath(s, h.Start), h.segLen, h.pend)
	if err != nil {
		return err
	}
	h.segLen, h.pend, h.pendN = n, h.pend[:0], 0
	return nil
}

func (e *Engine) seal(s *Source, h *Hour) {
	if err := e.flush(s, h); err != nil {
		e.Warn("could not store requests: " + err.Error())
		return
	}
	h.compactHour(e.sealer)
	h.pend = nil
	e.writeRollup(s, h)
}

// add stores one record. The caller holds the lock.
func (e *Engine) add(s *Source, r *parse.Record, agent string) {
	white := e.white.has(r.IP)
	if r.Unproxied {
		s.Unproxied++
	}
	mine := slices.ContainsFunc(e.set.LoginPages, func(x string) bool { return pageMatches(x, r.Path) })
	if mine && r.Method != "GET" && r.Method != "HEAD" {
		r.Threat |= parse.Login
	}
	login := mine || parse.IsLoginPath(r.Path)
	if s.Shapes.told == nil {
		s.Shapes.told, s.Posture.told, s.Stack.told = s.habitChanged, s.habitChanged, s.habitChanged
	}
	if r.Threat&parse.Probe != 0 && s.Stack.habitual(r) {
		r.Threat &^= parse.Probe
	}
	if r.Note = s.Shapes.check(r); r.Note != "" {
		r.Threat |= parse.Odd
	}
	if why := s.Posture.checkMethod(r); why != "" {
		r.Threat |= parse.Verb
		r.Note = strings.TrimPrefix(r.Note+"; "+why, "; ")
	}
	if r.Change = s.Posture.check(r, agent, login, e.country); r.Change != "" {
		r.Threat |= parse.Shift
	} else if r.Change = s.pairs.check(r); r.Change != "" {
		r.Threat |= parse.Pair
	}
	if r.Asked = s.Stack.check(r, e.set.Stack); r.Asked != "" {
		r.Threat |= parse.Alien
		r.Note = strings.TrimPrefix(r.Note+"; asks for "+r.Asked+", which this site does not use", "; ")
	}
	if white && r.Change != "" { // not a reason to look at anyone else
		r.Threat &^= parse.Shift | parse.Pair
		r.Change = ""
	}
	h := e.hourFor(s, r.Time/hourMS)
	e.set.spare(r)
	s.Stack.Sized = s.Stack.Sized || r.Bytes > 0
	if r.Unsized || !s.Stack.Sized {
		r.Threat |= parse.Unsized
	}
	if s.Stack.landed(r) {
		r.Threat |= parse.Landed
	} else if s.Stack.half(r) {
		r.Threat |= parse.Half
	}
	e.suspect(r.IP, r.Time/hourMS, r.Threat)
	h.add(r, agent, e.sealer)
	h.pend = encode(h.pend, r)
	h.pendN++
	if len(h.pend) > 2<<20 {
		if err := e.flush(s, h); err != nil {
			e.Warn("could not store requests: " + err.Error())
		}
	}
	if r.Time > s.newest {
		s.newest = r.Time
	}
	if s.oldest == 0 || r.Time < s.oldest {
		s.oldest = r.Time
	}
	if s.det != nil && r.Time/minuteMS < s.det.next {
		s.stale = true
	}
}

// Checkpoint makes everything read so far durable, together with the file
// positions it came from.
func (e *Engine) Checkpoint() error {
	e.ckMu.Lock()
	defer e.ckMu.Unlock()
	e.mu.Lock()
	c := checkpoint{Version: 1, Acks: []string{}, Chain: e.chainHead, Lists: e.recorded}
	for a, g := range e.acks {
		c.Acks = append(c.Acks, fmt.Sprintf("%s|%d", a, g))
	}
	slices.Sort(c.Acks)
	now := time.Now()
	var err error
	for _, s := range e.sources {
		e.expire(s)
		segs := make(map[int64]int64, len(s.hours))
		for _, h := range s.hours {
			if h.m != nil {
				if er := e.flush(s, h); er != nil {
					err = er
				} else if h.Start != s.newest/hourMS && now.UnixNano()-h.touch > int64(10*time.Minute) {
					e.seal(s, h)
				}
			}
			segs[h.Start] = h.segLen
		}
		cp := Source{ID: s.ID, Name: s.Name, Format: s.Format, Forwarded: s.Forwarded, Proxies: s.Proxies, Unproxied: s.Unproxied, Paths: s.Paths, Detected: s.Detected, Lines: s.Lines, Skipped: s.Skipped, BadLine: s.BadLine, Segments: segs, Events: slices.Clone(s.Events)}
		for _, k := range s.Cursors {
			x := *k
			cp.Cursors = append(cp.Cursors, &x)
		}
		c.Sources = append(c.Sources, &cp)
	}
	e.mu.Unlock()
	if err != nil {
		return err // positions must not move past requests that were not stored
	}
	b, err := json.Marshal(&c)
	if err != nil {
		return err
	}
	if time.Since(e.learnedAt) > 10*time.Minute || e.ctx.Err() != nil {
		e.learnedAt = time.Now()
		e.mu.Lock()
		for _, s := range e.sources {
			e.saveLearned(s)
		}
		e.mu.Unlock()
	}
	return atomicWrite(filepath.Join(e.dir, "state.json"), func(f *os.File) error { _, err := f.Write(b); return err })
}

// expire drops hours past the retention period, counted back from the newest
// request so that old logs can still be studied.
func (e *Engine) expire(s *Source) {
	lim := s.newest/hourMS - int64(e.set.RetentionDays)*24
	gone := false
	for k := range s.hours {
		if k < lim {
			delete(s.hours, k)
			os.Remove(e.segPath(s, k))
			os.Remove(e.rollPath(s, k))
			gone = true
		}
	}
	if gone {
		e.findSuspects()
		newest := s.newest
		s.span()
		s.newest = max(s.newest, newest)
		s.alerts = slices.DeleteFunc(s.alerts, func(a *Alert) bool { return a.Last < lim*hourMS })
		s.Events = slices.DeleteFunc(s.Events, func(x Event) bool { return x.Time < lim*hourMS })
	}
}

func (e *Engine) housekeeping() {
	defer e.bg.Done()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-e.ctx.Done():
			return
		case <-tick.C:
		}
		e.detectLive()
		if n%60 == 0 {
			e.watchSilence(time.Now().UnixMilli())
		}
		if n%10 == 0 {
			e.reloadCountries()
			e.reloadProducts()
			e.checkLists(n%60 == 0)
			if err := e.Checkpoint(); err != nil {
				e.Warn("could not save progress: " + err.Error())
			}
		}
		e.publish()
	}
}

// Close stops reading and saves everything.
func (e *Engine) Close() error {
	e.stop()
	e.mu.RLock()
	src := slices.Clone(e.sources)
	e.mu.RUnlock()
	for _, s := range src {
		s.wg.Wait()
	}
	e.bg.Wait()
	err := e.Checkpoint()
	e.lock.Close()
	return err
}

// Settings returns a copy of the current settings.
func (e *Engine) Settings() Settings {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.set
}

// SetSettings validates, saves and applies settings, then re-examines the
// stored history with them.
func (e *Engine) SetSettings(s Settings) error {
	if err := e.saveSettings(s); err != nil {
		return err
	}
	e.mu.RLock()
	src := slices.Clone(e.sources)
	e.mu.RUnlock()
	for _, x := range src {
		e.detectAll(x)
	}
	e.publish()
	return nil
}

func (e *Engine) saveSettings(s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	was := e.Settings()
	if err := s.tooWideNow(&was); err != nil {
		return err
	}
	e.saveMu.Lock()
	theirs := e.foreign()
	if err := e.writeSettings(s); err != nil {
		e.saveMu.Unlock()
		return err
	}
	e.mu.Lock()
	lists := listHash(e.set.TrustedIPs) != listHash(s.TrustedIPs) || listHash(e.set.Blacklist) != listHash(s.Blacklist) || e.set.others().hash() != s.others().hash()
	e.set, e.white = s, s.trusted()
	e.mu.Unlock()
	if b := e.black.Load(); b != nil {
		e.black.Store(&blacklist{manualSet(s.Blacklist), b.lists})
	}
	e.saveMu.Unlock()
	if len(theirs) > 0 {
		e.cfg.scan.Lock()
		e.record(theirs)
		e.cfg.scan.Unlock()
	}
	if lists {
		e.noteLists(false)
	}
	e.cfg.mu.Lock()
	e.cfg.alerts = configAlerts(e.cfg.recs, &s)
	e.cfg.mu.Unlock()
	return nil
}

func (e *Engine) writeSettings(s Settings) error {
	b, _ := json.MarshalIndent(&s, "", "  ")
	return atomicWrite(filepath.Join(e.dir, "settings.json"), func(f *os.File) error { _, err := f.Write(b); return err })
}

func (e *Engine) find(id string) *Source {
	for _, s := range e.sources {
		if s.ID == id {
			return s
		}
	}
	return nil
}

func slug(name string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(name) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			b.WriteRune(c)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(clip(b.String(), 40), "-")
	if s == "" {
		s = "site"
	}
	return s
}

// AddSource creates a source, or returns the one that already has the name.
// New paths are added to an existing source.
func (e *Engine) AddSource(name string, paths []string, o parse.Options) (*Source, error) {
	name = clip(strings.TrimSpace(name), 80)
	if name == "" {
		name = "My site"
	}
	if o.Format != "" && o.Format != "auto" && o.Format != "iis" {
		if _, err := parse.Named(o); err != nil {
			return nil, err
		}
	}
	for i, p := range paths {
		a, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		if _, err := filepath.Match(a, "x"); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		paths[i] = a
	}
	e.mu.Lock()
	var s *Source
	for _, x := range e.sources {
		if x.Name == name {
			s = x
		}
	}
	if s == nil {
		id := slug(name)
		for n := 2; e.find(id) != nil || exists(filepath.Join(e.dir, "data", id)); n++ {
			id = fmt.Sprintf("%s-%d", slug(name), n)
		}
		s = &Source{ID: id, Name: name, hours: map[int64]*Hour{}, pulse: map[int64]*Pulse{}}
		e.sources = append(e.sources, s)
	}
	if o.Format != "" {
		s.Format = o.Format
	}
	if o.Forwarded {
		s.Forwarded = true
		var l []string
		for _, p := range o.Proxies {
			l = append(l, p.String())
		}
		// Naming none keeps the ones named earlier, such as in the dashboard
		// before a restart with -behind-proxy.
		if len(l) > 0 && !slices.Equal(l, s.Proxies) {
			s.Proxies, s.Unproxied = l, 0
		}
	}
	changed := false
	for _, p := range paths {
		if !slices.Contains(s.Paths, p) {
			s.Paths = append(s.Paths, p)
			changed = true
		}
	}
	e.mu.Unlock()
	if changed {
		e.unfollow(s)
		e.follow(s)
	}
	return s, nil
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// Unfollow stops watching a source's files but keeps its history.
func (e *Engine) Unfollow(id string) error {
	e.mu.Lock()
	s := e.find(id)
	if s == nil {
		e.mu.Unlock()
		return errors.New("no such source")
	}
	s.Paths = nil
	e.mu.Unlock()
	e.unfollow(s)
	return e.Checkpoint()
}

// Remove deletes a source and its stored history. The log files themselves
// are never touched.
func (e *Engine) Remove(id string) error {
	e.mu.RLock()
	s := e.find(id)
	busy := s != nil && s.busy > 0 && len(s.Paths) == 0
	e.mu.RUnlock()
	if s == nil {
		return errors.New("no such source")
	}
	if busy {
		return errors.New("an import into this source is still running")
	}
	e.unfollow(s)
	e.mu.Lock()
	e.sources = slices.DeleteFunc(e.sources, func(x *Source) bool { return x == s })
	e.mu.Unlock()
	if err := e.Checkpoint(); err != nil {
		return err
	}
	return os.RemoveAll(e.srcDir(s))
}

// Subscribe returns a channel that is signalled when something changed.
func (e *Engine) Subscribe() (chan struct{}, func()) {
	c := make(chan struct{}, 1)
	e.mu.Lock()
	e.subs[c] = true
	e.mu.Unlock()
	return c, func() { e.mu.Lock(); delete(e.subs, c); e.mu.Unlock() }
}

func (e *Engine) publish() {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for c := range e.subs {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}
