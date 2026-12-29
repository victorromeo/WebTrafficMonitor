package engine

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"webtrafficmonitor/asm"
)

// Configuration files are watched by their SHA-256 hash. Every change adds a
// line to config-chain.jsonl, and every line contains the hash of the line
// before it, so nobody can edit, reorder or remove an old line without
// breaking the chain. The content of the files is never stored.

// ChainName is the history file in the data folder.
const ChainName = "config-chain.jsonl"

// ConfigRecord is one line of the history. Hash must stay the last field:
// it is the SHA-256 of the line without that field.
type ConfigRecord struct {
	Seq     int64     `json:"seq"`
	Time    string    `json:"time"`  // RFC 3339, UTC
	Event   string    `json:"event"` // watch, watch-app, baseline, changed, permissions, added, removed, unreadable, unwatch, unwatch-app, tampered, list, list-changed, list-removed, list-restored, settings, settings-changed, settings-watch, settings-restored, signin
	Path    string    `json:"path"`
	SHA256  string    `json:"sha256,omitempty"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode,omitempty"`
	Was     string    `json:"was,omitempty"` // the earlier hash, or the earlier permissions
	Note    string    `json:"note,omitempty"`
	Asm     *asm.Info `json:"asm,omitempty"`     // for program files
	Outside bool      `json:"outside,omitempty"` // for lists: not changed through the monitor
	Prev    string    `json:"prev"`
	Hash    string    `json:"hash"`
}

func (r *ConfigRecord) at() int64 {
	t, _ := time.Parse(time.RFC3339Nano, r.Time)
	return t.UnixMilli()
}

var genesis = strings.Repeat("0", 64)

func sum256(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// seal fills in the hash and returns the line.
func (r *ConfigRecord) line() []byte {
	r.Hash = ""
	var b bytes.Buffer
	j := json.NewEncoder(&b)
	j.SetEscapeHTML(false)
	j.Encode(r)
	body := bytes.TrimSuffix(bytes.TrimSpace(b.Bytes()), []byte(`,"hash":""}`))
	r.Hash = sum256(append(slices.Clone(body), '}'))
	return append(body, (`,"hash":"` + r.Hash + "\"}\n")...)
}

// ChainReport is the result of checking the history.
type ChainReport struct {
	Records int      `json:"records"`
	Head    string   `json:"head"` // hash of the last record
	Seq     int64    `json:"seq"`
	Breaks  []string `json:"breaks"` // what is wrong, if anything
}

// ReadChain reads and checks a history file. Every line is recomputed from
// its own text. Damaged lines are reported and skipped, never repaired.
func ReadChain(r io.Reader) ([]ConfigRecord, ChainReport, error) {
	rep := ChainReport{Head: genesis, Breaks: []string{}}
	var out []ConfigRecord
	br := bufio.NewReaderSize(r, 1<<16)
	for n := 1; ; n++ {
		l, err := br.ReadBytes('\n')
		if len(l) > 0 {
			var x ConfigRecord
			t := bytes.TrimSuffix(l, []byte("\n"))
			i := bytes.LastIndex(t, []byte(`,"hash":"`))
			switch {
			case json.Unmarshal(t, &x) != nil || i < 0:
				rep.Breaks = append(rep.Breaks, fmt.Sprintf("line %d cannot be read", n))
			default:
				want := `,"hash":"` + sum256(append(slices.Clone(t[:i]), '}')) + `"}`
				if string(t[i:]) != want {
					rep.Breaks = append(rep.Breaks, fmt.Sprintf("record %d was altered", x.Seq))
				} else if x.Prev != rep.Head {
					rep.Breaks = append(rep.Breaks, fmt.Sprintf("record %d does not follow the one before it, so records were removed, replaced or moved", x.Seq))
				} else if x.Seq != rep.Seq+1 {
					rep.Breaks = append(rep.Breaks, fmt.Sprintf("record %d is out of order", x.Seq))
				}
				rep.Head, rep.Seq = x.Hash, x.Seq
				out = append(out, x)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, rep, err
		}
	}
	rep.Records = len(out)
	return out, rep, nil
}

type fileState struct {
	asm       *asm.Info
	sha, mode string
	size      int64
	gone, bad bool
	last      int64 // ms of the last change after the first look, or 0
	since     int64
}

// chainHead is the last known record, kept apart from the history file so
// that cutting off its end, or deleting it, is noticed too.
type chainHead struct {
	Seq  int64
	Hash string
}

type configs struct {
	scan    sync.Mutex // held for a whole scan; only its holder changes the rest
	mu      sync.Mutex // guards the fields below, briefly
	told    int        // records already passed on to notify
	recs    []ConfigRecord
	rep     ChainReport
	files   map[string]*fileState
	specs   map[watched]bool     // what the history says is being watched
	lists   map[string]listState // whitelist and blacklists, by path
	cache   map[string]cached    // program files that were read lately
	stat    string               // of the history file, as we left it
	problem string
	checked int64
	kick    chan struct{}
	alerts  []Alert
}

const (
	configEvery  = 15 * time.Second
	maxConfig    = 32 << 20
	maxConfigs   = 5000
	shownRecords = 300
)

func (e *Engine) chainPath() string { return filepath.Join(e.dir, ChainName) }

func (c *configs) apply(r *ConfigRecord) {
	switch r.Event {
	case "watch", "watch-app":
		c.specs[watched{r.Path, r.Event == "watch-app"}] = true
		return
	case "unwatch", "unwatch-app":
		w := watched{r.Path, r.Event == "unwatch-app"}
		delete(c.specs, w)
		for p := range c.files {
			if w.covers(p) && !c.covered(p) {
				delete(c.files, p) // no longer ours to judge
			}
		}
		return
	case "tampered", "signin":
		return
	case "list-removed":
		delete(c.lists, r.Path)
		return
	case "list", "list-changed", "list-restored", "settings", "settings-changed", "settings-watch", "settings-restored":
		c.lists[r.Path] = listState{r.SHA256, r.Size, r.Seq, r.Time}
		return
	}
	f := c.files[r.Path]
	if f == nil {
		f = &fileState{since: r.at()}
		c.files[r.Path] = f
	}
	if r.Event != "baseline" {
		f.last = r.at()
	}
	f.gone, f.bad = r.Event == "removed", r.Event == "unreadable"
	if !f.gone && !f.bad {
		f.sha, f.size, f.mode, f.asm = r.SHA256, r.Size, r.Mode, r.Asm
	}
}

func (c *configs) covered(p string) bool {
	for s := range c.specs {
		if s.covers(p) {
			return true
		}
	}
	return false
}

func fileStamp(p string) string {
	fi, err := os.Stat(p)
	if err != nil {
		return "missing"
	}
	return fmt.Sprint(fi.Size(), fi.ModTime().UnixNano())
}

// loadChain reads the history and reports damage. Call with c.mu held.
func (e *Engine) loadChain() error {
	c := &e.cfg
	c.recs, c.rep = nil, ChainReport{Head: genesis, Breaks: []string{}}
	f, err := os.Open(e.chainPath())
	if err == nil {
		c.recs, c.rep, err = ReadChain(f)
		f.Close()
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return err
	}
	c.stat = fileStamp(e.chainPath())
	c.files, c.specs = map[string]*fileState{}, map[watched]bool{}
	c.lists = map[string]listState{}
	for i := range c.recs {
		c.apply(&c.recs[i])
	}
	e.mu.RLock()
	head := e.chainHead
	e.mu.RUnlock()
	if head.Seq > 0 && !slices.ContainsFunc(c.recs, func(r ConfigRecord) bool { return r.Seq == head.Seq && r.Hash == head.Hash }) {
		c.rep.Breaks = append(c.rep.Breaks, fmt.Sprintf("record %d (hash %s), which was written earlier, is missing or different", head.Seq, head.Hash[:12]))
	}
	// Put new damage on record, once.
	var add []ConfigRecord
	for _, b := range c.rep.Breaks {
		if !slices.ContainsFunc(c.recs, func(r ConfigRecord) bool { return r.Event == "tampered" && r.Note == b }) {
			add = append(add, ConfigRecord{Event: "tampered", Path: ChainName, Note: b})
		}
	}
	c.told = len(c.recs)
	return e.extend(add)
}

// extend adds records to the history as one write. Call with c.mu held.
func (e *Engine) extend(add []ConfigRecord) error {
	c := &e.cfg
	if len(add) > 0 {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		seq, prev := c.rep.Seq, c.rep.Head
		var b []byte
		for i := range add {
			seq++
			add[i].Seq, add[i].Time, add[i].Prev = seq, now, prev
			b = append(b, add[i].line()...)
			prev = add[i].Hash
		}
		f, err := os.OpenFile(e.chainPath(), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		// A crash can leave half a line behind. Start on a new one.
		if fi, err := f.Stat(); err == nil && fi.Size() > 0 {
			last := []byte{0}
			if _, err := f.ReadAt(last, fi.Size()-1); err == nil && last[0] != '\n' {
				b = append([]byte("\n"), b...)
			}
		}
		_, err = f.Write(b)
		if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
			return err
		}
		for i := range add {
			c.apply(&add[i])
		}
		c.recs = append(c.recs, add...)
		c.rep.Seq, c.rep.Head, c.rep.Records = seq, prev, len(c.recs)
		c.stat = fileStamp(e.chainPath())
	}
	e.mu.Lock()
	e.chainHead = chainHead{c.rep.Seq, c.rep.Head}
	e.mu.Unlock()
	set := e.Settings()
	c.alerts = configAlerts(c.recs, &set)
	return nil
}

var configExt = []string{".conf", ".config", ".cnf", ".cfg", ".ini", ".yml", ".yaml", ".json", ".toml", ".xml", ".properties", ".env", ".htaccess", ".htpasswd", ".caddyfile", ".vhost", ".inc", ".asax", ".tf", ".lua"}
var configNames = []string{"wp-config.php", "configuration.php", "config.php", "settings.php", "localsettings.php", "local_settings.py", "settings.py", "database.php", "env.php", ".user.ini"}
var configSkip = []string{".git", ".svn", ".hg", "node_modules", "vendor", "cache", ".cache", "tmp", "logs", "log", "__pycache__", ".venv", "venv", "uploads", "modules-available"}

// isConfig decides which files of a watched folder count. Server folders are
// full of files without an extension, such as sites-enabled/default.
func isConfig(name string) bool {
	n := strings.ToLower(name)
	if strings.HasSuffix(n, "~") || strings.HasSuffix(n, ".swp") || strings.HasPrefix(n, ".#") || n == "package-lock.json" {
		return false
	}
	return filepath.Ext(n) == "" || strings.HasPrefix(n, ".env") || slices.Contains(configNames, n) || slices.ContainsFunc(configExt, func(x string) bool { return strings.HasSuffix(n, x) })
}

// expandConfig lists the files that one watched path stands for now.
func expandConfig(spec string) ([]string, error) {
	fi, err := os.Stat(spec)
	if err == nil && !fi.IsDir() {
		return []string{spec}, nil
	}
	if err != nil {
		m, _ := filepath.Glob(spec)
		m = slices.DeleteFunc(m, func(p string) bool { fi, err := os.Stat(p); return err != nil || fi.IsDir() })
		if len(m) == 0 && !errors.Is(err, fs.ErrNotExist) && !strings.ContainsAny(spec, "*?[") {
			return nil, err
		}
		return m, nil
	}
	var out []string
	var first error
	filepath.WalkDir(spec, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if first == nil {
				first = err
			}
			return nil
		}
		if d.IsDir() {
			if p != spec && slices.Contains(configSkip, strings.ToLower(d.Name())) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 { // sites-enabled is made of links
			if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
				return nil
			}
		} else if !d.Type().IsRegular() {
			return nil
		}
		if isConfig(d.Name()) {
			out = append(out, p)
		}
		if len(out) > maxConfigs {
			return filepath.SkipAll
		}
		return nil
	})
	return out, first
}

type look struct {
	asm       *asm.Info
	sha, mode string
	size      int64
	err       error
}

func lookAt(p string, limit int64) (l look) {
	f, err := os.Open(p)
	if err != nil {
		return look{err: err}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return look{err: err}
	}
	if !fi.Mode().IsRegular() {
		return look{err: errors.New("not an ordinary file")}
	}
	if fi.Size() > limit {
		return look{err: fmt.Errorf("larger than %d MB", limit>>20)}
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil {
		return look{err: err}
	}
	if runtime.GOOS != "windows" { // there it says nothing about who has access
		l.mode = fi.Mode().Perm().String()
	}
	l.sha, l.size = hex.EncodeToString(h.Sum(nil)), n
	return l
}

// compare lists what differs between the disk and the history.
func (e *Engine) compare(specs []watched) ([]ConfigRecord, string) {
	c := &e.cfg
	var out []ConfigRecord
	problem := ""
	seen := map[string]bool{}
	for _, s := range specs {
		fresh := !c.specs[s]
		files, err := expandConfig(s.path)
		on := "watch"
		if s.app {
			on = "watch-app"
			files, err = expandApp(s.path)
		}
		if err != nil {
			problem = "Some of " + s.path + " could not be read: " + err.Error()
		}
		if len(files) > maxConfigs {
			files, problem = files[:maxConfigs], fmt.Sprintf("%s holds more than %d files to watch. Only the first %d are; choose a narrower folder.", s.path, maxConfigs, maxConfigs)
		}
		if fresh {
			out = append(out, ConfigRecord{Event: on, Path: s.path})
		}
		for _, p := range files {
			if seen[p] || p == e.chainPath() {
				continue
			}
			seen[p] = true
			l, old := look{}, c.files[p]
			if s.app {
				l = c.lookAtProgram(p)
			} else {
				l = lookAt(p, maxConfig)
			}
			r := ConfigRecord{Path: p, SHA256: l.sha, Size: l.size, Mode: l.mode, Asm: l.asm}
			switch {
			case errors.Is(l.err, fs.ErrNotExist):
				delete(seen, p)
				continue
			case l.err != nil:
				if old == nil && fresh {
					problem = "Cannot read " + p + ": " + l.err.Error()
				}
				if old != nil && old.bad {
					continue
				}
				r = ConfigRecord{Path: p, Event: "unreadable", Note: l.err.Error()}
			case old == nil && fresh:
				r.Event = "baseline"
			case old == nil || old.gone && old.sha == "":
				r.Event = "added"
			case old.gone:
				r.Event, r.Was = "added", old.sha
				if old.sha == l.sha {
					r.Note = "back with the same content"
				}
			case old.sha == "": // could not be read before
				r.Event = "baseline"
			case old.sha != l.sha:
				r.Event, r.Was = "changed", old.sha
				if why := signerChange(old.asm, l.asm); why != "" {
					r.Note = why
				} else if old.mode != l.mode {
					r.Note = "permissions also changed from " + old.mode + " to " + l.mode
				}
			case old.mode != l.mode:
				r.Event, r.Was = "permissions", old.mode
			case old.bad:
				r.Event, r.Note = "baseline", "readable again, with the same content"
			default:
				continue
			}
			out = append(out, r)
		}
	}
	for s := range c.specs {
		if !slices.Contains(specs, s) {
			out = append(out, ConfigRecord{Event: map[bool]string{false: "unwatch", true: "unwatch-app"}[s.app], Path: s.path})
			for p := range c.files {
				if !seen[p] && s.covers(p) {
					seen[p] = true
				}
			}
		}
	}
	for p, f := range c.files {
		if !seen[p] && !f.gone {
			out = append(out, ConfigRecord{Event: "removed", Path: p, Was: f.sha})
		}
	}
	slices.SortStableFunc(out, func(a, b ConfigRecord) int {
		first := func(r ConfigRecord) int {
			if strings.HasPrefix(r.Event, "watch") || strings.HasPrefix(r.Event, "unwatch") {
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(first(a), first(b)), strings.Compare(a.Path, b.Path))
	})
	return out, problem
}

// watched is a path to look at, for configuration or for program files.
type watched struct {
	path string
	app  bool
}

func (w watched) covers(p string) bool {
	spec := w.path
	if spec == p {
		return true
	}
	if w.app != isProgram(p) {
		return false
	}
	if ok, _ := filepath.Match(spec, p); ok {
		return true
	}
	return strings.HasPrefix(p, strings.TrimRight(spec, `/\`)+string(filepath.Separator))
}

// ScanConfigs compares every watched file with the history now.
func (e *Engine) ScanConfigs() {
	e.guardLists()
	c := &e.cfg
	set := e.Settings()
	var specs []watched
	for _, p := range set.ConfigPaths {
		specs = append(specs, watched{p, false})
	}
	for _, p := range set.AppPaths {
		specs = append(specs, watched{p, true})
	}
	c.scan.Lock()
	defer c.scan.Unlock()
	if len(specs) == 0 && len(c.specs) == 0 && c.stat == fileStamp(e.chainPath()) && c.told == len(c.recs) {
		return
	}
	if c.stat != fileStamp(e.chainPath()) { // someone else wrote to the history
		c.mu.Lock()
		err := e.loadChain()
		if err != nil {
			c.problem = "The history cannot be read: " + err.Error()
		}
		c.mu.Unlock()
		if err != nil {
			return
		}
	}
	diff, problem := e.compare(specs)
	if len(diff) > 0 {
		// Editors and deployments take a moment. Record where they end up.
		select {
		case <-e.ctx.Done():
		case <-time.After(settleTime):
		}
		diff, problem = e.compare(specs)
	}
	c.mu.Lock()
	if err := e.extend(diff); err != nil {
		problem = "The history cannot be written: " + err.Error()
		e.Warn(problem)
	}
	c.problem, c.checked = problem, time.Now().UnixMilli()
	news := configAlerts(c.recs[c.told:], &set)
	c.told = len(c.recs)
	c.mu.Unlock()
	for _, a := range news {
		if e.notify != nil {
			e.notify(&a)
		}
	}
	if len(diff) > 0 {
		e.publish()
	}
}

var settleTime = time.Second

func (e *Engine) watchConfigs() {
	defer e.bg.Done()
	for {
		t := time.Now()
		e.ScanConfigs()
		// Large folders on slow disks are looked at less often.
		wait := max(configEvery, 30*(time.Since(t)-settleTime))
		select {
		case <-e.ctx.Done():
			return
		case <-e.cfg.kick:
		case <-time.After(wait):
		}
	}
}

// WatchConfig adds or removes a file, pattern or folder with configuration.
func (e *Engine) WatchConfig(path string, on bool) error { return e.watch(path, false, on) }

// WatchApp adds or removes the folder of an application.
func (e *Engine) WatchApp(path string, on bool) error { return e.watch(path, true, on) }

func (e *Engine) watch(path string, app, on bool) error {
	path = strings.Trim(strings.TrimSpace(path), `"`)
	s := e.Settings()
	list, find, none := &s.ConfigPaths, expandConfig, "no configuration files were found there"
	if app {
		list, find, none = &s.AppPaths, expandApp, "no .dll or .exe files were found there"
	}
	*list = slices.Clone(*list)
	if on {
		if !filepath.IsAbs(path) {
			return errors.New("enter the full path, starting from the root or drive")
		}
		path = filepath.Clean(path)
		l, err := find(path)
		if len(l) == 0 {
			if err != nil {
				return err
			}
			return errors.New(none)
		}
		if slices.Contains(*list, path) {
			return errors.New("this path is already being watched")
		}
		*list = append(*list, path)
	} else {
		*list = slices.DeleteFunc(*list, func(p string) bool { return p == path })
	}
	if err := e.saveSettings(s); err != nil {
		return err
	}
	e.ScanConfigs()
	return nil
}

// configAlerts turns records into alerts. Changes found together, as after a
// release, are one alert. Being made from the history, alerts survive
// restarts and cannot be lost without breaking the chain.
func configAlerts(recs []ConfigRecord, set *Settings) []Alert {
	own := set.OwnPrograms
	var out []Alert
	for i := 0; i < len(recs); {
		j := i
		var hit []ConfigRecord
		tampered := false
		if a, ok := programAlert(recs[i:], own); ok && set.tune(&a) {
			out = append(out, a)
		}
		if a, ok := replacedAlert(recs[i:], own); ok && set.tune(&a) {
			out = append(out, a)
		}
		for k := i; k < len(recs) && recs[k].Time == recs[i].Time; k++ {
			if a, ok := signinAlert(&recs[k]); ok {
				out = append(out, a)
			}
		}
		for k := i; k < len(recs) && recs[k].Time == recs[i].Time; k++ {
			if a, ok := listAlert(&recs[k]); ok && set.tune(&a) {
				out = append(out, a)
			}
		}
		for ; j < len(recs) && recs[j].Time == recs[i].Time; j++ {
			switch recs[j].Event {
			case "tampered":
				tampered = true
				hit = append(hit, recs[j])
			case "changed", "added", "removed", "permissions", "unreadable":
				if isProgram(recs[j].Path) {
					continue
				}
				hit = append(hit, recs[j])
			}
		}
		i = j
		if len(hit) == 0 {
			continue
		}
		a := Alert{Rules: []string{"config"}, ID: hit[0].Hash[:16], SourceName: "Configuration files", Kind: "config", Metric: "config", Severity: "warning", Start: hit[0].at(), Peak: float64(len(hit)), Evidence: []string{},
			Advice: "If this was not your own change, compare the file with your backup and find out who can write to it. The history keeps the hash of every version, so you can check which backup matches."}
		a.Last = a.Start
		verbs := map[string]string{"changed": "changed", "added": "is new", "removed": "was removed", "permissions": "has new permissions", "unreadable": "can no longer be read", "tampered": "was tampered with"}
		if tampered {
			hit = slices.DeleteFunc(hit, func(r ConfigRecord) bool { return r.Event != "tampered" })
			a.Rules = []string{"history"}
			a.Severity, a.Title = "critical", "The history of configuration changes was altered"
			a.Detail = "The records no longer form an unbroken chain: " + hit[0].Note + "."
			a.Advice = "Only the monitor writes this file. Unless you edited or restored it yourself, treat the computer as compromised: check who had access, and compare all configuration files with a backup."
		} else if len(hit) == 1 {
			r := hit[0]
			a.Path = r.Path
			a.Title = "Configuration file " + verbs[r.Event] + ": " + filepath.Base(r.Path)
			a.Detail = r.Path + " " + verbs[r.Event] + "."
		} else {
			a.Title = fmt.Sprintf("%d configuration files changed", len(hit))
			a.Detail = "These changes were found at the same moment."
		}
		for _, r := range hit {
			if len(a.Evidence) == 6 {
				a.Evidence = append(a.Evidence, fmt.Sprintf("and %d more, listed under Config files", len(hit)-6))
				break
			}
			switch r.Event {
			case "tampered":
				a.Evidence = append(a.Evidence, "Found: "+r.Note)
				continue
			case "changed":
				t := fmt.Sprintf("%s: SHA-256 went from %s to %s, now %s", r.Path, r.Was[:12], r.SHA256[:12], size(r.Size))
				if r.Note != "" {
					t += "; " + r.Note
				}
				a.Evidence = append(a.Evidence, t)
				if opened(r.Note, r.Mode) {
					a.Severity = "critical"
				}
			case "permissions":
				a.Evidence = append(a.Evidence, fmt.Sprintf("%s: from %s to %s", r.Path, r.Was, r.Mode))
				if opened(r.Event, r.Mode) && !opened(r.Event, r.Was) {
					a.Severity = "critical"
				}
			case "unreadable":
				a.Evidence = append(a.Evidence, r.Path+": "+r.Note)
			default:
				t := r.Path + " " + verbs[r.Event]
				if r.Note != "" {
					t += ", " + r.Note
				}
				a.Evidence = append(a.Evidence, t)
			}
		}
		if a.Severity == "critical" && !tampered {
			a.Evidence = append(a.Evidence, "Every user of the computer can now write to it")
		}
		if set.tune(&a) {
			out = append(out, a)
		}
	}
	if len(out) > 500 {
		out = out[len(out)-500:]
	}
	return out
}

// opened says whether a permission change let everyone write to a file.
func opened(note, mode string) bool { return note != "" && len(mode) == 10 && mode[8] == 'w' }

// ConfigAlerts lists alerts about configuration files in [from, to), newest
// first.
func (e *Engine) ConfigAlerts(from, to int64) []Alert {
	e.cfg.mu.Lock()
	l := slices.Clone(e.cfg.alerts)
	e.cfg.mu.Unlock()
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := []Alert{}
	for i := len(l) - 1; i >= 0; i-- {
		if a := l[i]; a.Start >= from && a.Start < to {
			_, a.Acked = e.acks[a.ID]
			out = append(out, a)
		}
	}
	return out
}

// ConfigFile is a watched file as the interface shows it.
type ConfigFile struct {
	Path    string    `json:"path"`
	SHA256  string    `json:"sha256"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	State   string    `json:"state"` // ok, removed, unreadable
	Since   int64     `json:"since"`
	Changed int64     `json:"changed"` // ms, or 0 if it never did
	Asm     *asm.Info `json:"asm"`
	Verdict string    `json:"verdict"` // for program files: altered, unsigned, own, named, signed
}

// ConfigState is everything about watched configuration files.
type ConfigState struct {
	Paths   []string       `json:"paths"`
	Apps    []string       `json:"apps"`
	Own     []string       `json:"own"`
	Suggest []string       `json:"suggest"`
	Files   []ConfigFile   `json:"files"`
	Records []ConfigRecord `json:"records"` // newest first
	Chain   ChainReport    `json:"chain"`
	Problem string         `json:"problem"`
	Checked int64          `json:"checked"`
	File    string         `json:"file"`
}

// Configs returns what is watched and its history.
func (e *Engine) Configs() ConfigState {
	set := e.Settings()
	own := set.OwnPrograms
	st := ConfigState{Paths: set.ConfigPaths, Apps: set.AppPaths, Own: own, Suggest: []string{}, Files: []ConfigFile{}, Records: []ConfigRecord{}, File: e.chainPath()}
	for _, p := range usualConfigs() {
		if !slices.Contains(st.Paths, p) {
			st.Suggest = append(st.Suggest, p)
		}
	}
	c := &e.cfg
	c.mu.Lock()
	defer c.mu.Unlock()
	st.Chain, st.Problem, st.Checked = c.rep, c.problem, c.checked
	st.Chain.Breaks = slices.Clone(c.rep.Breaks)
	for p, f := range c.files {
		x := ConfigFile{p, f.sha, f.size, f.mode, "ok", f.since, f.last, f.asm, verdict(p, f.asm, own)}
		if f.gone {
			x.State = "removed"
		} else if f.bad {
			x.State = "unreadable"
		}
		st.Files = append(st.Files, x)
	}
	slices.SortFunc(st.Files, func(a, b ConfigFile) int {
		return cmp.Or(cmp.Compare(b.Changed, a.Changed), strings.Compare(a.Path, b.Path))
	})
	for i := len(c.recs) - 1; i >= 0 && len(st.Records) < shownRecords; i-- {
		st.Records = append(st.Records, c.recs[i])
	}
	return st
}

// usualConfigs lists the usual places that exist on this computer.
func usualConfigs() []string {
	l := []string{"/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/caddy", "/etc/haproxy", "/etc/traefik", "/etc/lighttpd", "/etc/php", "/etc/php.ini", "/etc/tomcat", "/usr/local/etc/nginx", "/usr/local/etc/httpd", "/opt/homebrew/etc/nginx", "/opt/homebrew/etc/httpd", "/var/www"}
	if runtime.GOOS == "windows" {
		l = []string{`C:\Windows\System32\inetsrv\config\applicationHost.config`, `C:\inetpub\wwwroot`, `C:\nginx\conf`, `C:\Apache24\conf`, `C:\xampp\apache\conf`, `C:\xampp\php\php.ini`}
	}
	out := []string{}
	for _, p := range l {
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}
