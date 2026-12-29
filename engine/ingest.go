package engine

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"webtrafficmonitor/parse"
)

const (
	headMax   = 1024
	blockSize = 512 << 10
	maxLine   = 1 << 20
	future    = 48 * hourMS // timestamps further ahead than this are mistakes
)

type job struct {
	text   string
	parser parse.Parser
	n      int64
	fields string
	out    chan parsed
}

// lostLine counts lines that say too little to be stored.
type lostLine struct {
	at int64 // time of the request before them, or 0
	n  int
	ex string
}

type parsed struct {
	recs   []parse.Record
	agents []string
	bad    int
	lost   []lostLine
	badEx  string
	lines  int
	name   string
}

func (j *job) run(o parse.Options) parsed {
	p := parsed{}
	pr := j.parser
	lines := strings.Split(j.text, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	for try := 0; ; try++ {
		p = parsed{recs: make([]parse.Record, 0, len(lines))}
		if pr != nil {
			p.name = pr.Name()
		}
		cache := map[string]string{}
		limit := time.Now().UnixMilli() + future
		for _, l := range lines {
			l = strings.TrimSuffix(l, "\r")
			if l == "" || l[0] == '#' {
				continue
			}
			p.lines++
			var r parse.Record
			if pr == nil || !pr.Parse(l, &r) || r.Time > limit {
				p.bad++
				if p.badEx == "" {
					p.badEx = clip(parse.MaskText(clip(l, 1000)), 300)
				}
				if pr == nil {
					continue
				}
				near := int64(0)
				if n := len(p.recs); n > 0 {
					near = p.recs[n-1].Time
				}
				if !parse.Salvage(l, near, &r) || r.Time > limit {
					if n := len(p.lost); n > 0 && p.lost[n-1].at == near {
						p.lost[n-1].n++
					} else {
						p.lost = append(p.lost, lostLine{near, 1, clip(parse.MaskText(clip(l, 1000)), 300)})
					}
					continue
				}
			}
			parse.Classify(&r)
			a, ok := cache[r.UA]
			if !ok {
				a = parse.Agent(r.UA)
				cache[r.UA] = a
			}
			p.recs = append(p.recs, r)
			p.agents = append(p.agents, a)
		}
		// The format changed part way through the file.
		if try == 0 && p.bad >= 10 && p.bad*2 > p.lines {
			i := min(len(lines), 200)
			if np, _ := parse.Detect(lines[len(lines)-i:], o); np != nil {
				pr = np
				continue
			}
		}
		return p
	}
}

// consume reads rd to the end and stores its requests. final says that no
// more data will come, so a last line without a newline is complete.
func (e *Engine) consume(ctx context.Context, s *Source, cur *Cursor, rd io.Reader, final bool) error {
	e.mu.RLock()
	opt := parse.Options{Format: s.Format, Forwarded: s.Forwarded}
	for _, x := range s.Proxies {
		if p, err := parse.ParseProxy(x); err == nil {
			opt.Proxies = append(opt.Proxies, p)
		}
	}
	fields := cur.Fields
	live := len(s.Paths) > 0
	e.mu.RUnlock()
	var parser parse.Parser
	if fields != "" {
		parser, _ = parse.Detect([]string{fields}, opt)
	}

	sem := make(chan *job, runtime.NumCPU()*2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for j := range sem {
			p := <-j.out
			e.apply(s, cur, j, p, live)
		}
	}()
	send := func(text []byte) {
		if len(text) == 0 {
			return
		}
		if parser == nil {
			sample := strings.Split(string(text[:min(len(text), 64<<10)]), "\n")
			for i := range sample {
				sample[i] = strings.TrimSuffix(sample[i], "\r")
			}
			if len(sample) > 1 { // the last line may be cut short
				sample = sample[:len(sample)-1]
			}
			if fields != "" {
				sample = append([]string{fields}, sample...)
			}
			parser, _ = parse.Detect(sample[:min(len(sample), 200)], opt)
		}
		j := &job{string(text), parser, int64(len(text)), fields, make(chan parsed, 1)}
		sem <- j
		go func() { j.out <- j.run(opt) }()
	}

	buf := make([]byte, blockSize)
	var carry []byte
	skipping := false
	dropped := int64(0) // bytes of an overlong line that are not kept
	var rerr error
	for rerr == nil && ctx.Err() == nil {
		var n int
		n, rerr = io.ReadFull(rd, buf)
		if n == 0 {
			break
		}
		data := buf[:n]
		cut := bytes.LastIndexByte(data, '\n')
		if cut < 0 {
			if !skipping {
				carry = append(carry, data...)
			} else {
				dropped += int64(n)
			}
			if len(carry) > maxLine { // not a log line; drop it but keep the position
				skipping, dropped, carry = true, int64(len(carry)), nil
			}
			continue
		}
		block := append(carry, data[:cut+1]...)
		carry = append([]byte(nil), data[cut+1:]...)
		if skipping {
			i := bytes.IndexByte(block, '\n')
			e.mu.Lock()
			cur.Offset += dropped + int64(i+1)
			s.lose(0, 1, "a line longer than 1 MB")
			s.Lines++
			s.Skipped++
			e.mu.Unlock()
			block, skipping, dropped = block[i+1:], false, 0
		}
		// A W3C #Fields line changes the columns of what follows.
		for {
			i := bytes.Index(block, []byte("#Fields:"))
			if i < 0 || i > 0 && block[i-1] != '\n' {
				break
			}
			send(block[:i])
			end := i + bytes.IndexByte(block[i:], '\n')
			fields = strings.TrimSpace(string(block[i:end]))
			parser, _ = parse.Detect([]string{fields}, opt)
			j := &job{string(block[i : end+1]), parser, int64(end + 1 - i), fields, make(chan parsed, 1)}
			j.out <- parsed{}
			sem <- j
			block = block[end+1:]
		}
		send(block)
	}
	if final && len(carry) > 0 && !skipping && ctx.Err() == nil {
		send(carry)
	}
	close(sem)
	<-done
	if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
		rerr = nil
	}
	return errors.Join(rerr, ctx.Err())
}

// lose notes lines that could not be read, in the minute they came in.
func (s *Source) lose(at int64, n int, example string) {
	if at == 0 {
		at = s.newest
	}
	if h := s.hours[at/hourMS]; h != nil {
		m := h.Min[at/minuteMS%60]
		if m == nil {
			m = &Minute{D: &Dims{}}
			h.Min[at/minuteMS%60] = m
		}
		m.unread(n, example)
	}
	if s.det != nil && at/minuteMS < s.det.next {
		s.stale = true
	}
}

func (e *Engine) apply(s *Source, cur *Cursor, j *job, p parsed, live bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now().UnixMilli()
	for i := range p.recs {
		r := &p.recs[i]
		e.add(s, r, p.agents[i])
		if live && r.Time > now-300_000 {
			sec := r.Time / 1000
			u := s.pulse[sec]
			if u == nil {
				u = &Pulse{T: sec * 1000}
				s.pulse[sec] = u
				if len(s.pulse) > 400 {
					for k := range s.pulse {
						if k < now/1000-300 {
							delete(s.pulse, k)
						}
					}
				}
			}
			u.Req++
			if r.Status >= 400 {
				u.Err++
			}
			seq := int64(1)
			if n := len(e.recent); n > 0 {
				seq = e.recent[n-1].Seq + 1
			}
			e.recent = append(e.recent, Live{Seq: seq, Source: s.ID, Record: *r})
			if len(e.recent) > 1000 {
				e.recent = append([]Live(nil), e.recent[len(e.recent)-300:]...)
			}
		}
	}
	for _, l := range p.lost {
		s.lose(l.at, l.n, l.ex)
	}
	s.Lines += int64(p.lines)
	s.Skipped += int64(p.bad)
	if p.badEx != "" {
		s.BadLine = p.badEx
	}
	if p.name != "" && len(p.recs) > 0 {
		s.Detected = p.name
	}
	cur.Offset += j.n
	cur.Fields = j.fields
}

// MaxImport is how much one log file may hold once it is unpacked. A small
// file can be made to unpack to almost any size.
var MaxImport int64 = 20 << 30

type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(b []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		if n, err := io.ReadFull(c.r, one[:]); n == 0 {
			return 0, err
		}
		return 0, fmt.Errorf("it holds more than %d GB; split it, or raise the limit with -max-import", MaxImport>>30)
	}
	n, err := c.r.Read(b[:min(int64(len(b)), c.left)])
	c.left -= int64(n)
	return n, err
}

// decompress looks at the first bytes to see whether rd is compressed.
func decompress(rd io.Reader) (io.Reader, bool, error) {
	br := bufio.NewReaderSize(rd, 64<<10)
	h, _ := br.Peek(4)
	switch {
	case len(h) >= 2 && h[0] == 0x1f && h[1] == 0x8b:
		z, err := gzip.NewReader(br)
		if err != nil {
			return nil, true, err
		}
		return &capped{z, MaxImport}, true, nil
	case len(h) >= 3 && string(h[:3]) == "BZh":
		return &capped{bzip2.NewReader(br), MaxImport}, true, nil
	case len(h) >= 4 && string(h) == "PK\x03\x04":
		return nil, false, errors.New("zip archives are not supported; extract the log first")
	}
	return br, false, nil
}

func (c *Cursor) matches(head []byte) bool {
	return c.HeadLen > 0 && c.HeadLen <= len(head) && hash64(string(head[:c.HeadLen])) == c.Head
}

func readHead(path string) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	rd, _, err := decompress(f)
	if err != nil {
		return nil
	}
	b := make([]byte, headMax)
	n, _ := io.ReadFull(rd, b)
	return b[:n]
}

// cursorFor finds how far this content was read before, under any name.
func (s *Source) cursorFor(path string, head []byte) *Cursor {
	for _, c := range s.Cursors {
		if c.Path == path && c.matches(head) {
			return c
		}
	}
	for _, c := range s.Cursors {
		if c.Path != path && c.matches(head) && (c.HeadLen == headMax || !c.matches(readHead(c.Path))) {
			return c
		}
	}
	return nil
}

// readFile reads what is new in one file.
func (e *Engine) readFile(ctx context.Context, s *Source, path string, final bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.IsDir() {
		return fmt.Errorf("%s is a folder; add /* to follow the files in it", path)
	}
	if st.Size() == 0 {
		return nil
	}
	rd, packed, err := decompress(f)
	if err != nil {
		return err
	}
	head := make([]byte, headMax)
	n, _ := io.ReadFull(rd, head)
	head = head[:n]

	e.mu.Lock()
	cur := s.cursorFor(path, head)
	if cur != nil && !packed && cur.Offset > st.Size() { // its end was cut off
		s.logTrouble("cut", path, fmt.Sprintf("%s lost its end: %s had been read, and now it holds %s. The requests are still stored here.", path, size(cur.Offset), size(st.Size())))
		cur.Offset = st.Size()
	}
	var rotated *Cursor
	if cur == nil {
		for _, c := range s.Cursors {
			if c.Path == path {
				rotated = c
			}
		}
		cur = &Cursor{}
		s.Cursors = append(s.Cursors, cur)
		if len(s.Cursors) > 2000 {
			s.Cursors = slices.Clone(s.Cursors[len(s.Cursors)-1500:])
		}
	}
	cur.Path = path
	if cur.HeadLen < len(head) {
		cur.HeadLen, cur.Head = len(head), hash64(string(head))
	}
	off := cur.Offset
	e.mu.Unlock()

	if rotated != nil && !e.drain(ctx, s, rotated) && rotated.Offset > 0 && ctx.Err() == nil {
		e.mu.Lock()
		s.logTrouble("replaced", path, fmt.Sprintf("%s was emptied or replaced, and its earlier content is in no other file next to it. Entries written just before that may be missing here.", path))
		e.mu.Unlock()
	}
	if packed {
		rd = io.MultiReader(bytes.NewReader(head), rd)
		if _, err := io.CopyN(io.Discard, rd, off); err != nil && err != io.EOF {
			return err
		}
	} else {
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			return err
		}
		rd = f
	}
	if err := e.consume(ctx, s, cur, rd, packed || final); err != nil {
		return err
	}
	e.mu.Lock()
	cur.Size, cur.MTime = st.Size(), st.ModTime().UnixNano()
	e.mu.Unlock()
	return nil
}

// drain reads the last lines of a file that was renamed by log rotation.
// It says whether that file was found.
func (e *Engine) drain(ctx context.Context, s *Source, c *Cursor) bool {
	dir, base := filepath.Split(c.Path)
	stem, _, _ := strings.Cut(base, ".")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, x := range ents {
		p := filepath.Join(dir, x.Name())
		if x.IsDir() || p == c.Path || !strings.HasPrefix(x.Name(), stem) || !c.matches(readHead(p)) {
			continue
		}
		if err := e.readFile(ctx, s, p, true); err != nil && ctx.Err() == nil {
			e.Warn(fmt.Sprintf("%s: %v", p, err))
		}
		return true
	}
	return false
}

func (e *Engine) follow(s *Source) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(s.Paths) == 0 || e.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(e.ctx)
	s.cancel = cancel
	s.busy++
	s.wg.Add(1)
	go e.tail(ctx, s, slices.Clone(s.Paths))
}

func (e *Engine) unfollow(s *Source) {
	e.mu.Lock()
	c := s.cancel
	s.cancel = nil
	e.mu.Unlock()
	if c != nil {
		c()
		s.wg.Wait()
	}
}

type fileInfo struct {
	path        string
	size, mtime int64
}

// listFiles expands patterns, oldest file first.
func listFiles(paths []string) []fileInfo {
	var out []fileInfo
	seen := map[string]bool{}
	for _, p := range paths {
		m := []string{p}
		if strings.ContainsAny(p, "*?[") {
			m, _ = filepath.Glob(p)
		}
		for _, f := range m {
			if st, err := os.Stat(f); err == nil && !st.IsDir() && !seen[f] {
				seen[f] = true
				out = append(out, fileInfo{f, st.Size(), st.ModTime().UnixNano()})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b fileInfo) int {
		if a.mtime < b.mtime {
			return -1
		} else if a.mtime > b.mtime {
			return 1
		}
		return strings.Compare(a.path, b.path)
	})
	return out
}

// tail polls the source's files. Files are opened only while being read, so
// the web server can rotate them freely, on Windows too.
func (e *Engine) tail(ctx context.Context, s *Source, paths []string) {
	defer s.wg.Done()
	first := true
	defer func() {
		if first {
			e.mu.Lock()
			s.busy--
			e.mu.Unlock()
		}
	}()
	seen := map[string]fileInfo{}
	e.mu.RLock()
	for _, c := range s.Cursors {
		if c.Size > 0 {
			seen[c.Path] = fileInfo{c.Path, c.Size, c.MTime}
		}
	}
	e.mu.RUnlock()
	for {
		files := listFiles(paths)
		problem := ""
		if len(files) == 0 {
			problem = "No file matches " + strings.Join(paths, ", ")
		}
		for _, f := range files {
			if seen[f.path] == f {
				continue
			}
			if err := e.readFile(ctx, s, f.path, false); err != nil {
				if ctx.Err() != nil {
					return
				}
				problem = err.Error()
				continue
			}
			seen[f.path] = f
		}
		e.mu.Lock()
		s.files, s.problem = len(files), problem
		s.watchReading(problem, strings.Join(paths, ", "))
		if first {
			s.busy--
		}
		e.mu.Unlock()
		if first {
			first = false
			e.settle(s)
			e.detectAll(s)
			e.publish()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// ImportResult says what an import did.
type ImportResult struct {
	Source   string `json:"source"`
	Added    int64  `json:"added"`
	Skipped  int64  `json:"skipped"`
	Already  bool   `json:"already"` // nothing new: the file was read before
	BadLine  string `json:"badLine"`
	Detected string `json:"detected"`
}

// Import reads past logs into a source. Each of names gets its reader from
// open. Detection runs once at the end.
func (e *Engine) Import(ctx context.Context, s *Source, names []string, open func(string) (io.ReadCloser, error)) (ImportResult, error) {
	e.mu.Lock()
	s.busy++
	lines, skipped := s.Lines, s.Skipped
	e.mu.Unlock()
	var err error
	already := len(names) > 0
	for _, n := range names {
		var a bool
		a, err = e.importOne(ctx, s, n, open)
		already = already && a
		if err != nil {
			err = fmt.Errorf("%s: %w", filepath.Base(n), err)
			break
		}
	}
	e.mu.Lock()
	s.busy--
	r := ImportResult{s.ID, s.Lines - lines - (s.Skipped - skipped), s.Skipped - skipped, already, "", s.Detected}
	if r.Skipped > 0 {
		r.BadLine = s.BadLine
	}
	e.mu.Unlock()
	e.settle(s)
	e.detectAll(s)
	e.publish()
	return r, errors.Join(err, e.Checkpoint())
}

func (e *Engine) importOne(ctx context.Context, s *Source, name string, open func(string) (io.ReadCloser, error)) (bool, error) {
	f, err := open(name)
	if err != nil {
		return false, err
	}
	defer f.Close()
	rd, packed, err := decompress(f)
	if err != nil {
		return false, err
	}
	if !packed {
		rd = &capped{rd, MaxImport}
	}
	head := make([]byte, headMax)
	n, _ := io.ReadFull(rd, head)
	head = head[:n]
	if n == 0 {
		return false, errors.New("the file is empty")
	}
	e.mu.Lock()
	cur := s.cursorFor(name, head)
	if cur == nil {
		cur = &Cursor{Path: name}
		s.Cursors = append(s.Cursors, cur)
	}
	if cur.HeadLen < n {
		cur.HeadLen, cur.Head = n, hash64(string(head))
	}
	off := cur.Offset
	e.mu.Unlock()
	rd = io.MultiReader(bytes.NewReader(head), rd)
	if _, err := io.CopyN(io.Discard, rd, off); err != nil && err != io.EOF {
		return false, err
	}
	err = e.consume(ctx, s, cur, rd, true)
	e.mu.RLock()
	defer e.mu.RUnlock()
	return off > 0 && cur.Offset == off, err
}

// Peek returns the first lines of a log file, compressed or not.
func Peek(path string, n int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rd, _, err := decompress(f)
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(rd)
	sc.Buffer(nil, maxLine)
	var out []string
	for len(out) < n && sc.Scan() {
		out = append(out, sc.Text())
	}
	return out, sc.Err()
}
