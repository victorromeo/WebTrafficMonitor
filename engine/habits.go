package engine

import (
	"encoding/gob"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// What is normal is learned from visitors, so visitors could teach the
// monitor something wrong on purpose. Once a habit is known, it only changes
// when several networks agree over more than a day, and the change is told.

const (
	habitTime = 24 * hourMS
	adminTime = 72 * hourMS
	maxEvents = 300
)

// crowd identifies who sent a request for the purpose of changing a habit.
// One network counts once, because one person can have a whole network of
// addresses. Private addresses count one by one: they are a site's own.
func crowd(ip string) uint32 {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return uint32(hash64(ip))
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() {
		return uint32(hash64(ip))
	}
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, _ := a.Prefix(bits)
	return uint32(hash64(p.String()))
}

// Drift collects who breaks a habit in the same way.
type Drift struct {
	Nets  []uint32
	Since int64 // ms
}

// add says whether enough networks did it for long enough.
func (d *Drift) add(ip string, at int64, nets int, span int64) bool {
	if d.Since == 0 || at < d.Since {
		d.Since = at
	}
	d.Nets = note(d.Nets, crowd(ip), nets)
	return len(d.Nets) >= nets && at-d.Since >= span
}

// Event is something that happened to a source outside the traffic itself:
// a habit that changed, or a log that could not be read. It is kept, so that
// its alert survives a new examination of the history and a restart.
type Event struct {
	Time     int64 // ms
	Rule     string
	Severity string
	Title    string
	Detail   string
	Advice   string
	Path     string
	Told     bool
}

func (s *Source) event(x Event) {
	x.Path, x.Detail = strings.Clone(x.Path), strings.Clone(x.Detail)
	if len(s.Events) >= maxEvents {
		s.Events = slices.Delete(s.Events, 0, len(s.Events)-maxEvents+1)
	}
	s.Events = append(s.Events, x)
	s.fresh = true
}

func (s *Source) habitChanged(at int64, page, detail string, severity string) {
	s.event(Event{Time: at, Rule: "habit", Severity: severity, Path: page, Title: "The monitor changed what it considers normal", Detail: detail,
		Advice: "If this fits a change you made to the site, there is nothing to do. If not, look at the requests for this page: someone may be teaching the monitor to overlook them."})
}

// eventAlerts turns the events of a source into alerts. Call with the lock
// held.
func (e *Engine) eventAlerts(s *Source) {
	s.alerts = slices.DeleteFunc(s.alerts, func(a *Alert) bool { return a.event })
	for i := range s.Events {
		x := &s.Events[i]
		a := &Alert{Rules: []string{x.Rule}, Source: s.ID, SourceName: s.Name, Kind: x.Rule, Metric: "requests", Severity: x.Severity, Title: x.Title, Detail: x.Detail, Advice: x.Advice, Path: x.Path,
			Start: x.Time, Last: x.Time, Peak: 1, Evidence: []string{}, event: true}
		if !e.set.tune(a) {
			continue
		}
		a.key = "event:" + x.Rule + x.Path + x.Title
		a.ID = alertID(s.ID, a.key, x.Time)
		a.Grade = grade(a)
		_, a.Acked = e.acks[a.ID]
		s.alerts = append(s.alerts, a)
		if !x.Told && s.busy == 0 {
			x.Told = true
			if len(s.Paths) > 0 && e.notify != nil && time.Now().UnixMilli()-x.Time < hourMS {
				c := *a
				e.notify(&c)
			}
		}
	}
	s.fresh = false
}

// ---- keeping what was learned ----

// learned is what a source knows about its normal traffic. Without it, every
// restart would be a time in which nothing seems strange.
type learned struct {
	Version int
	Shapes  Shapes
	Posture Posture
	Stack   Stack
}

const learnedVersion = 1

func (e *Engine) learnedPath(s *Source) string { return filepath.Join(e.srcDir(s), "learned.gob") }

// saveLearned must be called with the lock held.
func (e *Engine) saveLearned(s *Source) {
	if s.Stack.N == 0 {
		return
	}
	err := os.MkdirAll(e.srcDir(s), 0o700)
	if err == nil {
		err = atomicWrite(e.learnedPath(s), func(f *os.File) error {
			return gob.NewEncoder(f).Encode(&learned{learnedVersion, s.Shapes, s.Posture, s.Stack})
		})
	}
	if err != nil {
		e.Warn("could not save what was learned about " + s.Name + ": " + err.Error())
	}
}

func (e *Engine) loadLearned(s *Source) {
	f, err := os.Open(e.learnedPath(s))
	if err != nil {
		return
	}
	defer f.Close()
	var l learned
	if err := gob.NewDecoder(f).Decode(&l); err != nil || l.Version != learnedVersion {
		if err != nil {
			e.Warn("what was learned about " + s.Name + " could not be read, so it is learned again: " + err.Error())
		}
		return
	}
	s.Shapes, s.Posture, s.Stack = l.Shapes, l.Posture, l.Stack
}
