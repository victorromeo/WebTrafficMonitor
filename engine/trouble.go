package engine

import (
	"fmt"
	"slices"
	"time"
)

// A monitor that lost its log looks exactly like a quiet day, so problems
// with the log itself are alerts too.

const (
	readTime  = 2 * minuteMS    // how long a log may be missing, as during rotation
	quietTime = hourMS          // the shortest silence worth telling
	quietDays = 2 * 24 * hourMS // history needed to know what is usual
)

type trouble struct {
	since int64 // ms, when reading began to fail
	ever  bool  // it could be read since the start
	told  bool
}

var troubles = map[string]Event{
	"gone":     {Severity: "critical", Title: "A log can no longer be read", Advice: "Check that the file exists, that the web server still writes to it, and that the monitor may read it. Until then this site is not monitored."},
	"missing":  {Severity: "warning", Title: "A log cannot be read", Advice: "Check the path under Sources and the permissions of the file. This site is not monitored until it can be read."},
	"cut":      {Severity: "critical", Title: "Lines were removed from the end of a log", Advice: "Web servers only add to a log. Unless you did this, someone may be removing traces: compare the last stored requests with the file."},
	"replaced": {Severity: "warning", Title: "A log was emptied or replaced", Advice: "If your log rotation moves old logs to another folder or deletes them at once, this is expected; let it keep the last one in the same folder. If not, someone may be removing traces."},
	"silent":   {Severity: "warning", Title: "A log has been silent for unusually long", Advice: "Check that the site is reachable and that the web server is still writing this log."},
}

// logTrouble records a problem with a log, at most once a day for each kind
// and file. Call with the lock held.
func (s *Source) logTrouble(kind, path, detail string) {
	now := time.Now().UnixMilli()
	x := troubles[kind]
	if slices.ContainsFunc(s.Events, func(o Event) bool {
		return o.Rule == "log" && o.Title == x.Title && o.Path == path && now-o.Time < 24*hourMS
	}) {
		return
	}
	x.Time, x.Rule, x.Path, x.Detail = now, "log", path, detail
	s.event(x)
}

// watchReading is told after every look whether the log could be read.
func (s *Source) watchReading(problem, paths string) {
	t := &s.trouble
	if problem == "" {
		*t = trouble{ever: true}
		return
	}
	now := time.Now().UnixMilli()
	if t.since == 0 {
		t.since = now
	}
	if t.told || now-t.since < readTime {
		return
	}
	t.told = true
	kind := "missing"
	if t.ever || s.newest > 0 {
		kind = "gone"
	}
	s.logTrouble(kind, paths, problem+".")
}

// longestQuiet is the longest stretch without a request in stored history.
func (s *Source) longestQuiet() int64 {
	hours := make([]int64, 0, len(s.hours))
	for h := range s.hours {
		hours = append(hours, h)
	}
	slices.Sort(hours)
	last, most := int64(0), int64(0)
	for _, h := range hours {
		for i, m := range s.hours[h].Min {
			if m == nil || m.Req == 0 {
				continue
			}
			t := h*60 + int64(i)
			if last > 0 {
				most = max(most, t-last)
			}
			last = t
		}
	}
	return most * minuteMS
}

// watchSilence looks for followed logs that have been silent for much longer
// than they ever were.
func (e *Engine) watchSilence(now int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.sources {
		quiet := now - s.newest
		if len(s.Paths) == 0 || s.busy > 0 || s.newest == 0 || quiet < quietTime || s.newest-s.oldest < quietDays {
			continue
		}
		if slices.ContainsFunc(s.Events, func(x Event) bool {
			return x.Rule == "log" && x.Title == troubles["silent"].Title && x.Time > s.newest
		}) || slices.ContainsFunc(s.alerts, func(a *Alert) bool { return a.Kind == "drop" && a.Last >= s.newest-10*minuteMS }) {
			continue
		}
		if usual := s.longestQuiet(); quiet > 2*usual {
			s.logTrouble("silent", "", fmt.Sprintf("The last request came %s ago. The longest silence before was %s.", span(quiet/minuteMS), span(max(usual/minuteMS, 1))))
		}
	}
}
