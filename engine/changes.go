package engine

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// The settings decide what the monitor reports, so changes to them go into
// the same hash chain as changes to the whitelist and the blacklist.

const settingsPath = "settings"

// settingsMap is every setting but the two lists, which have records of
// their own, and the dismissed recommendations, which silence nothing.
type settingsMap map[string]json.RawMessage

func (s *Settings) others() settingsMap {
	b, _ := json.Marshal(s)
	m := settingsMap{}
	json.Unmarshal(b, &m)
	delete(m, "trustedIPs")
	delete(m, "blacklist")
	delete(m, "dismissed")
	return m
}

func (m settingsMap) hash() string {
	b, _ := json.Marshal(m) // sorted by key
	return sum256(b)
}

// changed lists the settings that differ. One that an older version did not
// have yet counts as having had its usual value.
func (m settingsMap) changed(now settingsMap) (keys []string) {
	def := DefaultSettings()
	usual := def.others()
	for k, v := range now {
		was, ok := m[k]
		if !ok {
			was = usual[k]
		}
		if string(was) != string(v) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return
}

func (m settingsMap) diff(now settingsMap) string {
	var l []string
	for _, k := range m.changed(now) {
		was := string(m[k])
		if was == "" {
			was = "its usual value"
		}
		l = append(l, fmt.Sprintf("%s from %s to %s", k, clip(was, 300), clip(string(now[k]), 300)))
	}
	return clip(strings.Join(l, "; "), 2000)
}

// settingsRecord compares the settings with what the history said last.
func settingsRecord(was, now settingsMap, old listState, outside, broken bool) (ConfigRecord, bool) {
	sha := now.hash()
	if old.SHA == sha {
		return ConfigRecord{}, false
	}
	r := ConfigRecord{Event: "settings-changed", Path: settingsPath, SHA256: sha, Size: int64(len(now)), Was: old.SHA, Outside: outside}
	switch {
	case was != nil && len(was.changed(now)) == 0 && (old.SHA == "" || broken): // the history has an alert of its own
		r.Event, r.Outside = "settings", false
	case old.SHA == "" && was == nil: // from before settings were recorded
		r.Event, r.Outside = "settings", false
	case was == nil || was.hash() != old.SHA:
		r.Note = "the earlier settings are not known"
	default:
		keys := was.changed(now)
		if len(keys) == 0 { // a new version brought new settings
			r.Event, r.Outside = "settings", false
		} else if r.Note = was.diff(now); !outside && !slices.ContainsFunc(keys, func(k string) bool { return k != "configPaths" && k != "appPaths" }) {
			r.Event = "settings-watch" // the history already says what is watched
		}
	}
	return r, true
}

func settingsAlert(r *ConfigRecord) (Alert, bool) {
	if r.Event != "settings-changed" && r.Event != "settings-restored" {
		return Alert{}, false
	}
	a := Alert{Rules: []string{"settings"}, ID: r.Hash[:16], SourceName: "Settings of the monitor", Kind: "list", Metric: "lists", Severity: "info", Title: "Settings of the monitor changed", Start: r.at(), Last: r.at(), Peak: 1,
		Detail: "Settings decide what the monitor reports, so every change is kept in the history.", Evidence: []string{},
		Advice: "If you made this change, there is nothing to do."}
	if r.Note != "" {
		a.Evidence = append(a.Evidence, "Changed: "+r.Note)
	}
	if r.Event == "settings-restored" {
		a.Severity, a.Title = "critical", "Settings were edited outside the monitor and put back"
		a.Detail = "Someone changed settings.json directly while the monitor was running. The monitor restored its own copy."
		a.Advice = "If this was you, make the change under Settings instead. If not, someone tried to stop you from seeing something: find out who can write to the data folder."
	} else if r.Outside {
		a.Severity, a.Title = "critical", "Settings were changed outside the monitor"
		a.Detail = "The change was made while the monitor was not running, and it is in effect."
		a.Advice = "If this was not you, put the settings right, then find out who can write to the data folder."
	}
	return a, true
}

// SigninFailed records that someone keeps trying to sign in to the dashboard.
// The caller limits how often.
func (e *Engine) SigninFailed(from string, n int) {
	e.cfg.scan.Lock()
	defer e.cfg.scan.Unlock()
	e.record([]ConfigRecord{{Event: "signin", Path: "dashboard", Size: int64(n), Note: fmt.Sprintf("%d failed sign-ins within %d minutes, most recently from %s", n, SigninEvery/time.Minute, from)}})
}

// SigninEvery is the shortest time between two such records.
const SigninEvery = 10 * time.Minute

func signinAlert(r *ConfigRecord) (Alert, bool) {
	if r.Event != "signin" {
		return Alert{}, false
	}
	return Alert{Rules: []string{"signin"}, ID: r.Hash[:16], SourceName: "Dashboard", Kind: "list", Metric: "lists", Severity: "warning", Title: "Repeated failed sign-ins to this monitor", Start: r.at(), Last: r.at(), Peak: float64(r.Size),
		Detail: strings.ToUpper(r.Note[:1]) + r.Note[1:] + ".", Evidence: []string{},
		Advice: "If it was not you, someone is guessing the password of this dashboard. Check who that address is, and let only the computers that need it reach the dashboard."}, true
}
