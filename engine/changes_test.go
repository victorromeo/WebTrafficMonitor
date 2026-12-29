package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"webtrafficmonitor/asm"
)

// Every way to make the monitor report less leaves a record and an alert.
func TestSettingsHistory(t *testing.T) {
	scanFast(t)
	dir := t.TempDir()
	e := open(t, dir, nil)
	list := func() (l []string) {
		for _, a := range e.ConfigAlerts(0, 1<<62) {
			l = append(l, a.Severity+" "+a.Title+" "+strings.Join(a.Evidence, " "))
		}
		return
	}
	expect := func(n int, want ...string) {
		t.Helper()
		l := list()
		if len(l) != n {
			t.Fatalf("%d alerts, want %d: %q", len(l), n, l)
		}
		for _, w := range want {
			if !strings.Contains(l[0], w) {
				t.Fatalf("no %q in %q", w, l[0])
			}
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	expect(0)
	s := e.Settings()
	s.AttackHits = 500
	must(e.SetSettings(s))
	expect(1, "info", "attackHits from 3 to 500")
	must(e.SetSettings(e.Settings()))
	expect(1)

	file := filepath.Join(dir, "settings.json")
	edit := func(old, new string) {
		b, err := os.ReadFile(file)
		must(err)
		if !strings.Contains(string(b), old) {
			t.Fatalf("no %s in %s", old, b)
		}
		must(os.WriteFile(file, []byte(strings.Replace(string(b), old, new, 1)), 0o600))
	}
	edit(`"tuning": {}`, `"tuning": {"sqli": {"off": true}}`)
	e.ScanConfigs()
	expect(2, "critical", "put back", `"off":true`)
	if e.Settings().Tuning["sqli"].Off {
		t.Error("in effect")
	}
	must(os.WriteFile(file, []byte("{broken"), 0o600))
	e.ScanConfigs()
	expect(3, "critical", "could not be read")
	must(e.Close())

	edit(`"floodPerMin": 300`, `"floodPerMin": 90000`)
	e = open(t, dir, nil)
	expect(4, "critical", "outside the monitor", "floodPerMin from 300 to 90000")
	must(e.Close())

	// A newer version brings settings that are not in the old file.
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	must(err)
	must(os.WriteFile(filepath.Join(dir, "state.json"), b, 0o600))
	e = open(t, dir, nil)
	expect(4)
	was := e.set.others()
	delete(was, "silences")
	if r, ok := settingsRecord(was, e.set.others(), listState{SHA: was.hash()}, true, false); !ok || r.Outside || r.Event != "settings" {
		t.Errorf("%+v", r)
	}

	// The rules that guard the monitor cannot be switched off.
	s = e.Settings()
	s.Tuning = map[string]Tuning{"lists": {Off: true}, "history": {Severity: "info"}, "settings": {Off: true}, "xss": {Off: true}}
	must(e.SetSettings(s))
	if s = e.Settings(); len(s.Tuning) != 1 || !s.Tuning["xss"].Off {
		t.Errorf("%+v", s.Tuning)
	}
	e.SigninFailed("203.0.113.9", 10)
	expect(6, "warning", "failed sign-ins", "")
	must(e.Close())
}

func TestReplacedPrograms(t *testing.T) {
	signed := func(by, issuer string) *asm.Info {
		return &asm.Info{Authenticode: asm.Valid, StrongName: asm.None, Signer: by, Issuer: issuer, SelfSigned: by == issuer}
	}
	named := &asm.Info{Authenticode: asm.None, StrongName: asm.Valid}
	for _, c := range []struct {
		name     string
		was, now *asm.Info
		want     string
	}{
		{"new version", signed("Acme", "CA"), signed("Acme", "CA"), "info 2 program files changed"},
		{"another signer", signed("Acme", "CA"), signed("Mallory", "CA"), "critical Program file now signed by someone else"},
		{"same name from another issuer", signed("Acme", "CA"), signed("Acme", "Mallory CA"), "critical Program file now signed by someone else"},
		{"own certificate", signed("Acme", "CA"), signed("Acme", "Acme"), "critical A signed assembly was replaced"},
		{"strong name only", signed("Acme", "CA"), named, "critical A signed assembly was replaced"},
		{"new with own certificate", nil, signed("Acme", "Acme"), "warning Unsigned assembly"},
		{"new and signed", nil, signed("Acme", "CA"), "info 2 program files changed"},
	} {
		h := strings.Repeat("a", 64)
		r := ConfigRecord{Event: "changed", Path: "/app/x.dll", Asm: c.now, SHA256: h, Was: h, Hash: h, Note: signerChange(c.was, c.now)}
		if c.was == nil {
			r.Event = "added"
		}
		set := DefaultSettings()
		var got []string
		for _, a := range configAlerts([]ConfigRecord{r, {Event: "removed", Path: "/app/y.dll", Hash: h}}, &set) {
			got = append(got, a.Severity+" "+a.Title)
		}
		if !strings.Contains(fmt.Sprint(got), c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
