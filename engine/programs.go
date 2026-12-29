package engine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"webtrafficmonitor/asm"
)

// Program files in an application's folder share the history of the
// configuration files. On top of the hash, their signatures are checked.

const (
	maxProgram    = 1 << 30
	lostSignature = "was signed before: "
	otherSigner   = "has another signer than before: "
)

func isProgram(p string) bool {
	return slices.Contains([]string{".dll", ".exe", ".winmd"}, strings.ToLower(filepath.Ext(p)))
}

// expandApp lists the program files in a folder and its subfolders.
func expandApp(dir string) ([]string, error) {
	var out []string
	var first error
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if first == nil {
				first = err
			}
			return nil
		}
		if d.IsDir() && p != dir && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
				return nil
			}
		} else if !d.Type().IsRegular() {
			return nil
		}
		if isProgram(p) {
			out = append(out, p)
		}
		if len(out) > maxConfigs {
			return filepath.SkipAll
		}
		return nil
	})
	return out, errors.Join(first, err)
}

type cached struct {
	stamp string
	at    time.Time
	l     look
}

// lookAtProgram reads a file again when its size or time changed, and once
// an hour in case someone set the time back.
func (c *configs) lookAtProgram(p string) look {
	st := fileStamp(p)
	if x, ok := c.cache[p]; ok && x.stamp == st && time.Since(x.at) < time.Hour {
		return x.l
	}
	l := lookAt(p, maxProgram)
	if l.err == nil {
		f, err := os.Open(p)
		if err != nil {
			return look{err: err}
		}
		defer f.Close()
		i, err := asm.Read(f, l.size)
		if errors.Is(err, asm.ErrNotPE) {
			i = asm.Info{Authenticode: asm.None, StrongName: asm.None, Name: "(not a Windows program file)"}
		} else if err != nil {
			i = asm.Info{Authenticode: asm.Unknown, StrongName: asm.Unknown, Name: "(damaged)"}
		}
		l.asm = &i
	}
	if c.cache == nil {
		c.cache = map[string]cached{}
	}
	c.cache[p] = cached{st, time.Now(), l}
	return l
}

func describe(i *asm.Info) string {
	switch {
	case i == nil:
		return ""
	case i.Authenticode == asm.Broken && i.Signer != "":
		return "altered after " + i.Signer + " signed it"
	case i.Authenticode == asm.Broken:
		return "its signature does not match the file"
	case i.Altered():
		return "altered after it got its strong name"
	case i.Authenticode == asm.Valid && i.SelfSigned:
		return "signed by " + i.Signer + " with a certificate it made itself"
	case i.Authenticode == asm.Valid:
		return "signed by " + i.Signer
	case i.Authenticode == asm.Unknown:
		return "its signature could not be checked"
	case i.StrongName == asm.Valid || i.StrongName == asm.Unknown:
		return "strong name only, no publisher signature"
	case i.StrongName == asm.Delayed:
		return "unsigned: it has the key of a strong name but was never signed"
	}
	return "unsigned"
}

// isOwn matches a file against the names the user expects to be unsigned.
func isOwn(p string, own []string) bool {
	n := strings.ToLower(filepath.Base(p))
	return slices.ContainsFunc(own, func(o string) bool {
		ok, _ := filepath.Match(strings.ToLower(o), n)
		return ok
	})
}

func verdict(p string, i *asm.Info, own []string) string {
	switch {
	case i == nil:
		return ""
	case i.Altered():
		return "altered"
	case i.Unsigned() && isOwn(p, own):
		return "own"
	case i.Unsigned():
		return "unsigned"
	case i.Authenticode == asm.Valid && i.SelfSigned && isOwn(p, own):
		return "own"
	case i.Authenticode == asm.Valid && i.SelfSigned:
		return "selfmade"
	case i.Authenticode == asm.None:
		return "named"
	case i.Authenticode == asm.Unknown:
		return "unknown"
	}
	return "signed"
}

// programAlert looks at the records of one moment. The first look at a
// folder gives one alert that lists what is unsigned. After that only new
// and changed files count, so a site's own unsigned files are not repeated.
func programAlert(recs []ConfigRecord, own []string) (Alert, bool) {
	var altered, unsigned []ConfigRecord
	first, lost := false, false
	for _, r := range recs {
		if r.Time != recs[0].Time {
			break
		}
		if r.Asm == nil || r.Event != "baseline" && r.Event != "added" && r.Event != "changed" {
			continue
		}
		v := verdict(r.Path, r.Asm, own)
		if gone := strings.HasPrefix(r.Note, lostSignature); v == "altered" {
			altered = append(altered, r)
		} else if v == "unsigned" || v == "selfmade" || (v == "own" || v == "named") && gone {
			unsigned = append(unsigned, r)
			lost = lost || gone
		} else {
			continue
		}
		first = first || r.Event == "baseline"
	}
	all := append(slices.Clone(altered), unsigned...)
	if len(all) == 0 {
		return Alert{}, false
	}
	a := Alert{Rules: []string{"unsigned"}, ID: "p" + recs[0].Hash[:15], SourceName: "Application files", Kind: "assembly", Metric: "assemblies", Severity: "warning", Start: recs[0].at(), Last: recs[0].at(), Peak: float64(len(all)), Evidence: []string{}}
	files := func(n int, what string) string {
		if n == 1 {
			return "1 " + what + " assembly"
		}
		return fmt.Sprintf("%d %s assemblies", n, what)
	}
	switch {
	case len(altered) > 0:
		a.Rules = []string{"altered"}
		a.Severity = "critical"
		a.Title = "Assembly altered after it was signed: " + filepath.Base(altered[0].Path)
		if len(altered) > 1 {
			a.Title = files(len(altered), "altered")
		}
		a.Detail = "The signature inside no longer matches the file, so someone or something changed it after the publisher signed it."
		a.Advice = "Replace the file with the original from the publisher or your package source, and find out who can write to this folder. Keep a copy of the altered file to examine."
	case lost:
		a.Severity = "critical"
		a.Title = "A signed assembly was replaced by an unsigned one"
		a.Detail = "Publishers that sign their files keep doing so. A replacement without a publisher's signature, or with a certificate someone made for themselves, is a common way to hide a backdoor."
		a.Advice = "Check whether this was your own release. If not, restore the original file and look for other changes made at the same time."
	case first:
		a.Severity = "info"
		a.Title = files(len(unsigned), "unsigned") + " in the application folder"
		a.Detail = "Nothing proves who made these files, and later changes to them can only be noticed by their hash."
		a.Advice = "Your own builds are often unsigned; add their names under Config files, for example Shop.*.dll. Look into the ones you do not recognise."
	default:
		a.Title = files(len(unsigned), "unsigned") + " added or changed"
		if len(unsigned) == 1 {
			a.Title = "Unsigned assembly " + map[string]string{"added": "added", "changed": "changed"}[unsigned[0].Event] + ": " + filepath.Base(unsigned[0].Path)
		}
		a.Detail = "Files without any signature appeared in the application folder after the first check."
		a.Advice = "If you just released a new version, mark this as handled. If not, treat it as a possible backdoor: remove the file and check who uploaded it."
	}
	if len(all) == 1 {
		a.Path = all[0].Path
	}
	for i, r := range all {
		if i == 8 {
			a.Evidence = append(a.Evidence, fmt.Sprintf("and %d more, listed under Config files", len(all)-8))
			break
		}
		t := r.Path + ": " + describe(r.Asm)
		if strings.HasPrefix(r.Note, lostSignature) {
			t += "; it " + r.Note
		}
		a.Evidence = append(a.Evidence, t)
	}
	return a, true
}

// signerChange explains how a new version of a file is signed less well, or by
// someone else, than the one before it.
func signerChange(a, b *asm.Info) string {
	if a == nil || b == nil || a.Unsigned() || a.Altered() {
		return ""
	}
	proper := func(i *asm.Info) bool { return i.Authenticode == asm.Valid && !i.SelfSigned }
	switch {
	case b.Unsigned() || b.Altered() || proper(a) && !proper(b):
		return lostSignature + describe(a)
	case a.Signer != b.Signer:
		return otherSigner + describe(a)
	case a.Issuer != "" && b.Issuer != "" && a.Issuer != b.Issuer:
		return otherSigner + describe(a) + ", with a certificate from " + a.Issuer
	}
	return ""
}

// replacedAlert covers every change to a program file that programAlert does
// not. A valid signature alone does not make a change expected.
func replacedAlert(recs []ConfigRecord, own []string) (Alert, bool) {
	verbs := map[string]string{"added": "is new", "changed": "changed", "removed": "was removed", "permissions": "has new permissions", "unreadable": "can no longer be read"}
	var hit []ConfigRecord
	sev, other := "info", ""
	for _, r := range recs {
		if r.Time != recs[0].Time {
			break
		}
		if !isProgram(r.Path) || verbs[r.Event] == "" {
			continue
		}
		if r.Asm != nil && (r.Event == "added" || r.Event == "changed") {
			v := verdict(r.Path, r.Asm, own)
			if v == "altered" || v == "unsigned" || v == "selfmade" || strings.HasPrefix(r.Note, lostSignature) {
				continue // programAlert has these
			}
			if v == "unknown" {
				sev = worse(sev, "warning")
			}
		}
		if strings.HasPrefix(r.Note, otherSigner) {
			sev, other = "critical", filepath.Base(r.Path)
		}
		if r.Event == "unreadable" {
			sev = worse(sev, "warning")
		}
		if r.Event == "permissions" && opened(r.Event, r.Mode) && !opened(r.Event, r.Was) {
			sev = "critical"
		}
		hit = append(hit, r)
	}
	if len(hit) == 0 {
		return Alert{}, false
	}
	a := Alert{Rules: []string{"replaced"}, ID: "r" + recs[0].Hash[:15], SourceName: "Application files", Kind: "assembly", Metric: "assemblies", Severity: sev, Start: recs[0].at(), Last: recs[0].at(), Peak: float64(len(hit)), Evidence: []string{},
		Title: fmt.Sprintf("%d program files changed", len(hit)), Detail: "These changes in the application folder were found at the same moment.",
		Advice: "If you just released a new version, there is nothing to do. If not, find out who can write to this folder."}
	if len(hit) == 1 {
		a.Path, a.Title = hit[0].Path, "Program file "+verbs[hit[0].Event]+": "+filepath.Base(hit[0].Path)
		a.Detail = hit[0].Path + " " + verbs[hit[0].Event] + "."
	}
	if other != "" {
		a.Title = "Program file now signed by someone else: " + other
		a.Detail = "Anyone can sign a file, so a valid signature by another signer proves nothing by itself."
		a.Advice = "Check whether the publisher really changed its certificate. If not, restore the original file and look for other changes made at the same time."
	}
	slices.SortStableFunc(hit, func(x, y ConfigRecord) int { // the reason for the alert first
		first := func(r ConfigRecord) int {
			if strings.HasPrefix(r.Note, otherSigner) {
				return 0
			}
			return 1
		}
		return first(x) - first(y)
	})
	for i, r := range hit {
		if i == 8 {
			a.Evidence = append(a.Evidence, fmt.Sprintf("and %d more, listed under Config files", len(hit)-8))
			break
		}
		t := r.Path + " " + verbs[r.Event]
		if r.Event == "permissions" {
			t += " from " + r.Was + " to " + r.Mode
		} else if r.Asm != nil {
			t += ": " + describe(r.Asm)
		}
		if r.Note != "" {
			t += "; it " + r.Note
		}
		a.Evidence = append(a.Evidence, t)
	}
	return a, true
}

// SetOwnPrograms names the files that are expected to be unsigned.
func (e *Engine) SetOwnPrograms(names []string) error {
	s := e.Settings()
	s.OwnPrograms = names
	return e.saveSettings(s)
}

// CheckPrograms inspects a folder once. State holds the explanation.
func CheckPrograms(dir string) ([]ConfigFile, error) {
	l, err := expandApp(dir)
	c := &configs{}
	out := []ConfigFile{}
	for _, p := range l {
		x := c.lookAtProgram(p)
		f := ConfigFile{Path: p, SHA256: x.sha, Size: x.size, Asm: x.asm, Verdict: "unknown"}
		if x.err != nil {
			f.State = x.err.Error()
		} else {
			f.Verdict, f.State = verdict(p, x.asm, nil), describe(x.asm)
		}
		out = append(out, f)
	}
	return out, err
}
