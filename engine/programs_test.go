package engine

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"webtrafficmonitor/demo"
)

func TestPrograms(t *testing.T) {
	scanFast(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	src := t.TempDir()
	if err := demo.Configs(ctx, src); err != nil {
		t.Fatal(err)
	}
	get := func(n string) string {
		b, err := os.ReadFile(src + "/site/bin/" + n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	signed, unsigned := get("System.Text.Json.resources.dll"), get("Shop.Web.dll")
	altered := signed[:9000] + "!" + signed[9001:]

	dir, app := t.TempDir(), t.TempDir()
	put(t, app+"/bin/Json.dll", signed)
	put(t, app+"/bin/Shop.Web.dll", unsigned)
	put(t, app+"/bin/Other.dll", unsigned)
	put(t, app+"/web.config", "x")
	e := open(t, dir, nil)
	defer func() { e.Close() }()
	if err := e.WatchApp(app, true); err != nil {
		t.Fatal(err)
	}
	about := func() []Alert {
		return slices.DeleteFunc(e.ConfigAlerts(0, 1<<62), func(a Alert) bool { return a.Kind != "assembly" })
	}
	last := func() Alert { return about()[0] }
	n := func() int { return len(about()) }
	if n() != 1 || last().Title != "2 unsigned assemblies in the application folder" || last().Severity != "info" {
		t.Fatalf("%+v", e.ConfigAlerts(0, 1<<62))
	}
	id := last().ID
	e.Ack(id, true)
	if err := e.SetOwnPrograms([]string{"Shop.*.dll"}); err != nil {
		t.Fatal(err)
	}
	if a := last(); a.ID != id || !a.Acked || a.Peak != 1 || !strings.Contains(a.Evidence[0], "Other.dll") {
		t.Fatalf("%+v", a)
	}
	for _, bad := range []string{"*.dll", "*", "a/b.dll", "[", "*.*"} {
		if e.SetOwnPrograms([]string{bad}) == nil {
			t.Errorf("%q would hide everything", bad)
		}
	}
	// A new release of one's own file, and a signed file, are only noted.
	put(t, app+"/bin/Shop.Web.dll", unsigned+"v2")
	put(t, app+"/bin/New.dll", signed)
	e.ScanConfigs()
	if n() != 2 || last().Severity != "info" || last().Title != "2 program files changed" || !strings.HasSuffix(events(e), "added New.dll, changed Shop.Web.dll") {
		t.Fatalf("%s %+v", events(e), last())
	}
	put(t, app+"/uploads/x.dll", unsigned)
	e.ScanConfigs()
	if n() != 3 || last().Title != "Unsigned assembly added: x.dll" {
		t.Fatalf("%+v", last())
	}
	put(t, app+"/bin/Json.dll", unsigned)
	e.ScanConfigs()
	if n() != 4 || last().Severity != "critical" || !strings.Contains(last().Title, "replaced by an unsigned one") {
		t.Fatalf("%+v", last())
	}
	put(t, app+"/bin/New.dll", altered)
	e.ScanConfigs()
	if n() != 5 || last().Severity != "critical" || last().Title != "Assembly altered after it was signed: New.dll" {
		t.Fatalf("%+v", last())
	}
	// Watching the same folder for configuration keeps the two apart.
	if err := e.WatchConfig(app, true); err != nil {
		t.Fatal(err)
	}
	if err := e.WatchApp(app, false); err != nil {
		t.Fatal(err)
	}
	e.Close()
	e = open(t, dir, nil)
	e.ScanConfigs()
	if f := e.Configs(); len(f.Files) != 1 || f.Files[0].Path != filepath.Join(app, "web.config") || len(f.Chain.Breaks) != 0 || n() != 5 {
		t.Fatalf("%+v", f.Files)
	}
}
