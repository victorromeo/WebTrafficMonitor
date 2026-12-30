// Command wtm watches web server logs on this machine: live traffic, past
// logs, unusual activity and alerts. It never connects to the network; it
// only answers the dashboard's requests, by default from this machine alone.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"webtrafficmonitor/demo"
	"webtrafficmonitor/engine"
	"webtrafficmonitor/geo"
	"webtrafficmonitor/parse"
	"webtrafficmonitor/web"
)

var version = "1.6.0"

const usage = `Web Traffic Monitor: an offline monitor for web server logs.

  wtm [options]                  open the dashboard
  wtm analyze [options] FILE...  report on past logs in the terminal
  wtm check FILE...              show how log files would be read
  wtm configs                    check the history of configuration files
  wtm assemblies FOLDER          list unsigned and altered program files
  wtm countries [FILE]           show or update the country database
  wtm demo                       try it with simulated traffic
  wtm link                       print the link that opens the dashboard
  wtm version

Run any command with -h for its options.
`

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(args, false)
	case "demo":
		err = serve(args, true)
	case "analyze", "analyse":
		err = analyze(args)
	case "check":
		err = check(args)
	case "configs":
		err = configs(args)
	case "assemblies":
		err = assemblies(args)
	case "countries":
		err = countries(args)
	case "link":
		err = link(args)
	case "version":
		fmt.Println("wtm", version)
	case "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command %q.\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		var x exitCode
		if errors.As(err, &x) {
			os.Exit(int(x))
		}
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

// link prints the address of the dashboard with its key.
func link(args []string) error {
	fl := flag.NewFlagSet("wtm link", flag.ContinueOnError)
	data := fl.String("data", dataDir(), "data folder of the monitor")
	listen := fl.String("listen", "127.0.0.1:8686", "address of the dashboard")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(*data, web.KeyName)); err != nil {
		return fmt.Errorf("no key there; start the monitor first, or name its data folder with -data: %w", err)
	}
	key, err := web.AccessKey(*data)
	if err != nil {
		return err
	}
	fmt.Printf("http://%s/?key=%s\n", *listen, key)
	return nil
}

// readPassword reads the first line's worth of a password file.
func readPassword(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	pw := strings.TrimSpace(string(b))
	if len(pw) < 12 {
		return "", fmt.Errorf("the password in %s must have at least 12 characters", file)
	}
	return pw, nil
}

func maxImport(gb int64) error {
	if gb < 1 || gb > 10_000 {
		return errors.New("-max-import must be between 1 and 10000 GB")
	}
	engine.MaxImport = gb << 30
	return nil
}

type exitCode int

func (e exitCode) Error() string { return fmt.Sprint("exit ", int(e)) }

type list []string

func (l *list) String() string     { return strings.Join(*l, ", ") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

// assemblies checks a folder once, without storing anything.
func assemblies(args []string) error {
	fl := flag.NewFlagSet("wtm assemblies", flag.ContinueOnError)
	all := fl.Bool("all", false, "also list files with a valid signature")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() != 1 {
		return errors.New("name the application folder")
	}
	l, err := engine.CheckPrograms(fl.Arg(0))
	if err != nil {
		warn(err.Error())
	}
	n := map[string]int{}
	for _, f := range l {
		n[f.Verdict]++
		if *all || f.Verdict != "signed" {
			fmt.Printf("%-9s %s: %s\n", f.Verdict, clean(f.Path), clean(f.State))
		}
	}
	fmt.Printf("\n%d program files: %d signed, %d with a strong name only, %d unsigned, %d altered, %d that could not be checked\n", len(l), n["signed"], n["named"], n["unsigned"], n["altered"], n["unknown"])
	if n["altered"]+n["unsigned"] > 0 {
		return exitCode(2)
	}
	return nil
}

// configs checks the history of configuration changes without the dashboard,
// so it can also be run on a copy, on another computer.
func configs(args []string) error {
	fl := flag.NewFlagSet("wtm configs", flag.ContinueOnError)
	data := fl.String("data", dataDir(), "data folder of the monitor")
	file := fl.String("file", "", "history file to check, instead of the one in the data folder")
	has := fl.String("contains", "", "hash you noted earlier; fails if the history no longer contains it")
	n := fl.Int("n", 20, "how many of the latest records to show")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		*file = filepath.Join(*data, engine.ChainName)
	}
	f, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer f.Close()
	recs, rep, err := engine.ReadChain(f)
	if err != nil {
		return err
	}
	for _, r := range recs[max(0, len(recs)-max(*n, 0)):] {
		fmt.Printf("%5d  %-20.20s  %-11s  %-12.12s  %s\n", r.Seq, r.Time, clean(r.Event), r.SHA256, clean(r.Path+" "+r.Note))
	}
	if *has != "" && !slices.ContainsFunc(recs, func(r engine.ConfigRecord) bool {
		return len(*has) >= 12 && strings.HasPrefix(r.Hash, strings.ToLower(*has))
	}) {
		rep.Breaks = append(rep.Breaks, "the hash "+clean(*has)+" is not in the history")
	}
	if len(rep.Breaks) > 0 {
		fmt.Println("\nBROKEN: this history was altered.")
		for _, b := range rep.Breaks {
			fmt.Println("  " + clean(b))
		}
		return exitCode(2)
	}
	fmt.Printf("\nIntact: %d records.\nLatest hash: %s\n", rep.Records, rep.Head)
	return nil
}

func dataDir() string {
	cfg, err := os.UserConfigDir()
	if err != nil {
		cfg = "."
	}
	return filepath.Join(cfg, "webtrafficmonitor")
}

// countries shows which country database is in use, or installs a file. A
// running monitor notices the new file by itself within a few seconds.
func countries(args []string) error {
	fl := flag.NewFlagSet("wtm countries", flag.ContinueOnError)
	data := fl.String("data", dataDir(), "data folder of the monitor")
	reset := fl.Bool("reset", false, "go back to the database built into the program")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *reset {
		if err := os.Remove(filepath.Join(*data, geo.StoredName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if fl.NArg() > 1 {
		return errors.New("give one database file")
	}
	if name := fl.Arg(0); name != "" {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		mod := time.Now()
		if fi, err := f.Stat(); err == nil {
			mod = fi.ModTime()
		}
		if err := os.MkdirAll(*data, 0o700); err != nil {
			return err
		}
		if _, err := geo.Install(*data, f, name, mod); err != nil {
			return fmt.Errorf("the database was not changed: %w", err)
		}
	}
	d, err := geo.Load(*data)
	if d == nil {
		return err
	}
	if err != nil {
		warn(err.Error())
	}
	fmt.Printf("Country database: %s, %s, %d countries, %d address ranges\n", clean(d.Name), d.Month(), d.Countries, d.Ranges())
	fmt.Println("The built-in data is IP to Country Lite by DB-IP (https://db-ip.com), licensed CC BY 4.0.")
	return nil
}

func warn(s string) { fmt.Fprintln(os.Stderr, time.Now().Format("15:04:05"), s) }

func serve(args []string, isDemo bool) error {
	fl := flag.NewFlagSet("wtm", flag.ContinueOnError)
	var follow, watch, apps list
	data := fl.String("data", dataDir(), "folder for stored traffic and settings")
	listen := fl.String("listen", "127.0.0.1:8686", "address of the dashboard")
	fl.Var(&follow, "follow", "log file or pattern to follow, such as '/var/log/nginx/*access.log'; can be repeated")
	fl.Var(&watch, "watch-config", "configuration file, pattern or folder to watch for changes, such as /etc/nginx; can be repeated")
	fl.Var(&apps, "watch-app", "application folder to check for unsigned and altered .dll and .exe files; can be repeated")
	name := fl.String("name", "My site", "name of the site that -follow belongs to")
	format := fl.String("format", "", "log format: recognised automatically if empty; otherwise a name or an Nginx log_format or Apache LogFormat string")
	fwd := fl.Bool("behind-proxy", false, "take the visitor's address from X-Forwarded-For when a proxy on a private address, or one named with -proxies, wrote it")
	prox := fl.String("proxies", "", "addresses and ranges of your proxies, separated by commas; implies -behind-proxy")
	hook := fl.String("on-alert", "", "program to run for each new alert; it gets the alert as JSON on standard input")
	pwf := fl.String("password-file", "", "file with a password for the dashboard; needed to listen on other addresses than this machine")
	viewf := fl.String("viewer-password-file", "", "file with a second password, for people who may look but not change anything")
	noKey := fl.Bool("no-key", false, "let every user and program of this computer open the dashboard, without a key")
	plain := fl.Bool("allow-http", false, "serve other computers without -tls-cert, for example behind a proxy that adds encryption")
	front := fl.String("dashboard-proxy", "", "addresses of the proxies in front of the dashboard itself, separated by commas; their X-Forwarded-For and X-Forwarded-Proto are believed")
	var folders list
	fl.Var(&folders, "allow-folder", "folder the dashboard may read logs and configuration from when other computers can reach it; can be repeated. The folders of -follow, -watch-config and -watch-app are always included")
	maxGB := fl.Int64("max-import", 20, "largest log file to read, in GB after unpacking")
	cert := fl.String("tls-cert", "", "certificate file, to serve the dashboard over HTTPS")
	key := fl.String("tls-key", "", "key file for -tls-cert")
	open := fl.Bool("open", len(args) == 0 || isDemo, "open the dashboard in a browser")
	if err := fl.Parse(args); err != nil {
		return err
	}
	proxies, err := parse.ParseProxies(*prox)
	if err != nil {
		return err
	}
	fronts, err := parse.ParseProxies(*front)
	if err != nil {
		return fmt.Errorf("-dashboard-proxy: %w", err)
	}
	if fl.NArg() > 0 {
		return fmt.Errorf("unexpected %q; use -follow for log files", fl.Arg(0))
	}
	if err := maxImport(*maxGB); err != nil {
		return err
	}
	pw, err := readPassword(*pwf)
	if err != nil {
		return err
	}
	vpw, err := readPassword(*viewf)
	if err != nil {
		return err
	}
	if vpw != "" && (pw == "" || pw == vpw) {
		return errors.New("-viewer-password-file needs a -password-file with another password")
	}
	if (*cert == "") != (*key == "") {
		return errors.New("-tls-cert and -tls-key belong together")
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return fmt.Errorf("-listen: %w", err)
	}
	ip := net.ParseIP(host)
	remote := host != "localhost" && (ip == nil || !ip.IsLoopback())
	if remote && pw == "" {
		return errors.New("-listen makes the dashboard reachable from other machines, so it needs -password-file")
	}
	if remote && *cert == "" && !*plain {
		return errors.New("-listen makes the dashboard reachable from other machines, so it needs -tls-cert and -tls-key; without them the password and your traffic travel unencrypted. If something in front of it adds encryption, use -allow-http")
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer ln.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if isDemo {
		dir, err := os.MkdirTemp("", "wtm-demo-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		*data = filepath.Join(dir, "data")
		log := filepath.Join(dir, "access.log")
		ready := make(chan struct{})
		fmt.Println("Writing four days of simulated traffic...")
		go func() {
			if err := demo.Run(ctx, log, 4, func() { close(ready) }); err != nil {
				warn(err.Error())
				stop()
			}
		}()
		select {
		case <-ready:
		case <-ctx.Done():
			return nil
		}
		follow, *name, *format = list{log}, "Demo shop", ""
		cfg := filepath.Join(dir, "shop")
		if err := demo.Configs(ctx, cfg); err != nil {
			return err
		}
		watch, apps = list{cfg}, list{filepath.Join(cfg, "site")}
	}
	if err := os.MkdirAll(*data, 0o700); err != nil {
		return err
	}
	alerts := make(chan *engine.Alert, 1000)
	e, err := engine.Open(*data, func(a *engine.Alert) {
		select {
		case alerts <- a:
		default:
			warn("too many alerts at once; one was not passed on: " + a.Title)
		}
	}, warn)
	if err != nil {
		return err
	}
	if isDemo {
		e.UseCountries(demo.Countries())
		if err := e.Whitelist(demo.Whitelisted+" # our own security scanner", true); err != nil {
			e.Close()
			return err
		}
		if err := e.Blacklist(demo.Blacklisted+" # example entry of this demo", true); err != nil {
			e.Close()
			return err
		}
	}
	delivered := make(chan struct{})
	go func() { deliver(alerts, filepath.Join(*data, "alerts.jsonl"), *hook); close(delivered) }()
	if len(follow) > 0 {
		if _, err := e.AddSource(*name, follow, parse.Options{Format: *format, Forwarded: *fwd || len(proxies) > 0, Proxies: proxies}); err != nil {
			e.Close()
			return err
		}
	}
	for _, p := range watch {
		p, err := filepath.Abs(p)
		if err == nil && !slices.Contains(e.Settings().ConfigPaths, p) {
			err = e.WatchConfig(p, true)
		}
		if err != nil {
			e.Close()
			return fmt.Errorf("-watch-config %s: %w", p, err)
		}
	}
	for _, p := range apps {
		p, err := filepath.Abs(p)
		if err == nil && !slices.Contains(e.Settings().AppPaths, p) {
			err = e.WatchApp(p, true)
		}
		if err != nil {
			e.Close()
			return fmt.Errorf("-watch-app %s: %w", p, err)
		}
	}
	o := web.Options{Password: pw, Viewer: vpw, Hook: *hook != "", Demo: isDemo, Version: version, TLS: *cert != "", Proxies: parse.NewProxies(fronts)}
	if o.Secret, err = web.AccessKey(*data); err != nil {
		e.Close()
		return err
	}
	if pw == "" && !*noKey {
		o.Key, o.Once = o.Secret, web.RandomKey()
	}
	if remote {
		o.Folders = append([]string{}, folders...)
		for _, p := range slices.Concat(follow, watch, apps) {
			if a, err := filepath.Abs(p); err == nil {
				if fi, err := os.Stat(a); err != nil || !fi.IsDir() {
					a = filepath.Dir(a)
				}
				if !strings.ContainsAny(a, "*?[") {
					o.Folders = append(o.Folders, a)
				}
			}
		}
	}
	srv := &http.Server{Handler: web.Handler(e, o), ReadHeaderTimeout: 10 * time.Second,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	scheme := "http"
	if *cert != "" {
		scheme = "https"
	}
	url := scheme + "://" + ln.Addr().String() + "/"
	switch {
	case o.Key == "":
		fmt.Println("Dashboard:", url)
	case terminal(os.Stdout):
		fmt.Println("Dashboard:", url+"?key="+o.Key)
		fmt.Println("           Keep this link to yourself: whoever has it can open the dashboard.")
	default: // the output of a service ends up in a log others can read
		fmt.Println("Dashboard:", url)
		fmt.Println("           To open it, run: wtm link -data", *data, "-listen", ln.Addr())
	}
	fmt.Println("Data:     ", *data)
	fmt.Println("Press Ctrl+C to stop.")
	if *open {
		if o.Once != "" {
			openBrowser(url + "?key=" + o.Once)
		} else {
			openBrowser(url)
		}
	}
	done := make(chan error, 1)
	go func() {
		if *cert != "" {
			done <- srv.ServeTLS(ln, *cert, *key)
		} else {
			done <- srv.Serve(ln)
		}
	}()
	select {
	case err = <-done:
	case <-ctx.Done():
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		srv.Shutdown(c)
		cancel()
	}
	fmt.Println("Saving...")
	cerr := e.Close()
	close(alerts)
	<-delivered
	return errors.Join(err, cerr)
}

func terminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// deliver writes alerts to a file and hands them to the user's program. The
// program has a queue of its own, so a slow one holds up nothing else.
func deliver(in <-chan *engine.Alert, file, hook string) {
	type item struct {
		a      *engine.Alert
		b      []byte
		missed int
	}
	queue, done := make(chan item, 200), make(chan struct{})
	go func() {
		defer close(done)
		for x := range queue {
			runHook(hook, x.a, x.b, x.missed)
		}
	}()
	missed := 0
	for a := range in {
		b, _ := json.Marshal(a)
		if f, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err != nil {
			warn("could not write the alert file: " + err.Error())
		} else {
			f.Write(append(b, '\n'))
			f.Close()
		}
		warn(strings.ToUpper(engine.SeverityNames[a.Severity]) + ": " + clean(a.Title) + " (" + clean(a.SourceName) + ")")
		if hook == "" {
			continue
		}
		select {
		case queue <- item{a, b, missed}:
			missed = 0
		default:
			missed++
			warn(fmt.Sprintf("the alert program is too slow: %d alerts were not given to it, and are only in %s", missed, file))
		}
	}
	close(queue)
	<-done
}

func runHook(hook string, a *engine.Alert, b []byte, missed int) {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// No shell is involved: text from logs only travels as data.
	x := exec.CommandContext(c, hook)
	x.WaitDelay = time.Second // for what the program may have left running
	x.Stdin = strings.NewReader(string(b))
	x.Env = append(os.Environ(), "WTM_TITLE="+clean(a.Title), "WTM_SEVERITY="+a.Severity, "WTM_SOURCE="+clean(a.SourceName), fmt.Sprint("WTM_MISSED=", missed))
	if out, err := x.CombinedOutput(); err != nil {
		warn(fmt.Sprintf("the alert program failed: %v %s", err, clean(string(out))))
	}
}

// clean removes control characters, which could otherwise take over a terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r >= 127 && r < 160 {
			return ' '
		}
		return r
	}, s)
}

func openBrowser(url string) {
	name, args := "xdg-open", []string{url}
	switch runtime.GOOS {
	case "darwin":
		name = "open"
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	}
	if c := exec.Command(name, args...); c.Start() == nil {
		go c.Wait()
	}
}

func expand(args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		m, err := filepath.Glob(a)
		if err != nil || len(m) == 0 {
			m = []string{a}
		}
		out = append(out, m...)
	}
	if len(out) == 0 {
		return nil, errors.New("name at least one log file")
	}
	return out, nil
}

func openFile(p string) (io.ReadCloser, error) { return os.Open(p) }

func analyze(args []string) error {
	fl := flag.NewFlagSet("wtm analyze", flag.ContinueOnError)
	asJSON := fl.Bool("json", false, "print the full report as JSON")
	format := fl.String("format", "", "log format, if it is not recognised")
	fwd := fl.Bool("behind-proxy", false, "take the visitor's address from X-Forwarded-For when a proxy on a private address, or one named with -proxies, wrote it")
	prox := fl.String("proxies", "", "addresses and ranges of your proxies, separated by commas; implies -behind-proxy")
	sens := fl.String("sensitivity", "medium", "low, medium or high")
	data := fl.String("data", dataDir(), "folder that may hold a newer country database, the whitelist and blacklists")
	maxGB := fl.Int64("max-import", 20, "largest log file to read, in GB after unpacking")
	fail := fl.String("fail-on", "", "exit with status 2 if there are alerts at least this severe: info (risk), warning (issue) or critical")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if err := maxImport(*maxGB); err != nil {
		return err
	}
	if *fail != "" && engine.SeverityNames[*fail] == "" {
		return errors.New("-fail-on must be info, warning or critical")
	}
	proxies, err := parse.ParseProxies(*prox)
	if err != nil {
		return err
	}
	files, err := expand(fl.Args())
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "wtm-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if b, err := os.ReadFile(filepath.Join(*data, geo.StoredName)); err == nil {
		os.WriteFile(filepath.Join(dir, geo.StoredName), b, 0o600) // the same countries as the dashboard
	}
	if from := filepath.Join(*data, engine.ListFolder); *data != "" {
		if _, err := os.Stat(from); err == nil {
			if err := os.CopyFS(filepath.Join(dir, engine.ListFolder), os.DirFS(from)); err != nil {
				return fmt.Errorf("reading the blacklists: %w", err)
			}
		}
	}
	e, err := engine.Open(dir, nil, warn)
	if err != nil {
		return err
	}
	defer e.Close()
	set := e.Settings()
	set.Sensitivity, set.RetentionDays = *sens, 3650
	if set.TrustedIPs, set.Blacklist, err = engine.ReadLists(*data); err != nil {
		return fmt.Errorf("reading the whitelist and blacklist: %w", err)
	}
	if err := e.SetSettings(set); err != nil {
		return err
	}
	src, err := e.AddSource("Report", nil, parse.Options{Format: *format, Forwarded: *fwd || len(proxies) > 0, Proxies: proxies})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	res, err := e.Import(ctx, src, files, openFile)
	if err != nil {
		return err
	}
	if res.Added == 0 {
		return fmt.Errorf("no requests could be read (%d lines skipped). Try -format", res.Skipped)
	}
	from, to, _ := e.DataRange("")
	to += 60_000
	sum, al, adv := e.Summarise("", from, to), e.Alerts("", from, to), e.Recommend("", true)
	if *asJSON {
		j := json.NewEncoder(os.Stdout)
		j.SetIndent("", "  ")
		if err := j.Encode(map[string]any{"import": res, "summary": sum, "alerts": al, "recommendations": adv}); err != nil {
			return err
		}
	} else {
		report(e.State().Geo, res, sum, al, adv)
	}
	for _, a := range al {
		if *fail != "" && engine.AtLeast(a.Severity, *fail) {
			return exitCode(2)
		}
	}
	return nil
}

func report(geoInfo engine.CountryInfo, res engine.ImportResult, s engine.Summary, al []engine.Alert, adv []engine.Advice) {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	ts := func(ms int64) string { return time.UnixMilli(ms).Format("2 Jan 2006 15:04") }
	p := func(f string, a ...any) { fmt.Fprintf(w, f+"\n", a...) }
	t := s.Totals
	req := float64(max(t.Req, 1))
	p("Period      %s to %s", ts(s.From), ts(s.To))
	p("Requests    %d (%d lines skipped, format %s)", t.Req, res.Skipped, res.Detected)
	p("Visitors    about %d", t.Visitors)
	p("Bandwidth   %.2f GB", float64(t.Bytes)/1e9)
	p("Errors      %.1f%% 4xx, %.1f%% 5xx", 100*float64(t.E4)/req, 100*float64(t.E5)/req)
	if t.P95 > 0 {
		p("Responses   %.0f ms median, %.0f ms 95th percentile", t.P50, t.P95)
	}
	p("Suspicious  %d attack requests, %d otherwise unusual", t.Attack, t.Odd)
	var lv [6]int
	for _, x := range s.Points {
		for i, n := range x.Risk {
			lv[i] += int(n)
		}
	}
	p("Rating      %d OK, %d potentially suspicious, %d suspicious, %d blacklisted, %d whitelisted, %d ignored", lv[0], lv[1], lv[2], lv[3], lv[4], lv[5])
	p("\nAlerts (%d)", len(al))
	for i := len(al) - 1; i >= 0; i-- {
		a := al[i]
		p("  %-8s  %s  %s", strings.ToUpper(engine.SeverityNames[a.Severity]), ts(a.Start), clean(a.Title))
		p("            %s", clean(a.Detail))
		for _, x := range a.Evidence {
			p("            %s", clean(x))
		}
		for _, x := range a.Places {
			p("            %s is in %s", clean(x.Address), x.Country)
		}
	}
	top := func(h string, rows []engine.Row) {
		if len(rows) == 0 {
			return
		}
		p("\n%s", h)
		for _, r := range rows[:min(10, len(rows))] {
			if r.Country != "" && r.Visitors == 0 {
				p("  %9d  %s, %s", r.Req, clean(r.Name), r.Country)
				continue
			}
			p("  %9d  %s", r.Req, clean(r.Name))
		}
	}
	top("Busiest pages", s.Paths)
	top("Busiest clients", s.Clients)
	top("Countries", s.Countries)
	if geoInfo.Credit != "" {
		p("  %s (%s), %s", geoInfo.Credit, geoInfo.Link, geoInfo.Month)
	}
	p("\nRecommendations (%d)", len(adv))
	for _, a := range adv {
		p("  %-6s  %s", a.Priority, clean(a.Title))
		p("          %s", clean(a.Why))
	}
	p("\nOpen the dashboard and import these files for charts and the configuration to paste.")
}

func check(args []string) error {
	files, err := expand(args)
	if err != nil {
		return err
	}
	for _, f := range files {
		lines, err := engine.Peek(f, 200)
		if err != nil {
			return err
		}
		p, _ := parse.Detect(lines, parse.Options{})
		if p == nil {
			fmt.Printf("%s: format not recognised\n", f)
			continue
		}
		ok, n := 0, 0
		var r, ex parse.Record
		for _, l := range lines {
			if l == "" || l[0] == '#' {
				continue
			}
			n++
			if p.Parse(l, &r) {
				ok, ex = ok+1, r
			}
		}
		fmt.Printf("%s: %s, %d of the first %d lines understood\n", f, p.Name(), ok, n)
		if ok > 0 {
			fmt.Printf("  time %s, client %s, %s %s, status %d, %d bytes", time.UnixMilli(ex.Time).Format(time.RFC3339), clean(ex.IP), clean(ex.Method), clean(ex.Path), ex.Status, ex.Bytes)
			if ex.LatencyUS >= 0 {
				fmt.Printf(", %.1f ms", float64(ex.LatencyUS)/1000)
			}
			fmt.Println()
		}
	}
	return nil
}
