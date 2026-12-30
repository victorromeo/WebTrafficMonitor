package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"webtrafficmonitor/engine"
)

// Who may do what. A viewer sees everything and changes nothing.
const (
	nobody = iota
	viewer
	owner
)

const (
	cookieName = "wtm"
	cookieDays = 30
	freeTries  = 5   // wrong passwords before an address has to wait
	allTries   = 100 // in a minute, from everywhere together, before attempts are slowed down
	slowPlaces = 20  // attempts that may wait at the same time
	tellTries  = 10  // wrong passwords before the user is told
	onceTime   = 2 * time.Minute
)

// KeyName is the file in the data folder that holds the access key.
const KeyName = "access-key"

// AccessKey reads the key of a data folder, or makes one. Only the user who
// runs the monitor can read the file, so the key keeps out other accounts of
// the same computer.
func AccessKey(dir string) (string, error) {
	p := filepath.Join(dir, KeyName)
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		key := RandomKey()
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return "", err
		}
		_, err = f.WriteString(key + "\n")
		return key, errors.Join(err, f.Close())
	}
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(b))
	if len(key) < 32 {
		return "", fmt.Errorf("%s is damaged; delete it to get a new key", p)
	}
	if fi, err := os.Stat(p); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(p, 0o600); err != nil {
			return "", err
		}
	}
	return key, nil
}

// RandomKey makes a key nobody can guess.
func RandomKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func same(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

// role says what a password or key is good for.
func (s *server) role(p string) int {
	r := nobody
	for _, x := range []struct {
		want string
		role int
	}{{s.o.Viewer, viewer}, {s.o.Password, owner}, {s.o.Key, owner}} {
		if x.want != "" && same(p, x.want) {
			r = x.role
		}
	}
	return r
}

// ---- the cookie that remembers a sign-in ----

func (s *server) sign(role int, until int64) string {
	h := hmac.New(sha256.New, []byte(s.o.Secret))
	fmt.Fprintf(h, "%d|%d|%x|%x|%x", role, until, sha256.Sum256([]byte(s.o.Password)), sha256.Sum256([]byte(s.o.Viewer)), sha256.Sum256([]byte(s.o.Key)))
	return hex.EncodeToString(h.Sum(nil))
}

func (s *server) remember(w http.ResponseWriter, r *http.Request, role int) {
	until := time.Now().Add(cookieDays * 24 * time.Hour).Unix()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: fmt.Sprintf("%d.%d.%s", role, until, s.sign(role, until)), Path: "/", MaxAge: cookieDays * 24 * 3600, HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.encrypted(r)})
}

// encrypted says whether the browser's connection is, here or in a proxy.
func (s *server) encrypted(r *http.Request) bool {
	return s.o.TLS || s.o.Proxies.Knows(host(r)) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *server) remembered(r *http.Request) int {
	for _, c := range r.CookiesNamed(cookieName) {
		p := strings.Split(c.Value, ".")
		if len(p) != 3 {
			continue
		}
		role, e1 := strconv.Atoi(p[0])
		until, e2 := strconv.ParseInt(p[1], 10, 64)
		if e1 == nil && e2 == nil && (role == viewer || role == owner) && time.Now().Unix() < until && hmac.Equal([]byte(p[2]), []byte(s.sign(role, until))) {
			return role
		}
	}
	return nobody
}

// ---- guessing ----

type tries struct {
	n     int
	until time.Time // no attempt counts before this
	last  time.Time
}

type limiter struct {
	mu     sync.Mutex
	by     map[string]*tries
	good   map[string]time.Time // who signed in, and when
	minute time.Time
	all    int // in this minute
	since  time.Time
	failed int // since then
	told   bool
	now    func() time.Time
}

// host is the other end of the connection.
func host(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// from is who an attempt is counted against: an address, or an IPv6 network.
func (s *server) from(r *http.Request) string {
	h := host(r)
	if s.o.Proxies != nil {
		h = s.o.Proxies.Visitor(h, strings.Join(r.Header.Values("X-Forwarded-For"), ","))
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return h
	}
	if a = a.Unmap().WithZone(""); a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// wait says how long an address has to wait before its next attempt.
func (l *limiter) wait(who string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	w := time.Duration(0)
	if t := l.by[who]; t != nil {
		w = t.until.Sub(now)
	}
	return max(w, 0)
}

// busy says whether so many wrong passwords come in, from everywhere, that
// someone new has to be slowed down. Whoever signed in before is not.
func (l *limiter) busy(who string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	return now.Sub(l.minute) < time.Minute && l.all >= allTries && now.Sub(l.good[who]) > cookieDays*24*time.Hour
}

// fail counts a wrong password. It returns how many there were lately if it
// is time to tell the user, or 0.
func (l *limiter) fail(who string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.by == nil {
		l.by = map[string]*tries{}
	}
	if now.Sub(l.minute) >= time.Minute {
		l.minute, l.all = now, 0
	}
	l.all++
	if len(l.by) >= 10_000 {
		for k, t := range l.by {
			if now.Sub(t.last) > 30*time.Minute {
				delete(l.by, k)
			}
		}
	}
	t := l.by[who]
	if t == nil {
		t = &tries{}
		if len(l.by) < 10_000 {
			l.by[who] = t
		}
	}
	if now.Sub(t.last) > 30*time.Minute {
		t.n = 0
	}
	t.n++
	t.last = now
	if t.n >= freeTries {
		t.until = now.Add(min(time.Second<<min(t.n-freeTries, 10), 15*time.Minute))
	}
	if now.Sub(l.since) >= engine.SigninEvery {
		l.since, l.failed, l.told = now, 0, false
	}
	l.failed++
	if l.failed >= tellTries && !l.told {
		l.told = true
		return l.failed
	}
	return 0
}

func (l *limiter) forget(who string) {
	l.mu.Lock()
	delete(l.by, who)
	if l.good == nil || len(l.good) >= 10_000 {
		l.good = map[string]time.Time{}
	}
	l.good[who] = l.now()
	l.mu.Unlock()
}

// enter decides who a request comes from. If it returns nobody, the request
// has been answered.
func (s *server) enter(w http.ResponseWriter, r *http.Request) int {
	if s.o.Password == "" && s.o.Key == "" {
		return owner
	}
	if k := r.URL.Query().Get("key"); k != "" && r.Method == http.MethodGet && r.URL.Path == "/" {
		if s.o.Key != "" && same(k, s.o.Key) || s.useOnce(k) {
			s.remember(w, r, owner)
			http.Redirect(w, r, "/", http.StatusSeeOther) // so the key does not stay in the address bar
			return nobody
		}
	}
	if role := s.remembered(r); role != nobody {
		return role
	}
	who := s.from(r)
	if _, p, ok := r.BasicAuth(); ok {
		d := s.tries.wait(who)
		if d == 0 && s.tries.busy(who) {
			select {
			case s.slow <- struct{}{}:
				select {
				case <-time.After(s.pause):
				case <-r.Context().Done():
				}
				<-s.slow
				d = s.tries.wait(who) // others of the same address may have failed by now
			default:
				d = s.pause
			}
		}
		if d > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(d/time.Second)+1))
			http.Error(w, "Too many wrong passwords. Try again in a while.", http.StatusTooManyRequests)
			return nobody
		}
		if role := s.role(p); role != nobody {
			s.tries.forget(who)
			s.remember(w, r, role)
			return role
		}
		if n := s.tries.fail(who); n > 0 {
			go s.e.SigninFailed(who, n)
		}
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="Web Traffic Monitor", charset="UTF-8"`)
	msg := "Password required."
	if s.o.Password == "" {
		msg = "Open the dashboard with the link the monitor printed when it started, or run: wtm link\nYou can also enter the key from that link as the password."
	}
	http.Error(w, msg, http.StatusUnauthorized)
	return nobody
}

// useOnce accepts the key that was handed to the browser at the start. That
// key was visible to other programs for a moment, so it works only once.
func (s *server) useOnce(k string) bool {
	s.onceMu.Lock()
	defer s.onceMu.Unlock()
	if s.o.Once == "" || time.Since(s.start) > onceTime || !same(k, s.o.Once) {
		return false
	}
	s.o.Once = ""
	return true
}

// ---- files ----

// allowed says whether the dashboard may read files there. It only matters
// when the dashboard can be reached from other computers.
func (s *server) allowed(path string) error {
	if s.o.Folders == nil {
		return nil
	}
	path = filepath.Clean(strings.Trim(strings.TrimSpace(path), `"`))
	if i := strings.IndexAny(path, "*?["); i >= 0 {
		path = path[:i] + "x" // the folder is what counts
	}
	var real func(string) string // links resolved, as far as the path exists
	real = func(p string) string {
		if x, err := filepath.EvalSymlinks(p); err == nil {
			return x
		}
		if d := filepath.Dir(p); d != p {
			return filepath.Join(real(d), filepath.Base(p))
		}
		return p
	}
	at := real(path)
	for _, f := range s.o.Folders {
		if rel, err := filepath.Rel(real(f), at); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil
		}
	}
	return errors.New("this dashboard can be reached from other computers, so it only reads files in the folders named at the start. Add this one with -allow-folder")
}
