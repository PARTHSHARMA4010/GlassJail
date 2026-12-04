package ui

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
	"github.com/PARTHSHARMA4010/GlassJail/internal/control"
	"github.com/PARTHSHARMA4010/GlassJail/internal/egress"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

const token = "dashboard-token"

// seedStore writes one finished session with a few events.
func seedStore(t *testing.T) (*record.Store, string) {
	t.Helper()
	store := &record.Store{Dir: filepath.Join(t.TempDir(), "sessions")}
	rec, err := store.Start(record.Session{
		Argv: []string{"sh", "-c", "curl https://api.test"}, Dir: "/work", Walls: true,
		Policy: "built-in default", LandlockABI: 8, Network: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	events := []any{
		sandbox.Event{Time: time.Now().UTC(), Kind: sandbox.KindExec, Pid: 10, PPid: 1,
			Path: "/bin/sh", Resolved: "/bin/sh", Argv: []string{"sh", "-c", "curl https://api.test"}},
		sandbox.Event{Time: time.Now().UTC(), Kind: sandbox.KindExec, Pid: 11, PPid: 10,
			Path: "/usr/bin/curl", Resolved: "/usr/bin/curl", Argv: []string{"curl", "https://api.test"}},
		egress.Event{Time: time.Now().UTC(), Kind: egress.KindNet, Conn: 1, Method: "CONNECT",
			Host: "api.test", Port: 443, Decision: egress.DecisionAllow, Reason: "rule: api.test"},
		egress.Event{Time: time.Now().UTC(), Kind: egress.KindNetEnd, Conn: 1, Host: "api.test", Port: 443,
			Sent: 120, Received: 3400},
	}
	for _, e := range events {
		if err := rec.Record(e); err != nil {
			t.Fatal(err)
		}
	}
	sess, err := rec.Finish(0)
	if err != nil {
		t.Fatal(err)
	}
	return store, sess.ID
}

func newServer(t *testing.T, live *Live) (*Server, *record.Store, string) {
	t.Helper()
	store, id := seedStore(t)
	return New(Config{Store: store, Session: id, Token: token, Live: live, Assets: Assets()}), store, id
}

// get sends a request to the server; auth and Host default to valid values.
func get(t *testing.T, s *Server, path string, modify func(*http.Request)) *http.Response {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	if modify != nil {
		modify(r)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w.Result()
}

func TestAnonymousRequestsAreRefused(t *testing.T) {
	s, _, _ := newServer(t, nil)
	for _, path := range []string{"/", "/index.html", "/api/sessions", "/api/session", "/api/stream"} {
		resp := get(t, s, path, func(r *http.Request) { r.Header.Del("Authorization") })
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s without a token: status = %d, want 401", path, resp.StatusCode)
		}
		body, _ := io.ReadAll(resp.Body)
		if strings.Contains(string(body), "api.test") {
			t.Errorf("%s leaked session data to an unauthenticated request", path)
		}
	}
	// A wrong token is refused too.
	resp := get(t, s, "/api/sessions", func(r *http.Request) { r.Header.Set("Authorization", "Bearer wrong") })
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong token: status = %d, want 401", resp.StatusCode)
	}
	// A server without a token serves nobody.
	empty := New(Config{Store: &record.Store{Dir: t.TempDir()}})
	if resp := get(t, empty, "/api/sessions", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("server with no token: status = %d, want 401", resp.StatusCode)
	}
}

// The link carries the key once; a cookie then authenticates the page's own
// script, stylesheet, and event stream, which a browser cannot add headers to.
func TestLinkSetsCookieAndStripsTheKey(t *testing.T) {
	s, _, _ := newServer(t, nil)

	resp := get(t, s, "/?"+tokenParam+"="+token, func(r *http.Request) { r.Header.Del("Authorization") })
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303 to the same page without the key", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); strings.Contains(loc, token) || strings.Contains(loc, tokenParam+"=") {
		t.Errorf("the redirect still carries the key: %q", loc)
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == tokenCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no cookie was set")
	}
	if cookie.Value != token || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
		t.Errorf("cookie = %+v; want the key, HttpOnly, SameSite=Strict, path /", cookie)
	}

	// With the cookie, requests that cannot carry a header are served.
	for _, path := range []string{"/", "/assets/app.css", "/assets/app.js", "/api/stream"} {
		resp := get(t, s, path, func(r *http.Request) {
			r.Header.Del("Authorization")
			r.AddCookie(cookie)
		})
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s with the cookie: status = %d, want 200", path, resp.StatusCode)
		}
	}
	// A wrong cookie is refused.
	resp = get(t, s, "/api/sessions", func(r *http.Request) {
		r.Header.Del("Authorization")
		r.AddCookie(&http.Cookie{Name: tokenCookie, Value: "wrong"})
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong cookie: status = %d, want 401", resp.StatusCode)
	}
}

func TestRequestsForOtherHostsAreRefused(t *testing.T) {
	s, _, _ := newServer(t, nil)
	for _, host := range []string{"dashboard.example.com", "glassjail.test:8080", "192.168.1.5:8080"} {
		resp := get(t, s, "/api/sessions", func(r *http.Request) { r.Host = host })
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: status = %d, want 421", host, resp.StatusCode)
		}
	}
	for _, host := range []string{"127.0.0.1:8080", "localhost:8080", "[::1]:8080", "127.0.0.1"} {
		resp := get(t, s, "/api/sessions", func(r *http.Request) { r.Host = host })
		if resp.StatusCode != http.StatusOK {
			t.Errorf("Host %q: status = %d, want 200", host, resp.StatusCode)
		}
	}
}

func TestSessionAndListing(t *testing.T) {
	s, _, id := newServer(t, nil)

	resp := get(t, s, "/api/sessions", nil)
	var list struct {
		Sessions []record.Session `json:"sessions"`
		Current  string           `json:"current"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list.Sessions) != 1 || list.Sessions[0].ID != id || list.Current != id {
		t.Errorf("listing = %+v", list)
	}

	resp = get(t, s, "/api/session", nil)
	var page Page
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		t.Fatal(err)
	}
	if page.Live {
		t.Error("a finished session was reported as live")
	}
	if page.Summary.Runs != 2 || len(page.Summary.Destinations) != 1 {
		t.Errorf("summary = %+v", page.Summary)
	}
	if page.Summary.Session.Events != 4 {
		t.Errorf("event count = %d, want the 4 recorded events", page.Summary.Session.Events)
	}
	if d := page.Summary.Destinations[0]; d.Host != "api.test" || d.Received != 3400 {
		t.Errorf("destination = %+v", d)
	}
	if len(page.Summary.Tree) != 1 || len(page.Summary.Tree[0].Children) != 1 {
		t.Errorf("process tree = %+v", page.Summary.Tree)
	}

	if resp := get(t, s, "/api/session?id=20991231-235959-ffff", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown session: status = %d, want 404", resp.StatusCode)
	}
}

func TestStaticAssets(t *testing.T) {
	s, _, _ := newServer(t, nil)
	resp := get(t, s, "/", nil)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "GlassJail") {
		t.Errorf("status = %d, body = %q", resp.StatusCode, body)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("Content-Security-Policy = %q", csp)
	}
	// Unknown paths fall back to the page, so in-page navigation works.
	if resp := get(t, s, "/sessions/20261204-120000-aaaa", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("unknown path: status = %d, want 200", resp.StatusCode)
	}

	// A path that tries to climb out of the built files must not reach the
	// filesystem; it falls back to the page like any other unknown path.
	for _, path := range []string{
		"/../../../../etc/passwd",
		"/..%2f..%2fetc%2fpasswd",
		"/assets/../../../../etc/hostname",
		"//etc/passwd",
	} {
		resp := get(t, s, path, nil)
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode == http.StatusOK && !strings.Contains(string(body), "GlassJail") {
			t.Errorf("%s served something that is not the dashboard: %q", path, firstLine(string(body)))
		}
		if strings.Contains(string(body), "root:") {
			t.Errorf("%s served a system file", path)
		}
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// TestPageLoadsWithoutBeingBlocked covers two faults that left the
// dashboard blank: the policy header refused the page's own inline script,
// and the stylesheet was served with a type browsers reject.
func TestPageLoadsWithoutBeingBlocked(t *testing.T) {
	s, _, _ := newServer(t, nil)

	index, err := fs.ReadFile(Assets(), "index.html")
	if err != nil {
		t.Fatal(err)
	}
	csp := get(t, s, "/", nil).Header.Get("Content-Security-Policy")
	var scriptSrc string
	for _, directive := range strings.Split(csp, ";") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(directive), "script-src "); ok {
			scriptSrc = rest
		}
	}
	if scriptSrc == "" {
		t.Fatalf("the policy has no script-src directive: %s", csp)
	}
	for _, m := range inlineScript.FindAllSubmatch(index, -1) {
		if len(m[1]) == 0 {
			continue
		}
		sum := sha256.Sum256(m[1])
		digest := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if !strings.Contains(scriptSrc, digest) {
			t.Errorf("the policy does not allow the page's inline script\n  script-src: %s\n  want digest: %s", scriptSrc, digest)
		}
	}
	if strings.Contains(scriptSrc, "'unsafe-inline'") {
		t.Errorf("inline scripts are allowed in general: script-src %s", scriptSrc)
	}

	for path, want := range map[string]string{
		"/assets/app.css": "text/css",
		"/assets/app.js":  "text/javascript",
		"/":               "text/html",
	} {
		resp := get(t, s, path, nil)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: status = %d", path, resp.StatusCode)
			continue
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, want) {
			t.Errorf("%s: Content-Type = %q, want %q", path, ct, want)
		}
	}
}

// liveSession starts a control server and a Live relaying from it.
func liveSession(t *testing.T) (*Live, *approve.Broker, *control.Server) {
	t.Helper()
	broker := approve.NewBroker(time.Minute)
	srv := control.NewServer(control.Config{Token: "ctl", Broker: broker, Hello: control.Hello{Session: "live"}})
	dir := t.TempDir()
	if len(dir) > 60 {
		dir = "/tmp"
	}
	ln, err := control.Listen(filepath.Join(dir, "c.sock"))
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(srv.Close)

	client, err := control.Dial(ln.Addr().String(), "ctl")
	if err != nil {
		t.Fatal(err)
	}
	live := NewLive(client)
	go live.Run()
	return live, broker, srv
}

func TestLiveStreamAndAnswer(t *testing.T) {
	live, broker, ctl := liveSession(t)
	s, _, _ := newServer(t, live)

	// A real server, because streaming needs a live connection.
	ln, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.Serve(ln)
	base := "http://" + ln.Addr().String()
	if host, _, _ := net.SplitHostPort(ln.Addr().String()); host != "127.0.0.1" {
		t.Fatalf("the dashboard listens on %s, want loopback only", ln.Addr())
	}

	// Behave like a browser: open the printed link, keep the cookie, then
	// subscribe to the stream with no key in the address.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar}
	landing, err := browser.Get(base + "/?" + tokenParam + "=" + token)
	if err != nil {
		t.Fatal(err)
	}
	landing.Body.Close()
	if landing.Request.URL.RawQuery != "" {
		t.Errorf("the key stayed in the address: %q", landing.Request.URL.String())
	}

	stream, err := browser.Get(base + "/api/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	if ct := stream.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q", ct)
	}
	lines := bufio.NewScanner(stream.Body)
	readUpdate := func() (string, Update) {
		t.Helper()
		var kind string
		for lines.Scan() {
			line := lines.Text()
			switch {
			case strings.HasPrefix(line, "event: "):
				kind = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				var u Update
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &u); err != nil {
					t.Fatal(err)
				}
				return kind, u
			}
		}
		t.Fatal("the stream ended early")
		return "", Update{}
	}

	answered := make(chan approve.Answer, 1)
	go func() {
		a, _, _ := broker.Ask(t.Context(), approve.Request{Host: "new.test", Port: 443, Method: "CONNECT"})
		answered <- a
	}()
	kind, u := readUpdate()
	if kind != UpdateRequest || u.Request.Host != "new.test" {
		t.Fatalf("first update = %s, %+v", kind, u)
	}

	body := fmt.Sprintf(`{"id":%d,"allow":true,"scope":"session"}`, u.Request.ID)
	resp, err := http.Post(base+"/api/answer", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("answer with no key at all: status = %d, want 401", resp.StatusCode)
	}

	resp, err = browser.Post(base+"/api/answer", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNoContent {
		msg, _ := io.ReadAll(resp.Body)
		t.Fatalf("answer: status = %d, body = %s", resp.StatusCode, msg)
	}
	if a := <-answered; !a.Allow || a.Scope != approve.ScopeSession {
		t.Errorf("answer = %+v", a)
	}
	if kind, u := readUpdate(); kind != UpdateResolved || !u.Allow {
		t.Errorf("resolution update = %s, %+v", kind, u)
	}

	ctl.Publish(map[string]string{"kind": "exec", "path": "/bin/ls"})
	if kind, u := readUpdate(); kind != UpdateEvent || !strings.Contains(string(u.Event), "/bin/ls") {
		t.Errorf("event update = %s, %+v", kind, u)
	}

	ctl.Close()
	if kind, _ := readUpdate(); kind != UpdateEnded {
		t.Errorf("last update = %s, want %s", kind, UpdateEnded)
	}
}

func TestAnswerRejectedForFinishedSessions(t *testing.T) {
	s, _, _ := newServer(t, nil)
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/answer",
		strings.NewReader(`{"id":1,"allow":true,"scope":"once"}`))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusConflict {
		t.Errorf("status = %d, want 409", w.Code)
	}
}

func TestAnswerChecksOriginAndScope(t *testing.T) {
	live, _, _ := liveSession(t)
	s, _, _ := newServer(t, live)
	post := func(origin, body string) int {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/answer", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code
	}
	good := `{"id":1,"allow":true,"scope":"once"}`
	if code := post("http://evil.example.com", good); code != http.StatusForbidden {
		t.Errorf("another page's Origin: status = %d, want 403", code)
	}
	if code := post("http://127.0.0.1:8080", good); code == http.StatusForbidden {
		t.Error("the dashboard's own Origin was refused")
	}
	if code := post("", `{"id":1,"allow":true,"scope":"forever"}`); code != http.StatusBadRequest {
		t.Errorf("unknown scope: status = %d, want 400", code)
	}
}

func TestStreamEndsImmediatelyForFinishedSessions(t *testing.T) {
	s, _, _ := newServer(t, nil)
	resp := get(t, s, "/api/stream", nil)
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "event: "+UpdateEnded) {
		t.Errorf("stream body = %q", body)
	}
}

func TestURLIncludesToken(t *testing.T) {
	ln, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := URL(ln, "abc/def")
	if !strings.HasPrefix(got, "http://127.0.0.1:") || !strings.HasSuffix(got, "?t=abc%2Fdef") {
		t.Errorf("URL = %q", got)
	}
}

func TestNewTokenIsRandom(t *testing.T) {
	a, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewToken()
	if a == b || len(a) != 64 {
		t.Errorf("tokens %q and %q", a, b)
	}
}
