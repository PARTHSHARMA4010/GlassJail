package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
	"github.com/PARTHSHARMA4010/GlassJail/internal/control"
	"github.com/PARTHSHARMA4010/GlassJail/internal/egress"
	"github.com/PARTHSHARMA4010/GlassJail/internal/intent"
	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *syncBuffer) waitFor(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(s.String(), want) {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("output never contained %q; got:\n%s", want, s.String())
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gj")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestWatchAnswersPrompts(t *testing.T) {
	broker := approve.NewBroker(time.Minute)
	srv := control.NewServer(control.Config{
		Token: "t", Broker: broker,
		Hello: control.Hello{Session: "20261204-120000-abcd", Command: []string{"agent", "--go"}},
	})
	sock := filepath.Join(shortTempDir(t), "c.sock")
	ln, err := control.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	defer srv.Close()

	c, err := control.Dial(sock, "t")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	stdin, typed := io.Pipe()
	out := &syncBuffer{}
	exit := make(chan int, 1)
	go func() { exit <- runWatch(stdin, out, c, true) }()
	out.waitFor(t, "Watching session 20261204-120000-abcd: agent --go")

	ask := func(host string, proc *approve.Process) <-chan approve.Answer {
		ch := make(chan approve.Answer, 1)
		go func() {
			a, _, _ := broker.Ask(context.Background(), approve.Request{Host: host, Port: 443, Method: "CONNECT", Proc: proc})
			ch <- a
		}()
		return ch
	}

	first := ask("api.test", &approve.Process{Pid: 4242, Cmd: "curl https://api.test"})
	out.waitFor(t, "curl https://api.test  (pid 4242)")
	out.waitFor(t, "wants to connect to  api.test:443")

	second := ask("second.test", nil) // queued behind the first prompt
	out.waitFor(t, "+ queued: second.test:443")

	fmt.Fprintln(typed, "what?") // not a valid answer
	out.waitFor(t, "Type one of")
	fmt.Fprintln(typed, "S") // keys are case-insensitive
	if a := <-first; !a.Allow || a.Scope != approve.ScopeSession {
		t.Errorf("first answer = %+v", a)
	}
	out.waitFor(t, "→ allowed for this session")

	out.waitFor(t, "A program wants to connect to  second.test:443")
	fmt.Fprintln(typed, "d")
	if a := <-second; a.Allow || a.Scope != approve.ScopeOnce {
		t.Errorf("second answer = %+v", a)
	}
	out.waitFor(t, "→ denied once")

	srv.Publish(map[string]any{"kind": "net", "decision": "allow", "host": "api.test", "port": 443, "reason": "rule: api.test"})
	out.waitFor(t, "net allow api.test:443 (rule: api.test)")

	srv.Close()
	if code := <-exit; code != 0 {
		t.Errorf("exit code = %d, want 0 after the session ends", code)
	}
	if !strings.Contains(out.String(), "The session ended.") {
		t.Errorf("no farewell in output:\n%s", out.String())
	}
}

func TestWatchWithAnotherWatcherAnswering(t *testing.T) {
	broker := approve.NewBroker(time.Minute)
	srv := control.NewServer(control.Config{Token: "t", Broker: broker})
	sock := filepath.Join(shortTempDir(t), "c.sock")
	ln, _ := control.Listen(sock)
	go srv.Serve(ln)
	defer srv.Close()
	c, err := control.Dial(sock, "t")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	stdin, _ := io.Pipe()
	out := &syncBuffer{}
	go runWatch(stdin, out, c, false)
	out.waitFor(t, "Watching session")

	go broker.Ask(context.Background(), approve.Request{Host: "x.test", Port: 443, Method: "CONNECT"})
	out.waitFor(t, "approval needed")
	req := func() approve.Request {
		for range 1000 {
			if r, ok := broker.Lookup(1); ok {
				return r
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("request never appeared")
		return approve.Request{}
	}()
	broker.Respond(req.ID, approve.Answer{Allow: true, Scope: approve.ScopeOnce}) // answered elsewhere
	out.waitFor(t, "(already allowed: answered)")
}

func TestWatchRejectedConnection(t *testing.T) {
	srv := control.NewServer(control.Config{Token: "right", Broker: approve.NewBroker(time.Minute)})
	sock := filepath.Join(shortTempDir(t), "c.sock")
	ln, _ := control.Listen(sock)
	go srv.Serve(ln)
	defer srv.Close()

	c, err := control.Dial(sock, "wrong")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	stdin, _ := io.Pipe()
	if code := runWatch(stdin, &syncBuffer{}, c, false); code != 1 {
		t.Errorf("exit code = %d, want 1 for a refused connection", code)
	}
}

// A connection through the proxy is labelled with the tool call it was asked
// for during, as a program or a file change is. The report of its end is not
// another action, and stays unlabelled.
func TestAttributeLabelsConnectionsThroughTheProxy(t *testing.T) {
	tracker := intent.NewTracker()
	start := intent.Announcement{Phase: intent.PhaseStart, Tool: "Bash", Detail: "curl https://github.com"}
	if _, err := tracker.Apply(start, time.Now()); err != nil {
		t.Fatal(err)
	}
	decision := attribute(egress.Event{Kind: egress.KindNet, Host: "github.com", Port: 443, Decision: egress.DecisionAllow}, tracker).(egress.Event)
	if decision.Call != 1 || decision.Tool == "" {
		t.Errorf("decision = %+v, want it labelled with call 1", decision)
	}
	end := attribute(egress.Event{Kind: egress.KindNetEnd, Host: "github.com", Port: 443}, tracker).(egress.Event)
	if end.Call != 0 || end.Tool != "" {
		t.Errorf("end = %+v, want it unlabelled", end)
	}
}

func TestFindWatchable(t *testing.T) {
	store := &record.Store{Dir: filepath.Join(shortTempDir(t), "sessions")}
	start := func(id string, network bool, finish bool, socket bool) {
		rec, err := store.Start(record.Session{ID: id, Network: network, Started: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
		if socket {
			os.WriteFile(store.ControlPath(id), nil, 0o600)
		}
		if finish {
			rec.Finish(0)
		}
	}
	start("20261204-100000-aaaa", true, false, true)  // running, watchable (older)
	start("20261204-110000-bbbb", false, false, true) // no network proxy
	start("20261204-120000-cccc", true, true, true)   // finished
	start("20261204-130000-dddd", true, false, false) // crashed: no socket

	s, err := findWatchable(store, "")
	if err != nil || s.ID != "20261204-100000-aaaa" {
		t.Errorf("default = %v, %v; want the running session with a socket", s, err)
	}
	if s, err := findWatchable(store, "20261204-1000"); err != nil || s.ID != "20261204-100000-aaaa" {
		t.Errorf("by prefix = %v, %v", s, err)
	}
	for _, ref := range []string{"20261204-110000-bbbb", "20261204-120000-cccc"} {
		if _, err := findWatchable(store, ref); err == nil {
			t.Errorf("findWatchable(%s): want an error", ref)
		}
	}
	empty := &record.Store{Dir: filepath.Join(shortTempDir(t), "none")}
	if _, err := findWatchable(empty, ""); err == nil || !strings.Contains(err.Error(), "no running session") {
		t.Errorf("empty store: err = %v", err)
	}
}

func TestWithEnv(t *testing.T) {
	got := withEnv([]string{"A=1", "HTTP_PROXY=old", "B=2"}, []string{"HTTP_PROXY=new", "NO_PROXY=x"})
	want := "A=1 B=2 HTTP_PROXY=new NO_PROXY=x"
	if strings.Join(got, " ") != want {
		t.Errorf("withEnv = %q, want %q", got, want)
	}

	// A nil environment means "inherit this process's", so additions must
	// not replace it. Getting this wrong left a command with no PATH.
	t.Setenv("GLASSJAIL_TEST_MARKER", "present")
	got = withEnv(nil, []string{"ADDED=1"})
	var sawMarker, sawAdded, sawPath bool
	for _, kv := range got {
		switch {
		case kv == "GLASSJAIL_TEST_MARKER=present":
			sawMarker = true
		case kv == "ADDED=1":
			sawAdded = true
		case strings.HasPrefix(kv, "PATH="):
			sawPath = true
		}
	}
	if !sawMarker || !sawAdded || !sawPath {
		t.Errorf("withEnv(nil, …) = %q; want this process's environment plus the addition", got)
	}
}

func TestPolicySaver(t *testing.T) {
	dir := t.TempDir()
	trust := &policy.TrustStore{Path: filepath.Join(dir, "state", "trusted.json")}
	path := filepath.Join(dir, policy.FileName)
	original := policy.StrictJSON()
	if err := os.WriteFile(path, original, 0o644); err != nil {
		t.Fatal(err)
	}
	canon, _ := policy.Canonical(path)

	save := policySaver(policy.Source{Path: canon, Data: original}, trust)
	// Successive saves chain: each one starts from the content the last wrote.
	for _, host := range []string{"a.test", "b.test"} {
		if err := save(approve.Key{Host: host, Port: 443}, true); err != nil {
			t.Fatalf("save %s: %v", host, err)
		}
	}
	data, _ := os.ReadFile(canon)
	p, err := policy.Parse(data)
	if err != nil || !contains(p.Network.Proxy.Allow, "a.test:443") || !contains(p.Network.Proxy.Allow, "b.test:443") {
		t.Fatalf("saved policy = %s, %v", data, err)
	}
	if err := save(approve.Key{Host: "bad.test", Port: 443}, false); err != nil || !contains(mustParse(t, canon).Network.Proxy.Deny, "bad.test:443") {
		t.Errorf("deny save failed: %v", err)
	}

	// The confined command rewrites its own policy: the next save must refuse.
	os.WriteFile(canon, append(data, ' '), 0o644)
	if err := save(approve.Key{Host: "c.test", Port: 443}, true); err == nil {
		t.Error("save succeeded after the policy file was changed behind the session's back")
	}

	builtin := policySaver(policy.Source{Data: policy.DefaultJSON()}, trust)
	if err := builtin(approve.Key{Host: "d.test", Port: 443}, true); err == nil || !strings.Contains(err.Error(), "policy init -strict") {
		t.Errorf("built-in policy: err = %v", err)
	}
}

func mustParse(t *testing.T, path string) *policy.Policy {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
