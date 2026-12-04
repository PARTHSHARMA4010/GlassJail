package control

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
)

const token = "session-secret"

type fixture struct {
	path   string
	srv    *Server
	broker *approve.Broker
}

func start(t *testing.T, mutate func(*Config)) *fixture {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gj")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f := &fixture{path: filepath.Join(dir, "c.sock"), broker: approve.NewBroker(time.Minute)}
	cfg := Config{Token: token, Broker: f.broker, Hello: Hello{Session: "20261204-120000-abcd", Command: []string{"agent", "--go"}}}
	if mutate != nil {
		mutate(&cfg)
	}
	f.srv = NewServer(cfg)
	ln, err := Listen(f.path)
	if err != nil {
		t.Fatal(err)
	}
	go f.srv.Serve(ln)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixture) dial(t *testing.T) *Client {
	t.Helper()
	c, err := Dial(f.path, token)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// next reads a message, failing the test if none arrives promptly.
func next(t *testing.T, c *Client) Message {
	t.Helper()
	type res struct {
		m   Message
		err error
	}
	ch := make(chan res, 1)
	go func() { m, err := c.Next(); ch <- res{m, err} }()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("Next: %v", r.err)
		}
		return r.m
	case <-time.After(5 * time.Second):
		t.Fatal("no message within 5s")
		return Message{}
	}
}

func ask(b *approve.Broker, host string) <-chan approve.Answer {
	ch := make(chan approve.Answer, 1)
	go func() {
		a, _, _ := b.Ask(context.Background(), approve.Request{Host: host, Port: 443, Method: "CONNECT"})
		ch <- a
	}()
	return ch
}

func TestPromptRoundTrip(t *testing.T) {
	f := start(t, nil)
	c := f.dial(t)
	if m := next(t, c); m.Type != TypeHello || m.Hello.Session != "20261204-120000-abcd" || len(m.Pending) != 0 {
		t.Fatalf("hello = %+v", m)
	}

	answered := ask(f.broker, "api.test")
	m := next(t, c)
	if m.Type != TypeRequest || m.Request.Host != "api.test" || m.Request.Port != 443 {
		t.Fatalf("request = %+v", m)
	}
	if err := c.Answer(m.Request.ID, true, approve.ScopeSession); err != nil {
		t.Fatal(err)
	}
	if a := <-answered; !a.Allow || a.Scope != approve.ScopeSession {
		t.Errorf("answer = %+v", a)
	}
	if r := next(t, c); r.Type != TypeResolved || r.ID != m.Request.ID || !r.Allow {
		t.Errorf("resolved = %+v", r)
	}
}

func TestWrongTokenIsDisconnectedSilently(t *testing.T) {
	f := start(t, nil)
	c, err := Dial(f.path, "wrong")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if m, err := c.Next(); !IsClosed(err) {
		t.Errorf("got %+v, %v; want the connection closed without any message", m, err)
	}
}

func TestPeerAdmission(t *testing.T) {
	f := start(t, func(c *Config) { c.AdmitPeer = func(net.Conn) error { return errors.New("inside the sandbox") } })
	c, err := Dial(f.path, token)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Next(); !IsClosed(err) {
		t.Errorf("err = %v, want the connection closed", err)
	}
}

func TestPendingRequestsArriveInHello(t *testing.T) {
	f := start(t, nil)
	ask(f.broker, "early.test")
	for range 1000 {
		if _, ok := f.broker.Lookup(1); ok {
			break
		}
		time.Sleep(time.Millisecond)
	}
	c := f.dial(t)
	m := next(t, c)
	if m.Type != TypeHello || len(m.Pending) != 1 || m.Pending[0].Host != "early.test" {
		t.Errorf("hello = %+v, want the pending request", m)
	}
}

func TestSeveralWatchersFirstAnswerWins(t *testing.T) {
	f := start(t, nil)
	a, b := f.dial(t), f.dial(t)
	next(t, a)
	next(t, b)

	answered := ask(f.broker, "shared.test")
	ma, mb := next(t, a), next(t, b)
	if ma.Type != TypeRequest || mb.Type != TypeRequest || ma.Request.ID != mb.Request.ID {
		t.Fatalf("watchers saw %+v and %+v", ma, mb)
	}
	a.Answer(ma.Request.ID, false, approve.ScopeOnce)
	if got := <-answered; got.Allow {
		t.Error("request was allowed")
	}
	if r := next(t, b); r.Type != TypeResolved || r.Allow {
		t.Errorf("second watcher saw %+v, want the resolution", r)
	}
	// Answering again is harmless and explained.
	b.Answer(mb.Request.ID, true, approve.ScopeOnce)
	for {
		m := next(t, b)
		if m.Type == TypeNote {
			if !strings.Contains(m.Text, "already resolved") {
				t.Errorf("note = %q", m.Text)
			}
			break
		}
	}
}

func TestAlwaysIsPersisted(t *testing.T) {
	var mu sync.Mutex
	var saved []string
	f := start(t, func(c *Config) {
		c.Persist = func(k approve.Key, allow bool) error {
			mu.Lock()
			defer mu.Unlock()
			saved = append(saved, k.String())
			if k.Host == "unwritable.test" {
				return errors.New("disk full")
			}
			return nil
		}
	})
	c := f.dial(t)
	next(t, c)

	ok := ask(f.broker, "saved.test")
	m := next(t, c)
	c.Answer(m.Request.ID, true, approve.ScopeAlways)
	if got := <-ok; got.Scope != approve.ScopeAlways || !got.Allow {
		t.Errorf("answer = %+v", got)
	}
	mu.Lock()
	if len(saved) != 1 || saved[0] != "saved.test:443" {
		t.Errorf("persisted = %q", saved)
	}
	mu.Unlock()

	bad := ask(f.broker, "unwritable.test")
	for {
		m = next(t, c)
		if m.Type == TypeRequest && m.Request.Host == "unwritable.test" {
			break
		}
	}
	c.Answer(m.Request.ID, true, approve.ScopeAlways)
	if got := <-bad; got.Scope != approve.ScopeSession || !got.Allow {
		t.Errorf("failed persist: answer = %+v, want a session answer", got)
	}
	for {
		m = next(t, c)
		if m.Type == TypeNote {
			if !strings.Contains(m.Text, "disk full") {
				t.Errorf("note = %q", m.Text)
			}
			break
		}
	}
}

func TestAlwaysWithoutPolicyFileDegradesToSession(t *testing.T) {
	f := start(t, nil) // no Persist
	c := f.dial(t)
	next(t, c)
	got := ask(f.broker, "x.test")
	m := next(t, c)
	c.Answer(m.Request.ID, true, approve.ScopeAlways)
	if a := <-got; a.Scope != approve.ScopeSession {
		t.Errorf("answer = %+v, want session scope", a)
	}
}

func TestEventsAndBye(t *testing.T) {
	f := start(t, nil)
	c := f.dial(t)
	next(t, c)
	for f.srv.Watchers() == 0 {
		time.Sleep(time.Millisecond)
	}
	f.srv.Publish(map[string]string{"kind": "exec", "path": "/bin/ls"})
	if m := next(t, c); m.Type != TypeEvent || !strings.Contains(string(m.Event), `"path":"/bin/ls"`) {
		t.Errorf("event = %+v", m)
	}
	f.srv.Close()
	if m := next(t, c); m.Type != TypeBye {
		t.Errorf("last message = %+v, want bye", m)
	}
}

func TestListen(t *testing.T) {
	dir, _ := os.MkdirTemp("/tmp", "gj")
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "sub", "c.sock")
	os.MkdirAll(filepath.Dir(path), 0o700)
	os.WriteFile(path, []byte("stale"), 0o600) // a leftover from a crashed session

	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSocket == 0 {
		t.Errorf("socket = %v, %v; want a private socket", info, err)
	}
	// Closing the listener leaves the socket file alone: the session
	// removes it by its real name, because a long path is bound through a
	// descriptor whose number is reused once released.
	ln.Close()
	if _, err := os.Stat(path); err != nil {
		t.Errorf("after Close the socket file is gone: %v", err)
	}
}

func TestLongPaths(t *testing.T) {
	dir, _ := os.MkdirTemp("/tmp", "gj")
	defer os.RemoveAll(dir)
	long := filepath.Join(dir, strings.Repeat("deeply-nested-directory-", 5))
	path := filepath.Join(long, "control.sock")
	if len(path) <= maxSocketPath {
		t.Fatalf("test path is only %d bytes", len(path))
	}

	ln, err := Listen(path)
	if runtime.GOOS != "linux" {
		if err == nil {
			ln.Close()
			t.Error("an overlong path was accepted on a platform that can't reach it")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if info, err := os.Stat(path); err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket at the real path = %v, %v", info, err)
	}

	broker := approve.NewBroker(time.Minute)
	srv := NewServer(Config{Token: token, Broker: broker})
	go srv.Serve(ln)
	defer srv.Close()
	c, err := Dial(path, token)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if m := next(t, c); m.Type != TypeHello {
		t.Errorf("first message = %+v, want hello", m)
	}
}

// Close can run before Serve has started, when a session fails between
// creating the listener and serving it. The listener must still be closed:
// it holds a descriptor for the life of the process otherwise.
func TestCloseBeforeServeClosesTheListener(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gj")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := Listen(filepath.Join(dir, "c.sock"))
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(Config{})
	s.Close()
	if err := s.Serve(ln); err != nil {
		t.Errorf("Serve after Close = %v, want nil", err)
	}
	if err := ln.Close(); err == nil {
		t.Error("the listener was still open after Serve returned")
	}
}

// An answer can lose a race with the timeout, or with another watcher,
// after the rule it asked for has already been written to the policy file.
// Saying nothing would leave the impression that the connection was
// allowed, when it was refused.
func TestAnswerThatDecidedNothingSaysSo(t *testing.T) {
	var saved []string
	var mu sync.Mutex
	var f *fixture
	resolveFirst := func(k approve.Key, _ bool) error {
		mu.Lock()
		saved = append(saved, k.String())
		mu.Unlock()
		// The prompt expires while the answer is being saved: this is the
		// window between looking the request up and responding to it.
		pending, unsub := f.broker.Subscribe(func(approve.Request) {}, func(approve.Request, approve.Answer, string) {})
		unsub()
		for _, r := range pending {
			f.broker.Respond(r.ID, approve.Answer{Allow: false, Scope: approve.ScopeOnce})
		}
		return nil
	}
	f = start(t, func(cfg *Config) { cfg.Persist = resolveFirst })
	c := f.dial(t)
	next(t, c) // hello

	got := ask(f.broker, "raced.test")
	m := next(t, c)
	if m.Type != TypeRequest {
		t.Fatalf("message = %+v, want a request", m)
	}
	c.Answer(m.Request.ID, true, approve.ScopeAlways)
	if a := <-got; a.Allow {
		t.Error("the connection was allowed, although the prompt had already expired")
	}
	for {
		if n := next(t, c); n.Type == TypeNote {
			if !strings.Contains(n.Text, "did not decide it") || !strings.Contains(n.Text, "saved to the policy") {
				t.Errorf("note = %q", n.Text)
			}
			break
		}
	}
	mu.Lock()
	if len(saved) != 1 {
		t.Errorf("persisted = %q, want the rule the answer asked for", saved)
	}
	mu.Unlock()
}
