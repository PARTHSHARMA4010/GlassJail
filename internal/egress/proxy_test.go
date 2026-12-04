package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
	"github.com/PARTHSHARMA4010/GlassJail/internal/hostrule"
)

type eventLog struct {
	mu     sync.Mutex
	events []Event
}

func (l *eventLog) add(e Event) { l.mu.Lock(); l.events = append(l.events, e); l.mu.Unlock() }

func (l *eventLog) all() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Event(nil), l.events...)
}

// waitFor returns the first event of kind for host once it has been logged.
func (l *eventLog) waitFor(t *testing.T, kind, host string) Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range l.all() {
			if e.Kind == kind && e.Host == host {
				return e
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("no %s event for %s; events: %+v", kind, host, l.all())
	return Event{}
}

func mustRules(t *testing.T, allow, deny []string, def string) *hostrule.Rules {
	t.Helper()
	r, err := hostrule.NewRules(allow, deny, def)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// startProxy runs a proxy on loopback. Host names resolve to 127.0.0.1.
func startProxy(t *testing.T, cfg Config) (addr string, events *eventLog) {
	t.Helper()
	events = &eventLog{}
	cfg.OnEvent = events.add
	if cfg.Lookup == nil {
		cfg.Lookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
	}
	p := New(cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p.Serve(ln)
	t.Cleanup(p.Close)
	return ln.Addr().String(), events
}

// connectVia sends a CONNECT request and returns the response and the open
// connection, positioned after the response headers.
func connectVia(t *testing.T, proxy, target, trailing string) (*http.Response, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n%s", target, target, trailing)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp, c, br
}

func echoServer(t *testing.T) (port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return string(b)
}

func TestTunnelEndToEnd(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello from upstream")
	}))
	defer upstream.Close()
	port := upstream.Listener.Addr().(*net.TCPAddr).Port

	addr, events := startProxy(t, Config{
		Rules: mustRules(t, []string{"allowed.test:*"}, nil, "deny"), AllowPrivate: true,
	})
	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test certificate
	}}
	resp, err := client.Get(fmt.Sprintf("https://allowed.test:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	if got := body(t, resp); got != "hello from upstream" {
		t.Errorf("body = %q", got)
	}
	client.CloseIdleConnections()

	e := events.waitFor(t, KindNet, "allowed.test")
	if e.Decision != DecisionAllow || e.Method != "CONNECT" || e.Reason != "rule: allowed.test:*" || e.Port != port {
		t.Errorf("decision event = %+v", e)
	}
	end := events.waitFor(t, KindNetEnd, "allowed.test")
	if end.Conn != e.Conn || end.Sent == 0 || end.Received == 0 {
		t.Errorf("end event = %+v, want byte counts for connection %d", end, e.Conn)
	}
}

func TestEarlyBytesAfterConnectReachUpstream(t *testing.T) {
	port := echoServer(t)
	addr, _ := startProxy(t, Config{Rules: mustRules(t, []string{"echo.test:*"}, nil, "deny"), AllowPrivate: true})
	resp, c, br := connectVia(t, addr, fmt.Sprintf("echo.test:%d", port), "early-bytes")
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	buf := make([]byte, len("early-bytes"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "early-bytes" {
		t.Errorf("echo = %q, %v", buf, err)
	}
}

func TestDeniedByRule(t *testing.T) {
	addr, events := startProxy(t, Config{
		Rules: mustRules(t, []string{"*.good.test"}, []string{"bad.good.test"}, "deny"), AllowPrivate: true,
	})
	for _, host := range []string{"bad.good.test", "other.test"} {
		resp, _, _ := connectVia(t, addr, host+":443", "")
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", host, resp.StatusCode)
		}
		if msg := body(t, resp); !strings.Contains(msg, "GlassJail blocked the connection to "+host+":443") {
			t.Errorf("%s: message = %q", host, msg)
		}
	}
	if e := events.waitFor(t, KindNet, "bad.good.test"); e.Decision != DecisionDeny || e.Reason != "denied by rule: bad.good.test" {
		t.Errorf("event = %+v", e)
	}
	if e := events.waitFor(t, KindNet, "other.test"); e.Reason != "denied by rule: default" {
		t.Errorf("event = %+v", e)
	}
}

// The proxy needs no password, because requiring one breaks common
// toolchains. Instead it serves only processes it identifies as being
// inside the sandbox; anything else, including a caller it cannot name, is
// refused and the refusal recorded.
func TestOnlySandboxedCallersAreServed(t *testing.T) {
	port := echoServer(t)
	target := fmt.Sprintf("echo.test:%d", port)
	rules := func() Config {
		return Config{Rules: mustRules(t, []string{"echo.test:*"}, nil, "deny"), AllowPrivate: true}
	}

	t.Run("caller inside the sandbox", func(t *testing.T) {
		cfg := rules()
		cfg.Identify = func(netip.AddrPort) Caller { return Caller{Pid: 7, Cmd: "curl", Known: true, InSandbox: true} }
		addr, _ := startProxy(t, cfg)
		if resp, _, _ := connectVia(t, addr, target, ""); resp.StatusCode != 200 {
			t.Errorf("status = %d, want 200", resp.StatusCode)
		}
	})

	t.Run("caller outside the sandbox", func(t *testing.T) {
		cfg := rules()
		cfg.Identify = func(netip.AddrPort) Caller { return Caller{Pid: 9, Cmd: "other", Known: true} }
		addr, _ := startProxy(t, cfg)
		resp, _, _ := connectVia(t, addr, target, "")
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("status = %d, want 403", resp.StatusCode)
		}
		if msg := body(t, resp); !strings.Contains(msg, "only the command GlassJail is sandboxing") {
			t.Errorf("message = %q", msg)
		}
	})

	t.Run("caller that cannot be identified", func(t *testing.T) {
		cfg := rules()
		cfg.Identify = func(netip.AddrPort) Caller { return Caller{} }
		addr, log := startProxy(t, cfg)
		resp, _, _ := connectVia(t, addr, target, "")
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("status = %d, want 403", resp.StatusCode)
		}
		if msg := body(t, resp); !strings.Contains(msg, "could not tell which process") {
			t.Errorf("message = %q", msg)
		}
		events := log.all()
		if len(events) != 1 || events[0].Decision != DecisionDeny ||
			!strings.Contains(events[0].Reason, "could not tell which process") {
			t.Errorf("events = %+v, want one recorded refusal", events)
		}
	})

	// Without a way to identify callers at all there is nothing to check,
	// and refusing everything would leave the command with no network.
	t.Run("no way to identify callers", func(t *testing.T) {
		cfg := rules()
		addr, _ := startProxy(t, cfg)
		if resp, _, _ := connectVia(t, addr, target, ""); resp.StatusCode != 200 {
			t.Errorf("status = %d, want 200", resp.StatusCode)
		}
	})

	t.Run("the prompt names the caller", func(t *testing.T) {
		broker := approve.NewBroker(time.Minute)
		cfg := Config{Rules: mustRules(t, nil, nil, "ask"), Broker: broker, AllowPrivate: true}
		cfg.Identify = func(netip.AddrPort) Caller {
			return Caller{Pid: 4242, Cmd: "curl https://ask.test/", Known: true, InSandbox: true}
		}
		addr, _ := startProxy(t, cfg)
		go func() {
			for range 5000 {
				if pend, unsub := broker.Subscribe(func(approve.Request) {}, func(approve.Request, approve.Answer, string) {}); len(pend) > 0 {
					unsub()
					if pend[0].Proc == nil || pend[0].Proc.Pid != 4242 {
						t.Errorf("prompt process = %+v, want pid 4242", pend[0].Proc)
					}
					broker.Respond(pend[0].ID, approve.Answer{Allow: false, Scope: approve.ScopeOnce})
					return
				} else {
					unsub()
				}
				time.Sleep(time.Millisecond)
			}
		}()
		if resp, _, _ := connectVia(t, addr, target, ""); resp.StatusCode != http.StatusForbidden {
			t.Errorf("status = %d, want 403", resp.StatusCode)
		}
	})
}

func TestPlainHTTPForwarding(t *testing.T) {
	var gotProxyAuth, gotHost, gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProxyAuth, gotHost, gotPath = r.Header.Get("Proxy-Authorization"), r.Host, r.URL.Path
		fmt.Fprint(w, "plain ok")
	}))
	defer upstream.Close()
	port := upstream.Listener.Addr().(*net.TCPAddr).Port

	addr, events := startProxy(t, Config{Rules: mustRules(t, []string{"web.test:*"}, nil, "deny"), AllowPrivate: true})
	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	resp, err := client.Get(fmt.Sprintf("http://web.test:%d/some/path", port))
	if err != nil {
		t.Fatal(err)
	}
	if got := body(t, resp); got != "plain ok" || gotPath != "/some/path" || gotHost != fmt.Sprintf("web.test:%d", port) {
		t.Errorf("body = %q, path = %q, host = %q", got, gotPath, gotHost)
	}
	if gotProxyAuth != "" {
		t.Errorf("the destination received the proxy credential: %q", gotProxyAuth)
	}
	if e := events.waitFor(t, KindNet, "web.test"); e.Method != "HTTP" || e.Decision != DecisionAllow {
		t.Errorf("event = %+v", e)
	}

	resp, err = client.Get(fmt.Sprintf("http://denied.test:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("denied destination: status = %d, want 403", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestAskFlow(t *testing.T) {
	port := echoServer(t)
	broker := approve.NewBroker(time.Minute)
	addr, events := startProxy(t, Config{Rules: mustRules(t, nil, nil, "ask"), Broker: broker, AllowPrivate: true})

	answer := func(allow bool, scope approve.Scope) {
		for range 5000 {
			if pend, unsub := broker.Subscribe(func(approve.Request) {}, func(approve.Request, approve.Answer, string) {}); len(pend) > 0 {
				unsub()
				broker.Respond(pend[0].ID, approve.Answer{Allow: allow, Scope: scope})
				return
			} else {
				unsub()
			}
			time.Sleep(time.Millisecond)
		}
		t.Error("no approval request arrived")
	}
	target := fmt.Sprintf("ask.test:%d", port)

	go answer(true, approve.ScopeSession)
	resp, c, _ := connectVia(t, addr, target, "")
	if resp.StatusCode != 200 {
		t.Fatalf("approved: status = %d", resp.StatusCode)
	}
	c.Close()
	if e := events.waitFor(t, KindNet, "ask.test"); e.Decision != DecisionAllow || e.Reason != "approved for this session" {
		t.Errorf("event = %+v", e)
	}

	// The session decision answers the next connection without asking.
	if resp, _, _ := connectVia(t, addr, target, ""); resp.StatusCode != 200 {
		t.Errorf("remembered approval: status = %d", resp.StatusCode)
	}

	go answer(false, approve.ScopeOnce)
	resp, _, _ = connectVia(t, addr, fmt.Sprintf("refused.test:%d", port), "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body(t, resp), "denied once") {
		t.Errorf("refused: status = %d", resp.StatusCode)
	}
}

func TestAskTimeoutDenies(t *testing.T) {
	addr, events := startProxy(t, Config{
		Rules: mustRules(t, nil, nil, "ask"), Broker: approve.NewBroker(30 * time.Millisecond), AllowPrivate: true,
	})
	resp, _, _ := connectVia(t, addr, "nobody.test:443", "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body(t, resp), "no answer in time") {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if e := events.waitFor(t, KindNet, "nobody.test"); e.Decision != DecisionDeny {
		t.Errorf("event = %+v", e)
	}
}

func TestAskWithoutBrokerDenies(t *testing.T) {
	addr, _ := startProxy(t, Config{Rules: mustRules(t, nil, nil, "ask"), AllowPrivate: true})
	resp, _, _ := connectVia(t, addr, "x.test:443", "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body(t, resp), "no approver") {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestLocalAndPrivateDestinationsAreRefused(t *testing.T) {
	port := echoServer(t)
	addr, events := startProxy(t, Config{
		Rules: mustRules(t, []string{"*:*"}, nil, "deny"), // allowed by rule, still refused
	})
	for _, host := range []string{"names-a-local-host.test", "127.0.0.1", "169.254.169.254", "10.1.2.3", "::1", "100.64.0.1"} {
		resp, _, _ := connectVia(t, addr, net.JoinHostPort(host, fmt.Sprint(port)), "")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body(t, resp), "local or private") {
			t.Errorf("%s: status = %d, want 403 for a local or private address", host, resp.StatusCode)
		}
	}
	if e := events.waitFor(t, KindNet, "169.254.169.254"); e.Decision != DecisionDeny {
		t.Errorf("event = %+v, want a deny", e)
	}
}

func TestResolutionFailureIsBadGateway(t *testing.T) {
	addr, events := startProxy(t, Config{
		Rules: mustRules(t, []string{"*:*"}, nil, "deny"), AllowPrivate: true,
		Lookup: func(context.Context, string) ([]netip.Addr, error) { return nil, fmt.Errorf("no such host") },
	})
	resp, _, _ := connectVia(t, addr, "gone.test:443", "")
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	if e := events.waitFor(t, KindNet, "gone.test"); e.Err == "" {
		t.Errorf("event = %+v, want the error recorded", e)
	}
}

func TestMalformedRequests(t *testing.T) {
	addr, _ := startProxy(t, Config{Rules: mustRules(t, []string{"*:*"}, nil, "deny"), AllowPrivate: true})
	for name, req := range map[string]string{
		"origin-form request":  "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
		"CONNECT without port": "CONNECT example.test HTTP/1.1\r\nHost: example.test\r\n\r\n",
		"https absolute-form":  "GET https://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n",
		"bad port":             "GET http://example.test:99999/ HTTP/1.1\r\nHost: example.test\r\n\r\n",
	} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, req)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		c.Close()
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %v, status %v; want 400", name, err, resp)
		}
	}
}

// A request aimed at the proxy itself would loop, so it is refused.
func TestProxyRefusesItself(t *testing.T) {
	addr, _ := startProxy(t, Config{
		Rules: mustRules(t, []string{"*:*"}, nil, "deny"), AllowPrivate: true,
	})
	_, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	resp, _, _ := connectVia(t, addr, "127.0.0.1:"+portText, "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body(t, resp), "this proxy") {
		t.Errorf("status = %d, want 403 naming the proxy itself", resp.StatusCode)
	}
	// Another port on loopback is still reachable when private
	// destinations are permitted.
	port := echoServer(t)
	if resp, _, _ := connectVia(t, addr, fmt.Sprintf("127.0.0.1:%d", port), ""); resp.StatusCode != 200 {
		t.Errorf("another loopback port: status = %d, want 200", resp.StatusCode)
	}
}

func TestIsLocal(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "10.0.0.1": true, "172.16.5.4": true, "192.168.1.1": true,
		"169.254.169.254": true, "fe80::1": true, "fd00::1": true, "100.64.0.1": true, "0.0.0.0": true,
		"::ffff:127.0.0.1": true, "224.0.0.1": true,
		"8.8.8.8": false, "1.1.1.1": false, "2606:4700:4700::1111": false, "100.128.0.1": false,
	} {
		if got := isLocal(netip.MustParseAddr(addr)); got != want {
			t.Errorf("isLocal(%s) = %v, want %v", addr, got, want)
		}
	}
}

// A tunnel reports the bytes it moved when it ends, on its own goroutine.
// Close has to wait for that, or the caller is free to close the record the
// event was going to be written to.
func TestCloseWaitsForEventsInFlight(t *testing.T) {
	port := echoServer(t)
	log := &eventLog{}
	p := New(Config{
		Rules:        mustRules(t, []string{"echo.test:*"}, nil, "deny"),
		AllowPrivate: true,
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		OnEvent: log.add,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p.Serve(ln)

	resp, c, _ := connectVia(t, ln.Addr().String(), fmt.Sprintf("echo.test:%d", port), "")
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	log.waitFor(t, KindNet, "echo.test") // the tunnel is open and recorded

	p.Close()
	for _, e := range log.all() {
		if e.Kind == KindNetEnd {
			return
		}
	}
	t.Errorf("Close returned before the tunnel's end event was recorded; events: %+v", log.all())
}
