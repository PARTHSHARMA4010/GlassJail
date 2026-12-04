// Package egress implements the local web proxy a confined command must use
// to reach the network. Every connection is checked against the policy's
// destination rules; unknown destinations can pause for a person's approval.
//
// The proxy speaks HTTP CONNECT (for HTTPS and other TCP tunnels) and plain
// HTTP forwarding. It never looks inside a tunnel and never terminates TLS.
package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
	"github.com/PARTHSHARMA4010/GlassJail/internal/hostrule"
)

const (
	dialTimeout       = 15 * time.Second
	readHeaderTimeout = 10 * time.Second
)

// Config configures a Proxy.
type Config struct {
	Rules  *hostrule.Rules
	Broker *approve.Broker // answers "ask" destinations; nil denies them
	// AllowPrivate permits destinations that resolve to loopback, private,
	// or link-local addresses. They are refused by default.
	AllowPrivate bool
	// OnEvent receives decisions and connection ends. It may be called
	// from several goroutines at once.
	OnEvent func(Event)
	// Identify names the process behind a connection to the proxy. A
	// process it identifies as outside the sandbox is refused; see Caller.
	// Optional: without it, every caller is treated as unidentified.
	Identify func(client netip.AddrPort) Caller
	// Lookup resolves a host name; defaults to the system resolver.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Proxy is the egress proxy. Create it with New.
type Proxy struct {
	cfg    Config
	srv    *http.Server
	rp     *httputil.ReverseProxy
	nextID atomic.Uint64
	self   atomic.Pointer[netip.AddrPort] // the proxy's own address, once it is serving

	// handlers counts requests being served, so Close can wait for the
	// decisions they are still recording.
	handlers sync.WaitGroup

	mu     sync.Mutex
	tunnel map[net.Conn]struct{}
}

// New creates a proxy. Run it with Serve.
func New(cfg Config) *Proxy {
	if cfg.Lookup == nil {
		cfg.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	p := &Proxy{cfg: cfg, tunnel: map[net.Conn]struct{}{}}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, err := splitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return p.dialUpstream(ctx, host, port)
		},
		ForceAttemptHTTP2:   false,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
	p.rp = &httputil.ReverseProxy{
		Director:  func(*http.Request) {}, // proxy requests already carry an absolute URL
		Transport: transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var blocked *blockedError
			if errors.As(err, &blocked) {
				http.Error(w, "GlassJail: "+blocked.Error(), http.StatusForbidden)
				return
			}
			http.Error(w, "GlassJail: could not reach the destination: "+err.Error(), http.StatusBadGateway)
		},
	}
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: readHeaderTimeout}
	return p
}

// Serve accepts connections on ln until Close.
func (p *Proxy) Serve(ln net.Listener) error {
	if addr, err := netip.ParseAddrPort(ln.Addr().String()); err == nil {
		p.self.Store(&addr)
	}
	err := p.srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Close stops the proxy, ends open tunnels, and waits for the requests
// still in flight to finish.
//
// The wait matters: a tunnel reports the bytes it moved when it ends, and a
// request waiting for an approval records the refusal it gets when the
// session stops. Both run on their own goroutines, so returning before they
// are done would leave the caller free to close the record they write to.
func (p *Proxy) Close() {
	p.srv.Close() // closes the listener and every connection it tracks
	p.mu.Lock()
	for c := range p.tunnel {
		c.Close() // hijacked connections are not the server's to close
	}
	p.mu.Unlock()
	p.handlers.Wait()
}

// blockedError marks a destination the proxy refuses to dial.
type blockedError struct{ msg string }

func (e *blockedError) Error() string { return e.msg }

func (p *Proxy) emit(e Event) {
	if p.cfg.OnEvent != nil {
		e.Time = time.Now().UTC()
		p.cfg.OnEvent(e)
	}
}

// ServeHTTP handles proxy requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.handlers.Add(1)
	defer p.handlers.Done()
	switch {
	case r.Method == http.MethodConnect:
		p.connect(w, r)
	case r.URL.IsAbs():
		p.forward(w, r)
	default:
		http.Error(w, "GlassJail: this is an egress proxy; send proxy requests only", http.StatusBadRequest)
	}
}

// caller identifies the process behind a request, if it can.
func (p *Proxy) caller(r *http.Request) Caller {
	if p.cfg.Identify == nil {
		return Caller{}
	}
	client, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return Caller{}
	}
	return p.cfg.Identify(client)
}

type verdict struct {
	allow  bool
	reason string
	proc   *approve.Process
}

// decide applies the rules, asking for approval when they say so.
func (p *Proxy) decide(r *http.Request, host string, port int, method string) verdict {
	caller := p.caller(r)
	proc := caller.Process()
	// The proxy serves one thing: the command GlassJail is sandboxing. It
	// listens on loopback without a password, so anything else on the
	// machine could otherwise reach the destinations this policy allows, or
	// raise a prompt the operator might save to the policy. A caller it
	// cannot name is refused for the same reason — the check is only worth
	// having if an unanswered question means no.
	if p.cfg.Identify != nil && !caller.InSandbox {
		reason := "this proxy serves only the command GlassJail is sandboxing"
		if !caller.Known {
			reason = "GlassJail could not tell which process asked for this connection"
		}
		return verdict{false, reason, proc}
	}
	action, rule := p.cfg.Rules.Decide(host, port)
	switch action {
	case hostrule.Allow:
		return verdict{true, "rule: " + rule, proc}
	case hostrule.Deny:
		return verdict{false, "denied by rule: " + rule, proc}
	}
	if p.cfg.Broker == nil {
		return verdict{false, "approval required, but no approver is configured", proc}
	}
	ans, by, err := p.cfg.Broker.Ask(r.Context(), approve.Request{Host: host, Port: port, Method: method, Proc: proc})
	switch {
	case err != nil:
		return verdict{false, "approval cancelled", proc}
	case by == approve.ByTimeout:
		return verdict{false, "no answer in time", proc}
	default:
		return verdict{ans.Allow, ans.Reason(), proc}
	}
}

func (v verdict) event(conn uint64, method, host string, port int) Event {
	e := Event{Kind: KindNet, Conn: conn, Method: method, Host: host, Port: port, Reason: v.reason}
	e.Decision = DecisionDeny
	if v.allow {
		e.Decision = DecisionAllow
	}
	if v.proc != nil {
		e.Pid, e.Process = v.proc.Pid, v.proc.Cmd
	}
	return e
}

func denyMessage(host string, port int, reason string) string {
	return fmt.Sprintf("GlassJail blocked the connection to %s: %s", net.JoinHostPort(host, strconv.Itoa(port)), reason)
}

// connect handles CONNECT requests: dial the destination, then relay bytes.
func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitHostPort(r.Host)
	if err != nil {
		http.Error(w, "GlassJail: CONNECT needs host:port", http.StatusBadRequest)
		return
	}
	host = hostrule.Normalize(host)
	id := p.nextID.Add(1)
	v := p.decide(r, host, port, "CONNECT")
	if !v.allow {
		p.emit(v.event(id, "CONNECT", host, port))
		http.Error(w, denyMessage(host, port, v.reason), http.StatusForbidden)
		return
	}
	up, err := p.dialUpstream(r.Context(), host, port)
	if err != nil {
		ev := v.event(id, "CONNECT", host, port)
		var blocked *blockedError
		if errors.As(err, &blocked) {
			ev.Decision, ev.Reason = DecisionDeny, blocked.Error()
			p.emit(ev)
			http.Error(w, denyMessage(host, port, blocked.Error()), http.StatusForbidden)
			return
		}
		ev.Err = err.Error()
		p.emit(ev)
		http.Error(w, "GlassJail: could not reach "+net.JoinHostPort(host, strconv.Itoa(port))+": "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		http.Error(w, "GlassJail: connection cannot be taken over", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	client.SetDeadline(time.Time{})
	p.track(client, up)
	defer p.untrack(client, up)

	p.emit(v.event(id, "CONNECT", host, port))
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		client.Close()
		up.Close()
		return
	}
	start := time.Now()
	sent, received := relay(client, buffered.Reader, up)
	end := Event{Kind: KindNetEnd, Conn: id, Host: host, Port: port, Sent: sent, Received: received,
		Millis: time.Since(start).Milliseconds()}
	if v.proc != nil {
		end.Pid, end.Process = v.proc.Pid, v.proc.Cmd
	}
	p.emit(end)
}

// relay copies bytes both ways until both directions finish. clientR is the
// client's buffered reader, which may already hold bytes sent right after
// the CONNECT request.
func relay(client net.Conn, clientR io.Reader, up net.Conn) (sent, received int64) {
	var wg sync.WaitGroup
	wg.Add(2)
	half := func(dst net.Conn, src io.Reader, n *int64) {
		defer wg.Done()
		*n, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go half(up, clientR, &sent)
	go half(client, up, &received)
	wg.Wait()
	client.Close()
	up.Close()
	return sent, received
}

func (p *Proxy) track(conns ...net.Conn) {
	p.mu.Lock()
	for _, c := range conns {
		p.tunnel[c] = struct{}{}
	}
	p.mu.Unlock()
}

func (p *Proxy) untrack(conns ...net.Conn) {
	p.mu.Lock()
	for _, c := range conns {
		delete(p.tunnel, c)
	}
	p.mu.Unlock()
}

// forward handles plain HTTP proxy requests.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request) {
	if r.URL.Scheme != "http" {
		http.Error(w, "GlassJail: use CONNECT for https", http.StatusBadRequest)
		return
	}
	host := hostrule.Normalize(r.URL.Hostname())
	port := 80
	if s := r.URL.Port(); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			http.Error(w, "GlassJail: invalid port", http.StatusBadRequest)
			return
		}
		port = n
	}
	id := p.nextID.Add(1)
	v := p.decide(r, host, port, "HTTP")
	p.emit(v.event(id, "HTTP", host, port))
	if !v.allow {
		http.Error(w, denyMessage(host, port, v.reason), http.StatusForbidden)
		return
	}
	r.Header.Del("Proxy-Authorization") // never pass a credential on to the destination
	p.rp.ServeHTTP(w, r)
}

// dialUpstream resolves host once, refuses local and private addresses
// unless configured otherwise, and dials one of the checked addresses.
func (p *Proxy) dialUpstream(ctx context.Context, host string, port int) (net.Conn, error) {
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		var err error
		if addrs, err = p.cfg.Lookup(ctx, host); err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
	}
	// Never dial the proxy itself: a request aimed at it would loop, each
	// round using another pair of connections.
	if self := p.self.Load(); self != nil && self.Port() == uint16(port) {
		for _, a := range addrs {
			if a.Unmap() == self.Addr().Unmap() {
				return nil, &blockedError{"the destination is this proxy"}
			}
		}
	}
	var usable []netip.Addr
	for _, a := range addrs {
		if p.cfg.AllowPrivate || !isLocal(a) {
			usable = append(usable, a.Unmap())
		}
	}
	if len(usable) == 0 {
		return nil, &blockedError{"the destination resolves only to local or private network addresses (set \"allow_private\" in the policy to permit that)"}
	}
	d := net.Dialer{Timeout: dialTimeout}
	var lastErr error
	for _, a := range usable {
		c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String())
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// isLocal reports addresses that belong to the local machine or a private
// network rather than the public internet.
func isLocal(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() || sharedAddressSpace.Contains(a)
}

func splitHostPort(hostport string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || host == "" {
		return "", 0, fmt.Errorf("invalid address %q", hostport)
	}
	return host, port, nil
}
