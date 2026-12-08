package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
	"github.com/PARTHSHARMA4010/GlassJail/internal/control"
	"github.com/PARTHSHARMA4010/GlassJail/internal/egress"
	"github.com/PARTHSHARMA4010/GlassJail/internal/hostrule"
	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
)

// netSession is the network side of a running session: the egress proxy,
// the approval broker, and the control socket that watchers connect to.
type netSession struct {
	proxy     *egress.Proxy
	proxyLn   net.Listener
	ctl       *control.Server
	ctlLn     net.Listener
	port      int      // the proxy's TCP port on 127.0.0.1
	env       []string // proxy settings for the confined command
	cleanup   []string // files to remove at the end
	approver  bool     // unknown destinations wait for a person
	stopOnce  sync.Once
	closeOnce sync.Once
}

type netParams struct {
	proxy   *policy.Proxy
	session record.Session
	store   *record.Store // nil when the session is not recorded
	emit    func(any)     // records, publishes, and prints an event
	persist func(approve.Key, bool) error
}

func randomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// startNet creates the proxy and control socket. Nothing accepts
// connections until serve is called, so the caller can finish wiring
// first.
func startNet(p netParams) (*netSession, error) {
	rules, err := p.proxy.Rules()
	if err != nil {
		return nil, err
	}
	timeout, err := p.proxy.Timeout()
	if err != nil {
		return nil, err
	}
	asks := rules.Default() == hostrule.Ask
	if asks && p.store == nil {
		return nil, errors.New("this policy asks for approval of unknown destinations, which needs a recorded session; drop -no-record")
	}

	broker := approve.NewBroker(timeout)
	ln, err := net.Listen("tcp", "127.0.0.1:0") // loopback only
	if err != nil {
		return nil, fmt.Errorf("start egress proxy: %w", err)
	}
	addr := netip.MustParseAddrPort(ln.Addr().String())

	n := &netSession{proxyLn: ln, port: int(addr.Port()), approver: asks}
	supervisor := os.Getpid()
	n.proxy = egress.New(egress.Config{
		Rules:        rules,
		Broker:       broker,
		AllowPrivate: p.proxy.AllowPrivate,
		OnEvent:      func(e egress.Event) { p.emit(e) },
		// The proxy serves only the command being sandboxed. It needs no
		// password for that, which matters because tools such as npm do
		// not send proxy credentials.
		Identify: func(client netip.AddrPort) egress.Caller {
			return egress.IdentifyCaller(client, addr, supervisor)
		},
	})

	if p.store != nil {
		if err := n.listenControl(p, broker); err != nil {
			ln.Close()
			return nil, err
		}
	}

	url := fmt.Sprintf("http://127.0.0.1:%d", n.port)
	const noProxy = "localhost,127.0.0.1,::1"
	n.env = []string{
		"HTTP_PROXY=" + url, "HTTPS_PROXY=" + url, "http_proxy=" + url, "https_proxy=" + url,
		"NO_PROXY=" + noProxy, "no_proxy=" + noProxy,
	}
	return n, nil
}

func (n *netSession) listenControl(p netParams, broker *approve.Broker) error {
	token, err := randomToken()
	if err != nil {
		return err
	}
	id := p.session.ID
	tokenPath := p.store.TokenPath(id)
	f, err := os.OpenFile(tokenPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create watcher token: %w", err)
	}
	_, err = f.WriteString(token + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tokenPath)
		return fmt.Errorf("write watcher token: %w", err)
	}
	n.cleanup = append(n.cleanup, tokenPath)

	sockPath := p.store.ControlPath(id)
	ln, err := control.Listen(sockPath)
	if err != nil {
		os.Remove(tokenPath)
		return err
	}
	n.cleanup = append(n.cleanup, sockPath)
	n.ctlLn = ln
	n.ctl = control.NewServer(control.Config{
		Token:     token,
		Broker:    broker,
		Hello:     control.Hello{Session: id, Command: p.session.Argv, Started: p.session.Started},
		Persist:   p.persist,
		AdmitPeer: control.PeerCheck(os.Getpid()),
	})
	return nil
}

// serve starts accepting connections.
func (n *netSession) serve() {
	go n.proxy.Serve(n.proxyLn)
	if n.ctl != nil {
		go n.ctl.Serve(n.ctlLn)
	}
}

// publish sends a live event to connected watchers.
func (n *netSession) publish(ev any) {
	if n != nil && n.ctl != nil {
		n.ctl.Publish(ev)
	}
}

// stop ends the proxy, the last part of the network side to emit events: a
// tunnel reports the bytes it moved as it closes. Watchers stay connected,
// and still see those events. It is safe to call more than once.
func (n *netSession) stop() {
	n.stopOnce.Do(func() { n.proxy.Close() })
}

// close tells watchers the session is over and removes the control files,
// stopping the proxy first if that has not happened yet. It belongs after
// the session's record is final: a watcher told the session ended may look
// it up straight away, as the dashboard does, and must find how it ended.
// It is safe to call more than once.
func (n *netSession) close() {
	n.stop()
	n.closeOnce.Do(func() {
		if n.ctl != nil {
			n.ctl.Close()
			time.Sleep(50 * time.Millisecond) // let the farewell reach watchers
		}
		for _, path := range n.cleanup {
			os.Remove(path)
		}
	})
}
