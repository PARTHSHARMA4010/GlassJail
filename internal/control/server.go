package control

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
)

const (
	authTimeout = 5 * time.Second
	queueSize   = 512
)

// Config configures a Server.
type Config struct {
	Token  string // required from every client
	Hello  Hello
	Broker *approve.Broker
	// Persist saves an "always" decision to the policy. If nil, or if it
	// fails, the decision lasts for the session only and the watcher is told.
	Persist func(key approve.Key, allow bool) error
	// AdmitPeer may reject a connection before any message is read.
	AdmitPeer func(net.Conn) error
}

// Server serves watchers. Create it with NewServer.
type Server struct {
	cfg Config

	mu      sync.Mutex
	clients map[*client]struct{}
	ln      net.Listener
	closed  bool
}

// NewServer creates a server.
func NewServer(cfg Config) *Server {
	return &Server{cfg: cfg, clients: map[*client]struct{}{}}
}

// Listen creates the UNIX socket at path (mode 0600 inside a 0700 directory),
// replacing a stale socket file.
func Listen(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	os.Remove(path)
	short, release, err := socketPath(path)
	if err != nil {
		return nil, err
	}
	defer release()
	ln, err := net.Listen("unix", short)
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	if u, ok := ln.(*net.UnixListener); ok {
		// A long path is bound through its directory's descriptor, which is
		// released when this returns. Removing the socket on close would
		// then unlink that *name* — and the descriptor number may belong to
		// something else by then. The session removes the real path itself.
		u.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, fmt.Errorf("control: %w", err)
	}
	return ln, nil
}

// Serve accepts watchers on ln until Close.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	closed := s.closed
	s.mu.Unlock()
	if closed {
		// Close ran before this, so it had no listener to close.
		return ln.Close()
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handle(conn)
	}
}

// Close tells watchers the session ended and stops the server.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	ln := s.ln
	clients := make([]*client, 0, len(s.clients))
	for c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	for _, c := range clients {
		c.finish(Message{Type: TypeBye})
	}
}

// Publish sends a live event to every watcher. Watchers that can't keep up
// miss events; events are always recorded regardless.
func (s *Server) Publish(event any) {
	raw, err := json.Marshal(event)
	if err != nil {
		return
	}
	msg := Message{Type: TypeEvent, Event: raw}
	for _, c := range s.snapshot() {
		c.send(msg, false)
	}
}

// Watchers is the number of connected watchers.
func (s *Server) Watchers() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.clients)
}

func (s *Server) snapshot() []*client {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*client, 0, len(s.clients))
	for c := range s.clients {
		out = append(out, c)
	}
	return out
}

// client is one connected watcher.
type client struct {
	conn net.Conn
	out  chan Message
	done chan struct{}
	once sync.Once

	mu      sync.Mutex
	started bool
	backlog []Message
}

func (c *client) close() {
	c.once.Do(func() {
		close(c.done)
		c.conn.Close()
	})
}

// finish sends a last message, then disconnects once it is written.
func (c *client) finish(last Message) {
	select {
	case c.out <- last:
	default:
	}
	go func() {
		select {
		case <-time.After(time.Second):
		case <-c.done:
		}
		c.close()
	}()
}

// send queues a message. Messages that must not be lost (critical) end the
// connection if the queue is full, so the watcher reconnects and is brought
// up to date rather than missing a prompt.
func (c *client) send(m Message, critical bool) {
	c.mu.Lock()
	if !c.started {
		c.backlog = append(c.backlog, m)
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	select {
	case c.out <- m:
	default:
		if critical {
			c.close()
		}
	}
}

// start queues the hello and then everything that arrived meanwhile, in order.
func (c *client) start(hello Message) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.out <- hello
	for _, m := range c.backlog {
		select {
		case c.out <- m:
		default:
		}
	}
	c.backlog, c.started = nil, true
}

func (s *Server) handle(conn net.Conn) {
	c := &client{conn: conn, out: make(chan Message, queueSize), done: make(chan struct{})}
	defer c.close()
	if s.cfg.AdmitPeer != nil {
		if err := s.cfg.AdmitPeer(conn); err != nil {
			return
		}
	}

	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64*1024), MaxMessage)
	conn.SetReadDeadline(time.Now().Add(authTimeout))
	if !sc.Scan() {
		return
	}
	var first Message
	if json.Unmarshal(sc.Bytes(), &first) != nil || first.Type != TypeAuth ||
		subtle.ConstantTimeCompare([]byte(first.Token), []byte(s.cfg.Token)) != 1 {
		return // no reply: an unauthenticated peer learns nothing
	}
	conn.SetReadDeadline(time.Time{})

	pending, unsub := s.cfg.Broker.Subscribe(
		func(r approve.Request) { c.send(Message{Type: TypeRequest, Request: &r}, true) },
		func(r approve.Request, a approve.Answer, by string) {
			c.send(Message{Type: TypeResolved, ID: r.ID, Allow: a.Allow, Scope: a.Scope, Reason: by}, true)
		})
	defer unsub()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.clients[c] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.clients, c)
		s.mu.Unlock()
	}()

	hello := s.cfg.Hello
	go c.writeLoop()
	c.start(Message{Type: TypeHello, Hello: &hello, Pending: pending})

	for sc.Scan() {
		var m Message
		if json.Unmarshal(sc.Bytes(), &m) != nil || m.Type != TypeAnswer {
			continue
		}
		s.answer(c, m)
	}
}

func (c *client) writeLoop() {
	enc := json.NewEncoder(c.conn)
	enc.SetEscapeHTML(false)
	for {
		select {
		case m := <-c.out:
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if enc.Encode(m) != nil {
				c.close()
				return
			}
			if m.Type == TypeBye {
				c.close()
				return
			}
		case <-c.done:
			return
		}
	}
}

func (s *Server) answer(c *client, m Message) {
	req, ok := s.cfg.Broker.Lookup(m.ID)
	if !ok {
		c.send(Message{Type: TypeNote, Text: fmt.Sprintf("request %d was already resolved", m.ID)}, false)
		return
	}
	scope := m.Scope
	switch scope {
	case approve.ScopeSession, approve.ScopeAlways:
	default:
		scope = approve.ScopeOnce
	}
	if scope == approve.ScopeAlways {
		var err error
		if s.cfg.Persist == nil {
			err = errors.New("this session has no policy file to save to")
		} else {
			err = s.cfg.Persist(req.Key(), m.Allow)
		}
		if err != nil {
			scope = approve.ScopeSession
			c.send(Message{Type: TypeNote, Text: "not saved to the policy: " + err.Error() + " (applied for this session)"}, false)
		}
	}
	// The prompt can expire or be withdrawn while the answer is being
	// saved, and then this answer decides nothing. Say so, rather than
	// leaving the impression that the connection was allowed — the rule it
	// saved to the policy still stands, and is worth knowing about.
	if !s.cfg.Broker.Respond(m.ID, approve.Answer{Allow: m.Allow, Scope: scope}) {
		text := fmt.Sprintf("request %d was already resolved; your answer did not decide it", m.ID)
		if scope == approve.ScopeAlways {
			text += ", but the rule was saved to the policy"
		}
		c.send(Message{Type: TypeNote, Text: text}, false)
	}
}
