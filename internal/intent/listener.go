package intent

import (
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Listener receives announcements from inside the sandbox.
//
// It is a datagram socket, so each announcement arrives whole, nothing
// blocks the agent, and a past announcement cannot be rewritten. The
// approval channel deliberately refuses callers inside the sandbox, so
// this is a separate socket with a separate purpose: it accepts claims
// rather than granting anything.
type Listener struct {
	conn *net.UnixConn
	path string
	dir  string

	serving  sync.WaitGroup // Serve, while it is running
	closed   sync.Once
	closeErr error
}

// Listen creates the socket in its own directory under dir. The directory
// is the thing a policy grants, so nothing else of GlassJail's becomes
// reachable from inside the sandbox.
func Listen(dir, session string) (*Listener, error) {
	home := filepath.Join(dir, "glassjail-"+session)
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("intent: %w", err)
	}
	path := filepath.Join(home, "tool.sock")
	os.Remove(path)
	short, release, err := socketPath(path)
	if err != nil {
		os.RemoveAll(home)
		return nil, err
	}
	defer release()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: short, Net: "unixgram"})
	if err != nil {
		os.RemoveAll(home)
		return nil, fmt.Errorf("intent: %w", err)
	}
	// The command must be able to send to it, so it is writable; it grants
	// nothing in return.
	if err := os.Chmod(path, 0o622); err != nil {
		conn.Close()
		os.RemoveAll(home)
		return nil, fmt.Errorf("intent: %w", err)
	}
	return &Listener{conn: conn, path: path, dir: home}, nil
}

// Path is the socket's address, for the environment the command receives.
func (l *Listener) Path() string { return l.path }

// Dir is the directory to grant in the walls.
func (l *Listener) Dir() string { return l.dir }

// Close stops listening, waits for Serve to finish with the announcement it
// is holding, and removes the socket. Closing before whatever Serve writes
// its events to is what keeps a late announcement from arriving after the
// record is closed. It is safe to call more than once.
func (l *Listener) Close() error {
	l.closed.Do(func() {
		l.closeErr = l.conn.Close()
		l.serving.Wait()
		os.RemoveAll(l.dir)
	})
	return l.closeErr
}

// Serve reads announcements until Close, applying each to the tracker and
// passing the record to onEvent, then telling the sender it has been done.
func (l *Listener) Serve(tracker *Tracker, onEvent func(Event)) {
	l.serving.Add(1)
	defer l.serving.Done()
	buf := make([]byte, MaxAnnouncement)
	for {
		n, from, err := l.conn.ReadFromUnix(buf)
		if err != nil {
			return // closed
		}
		l.apply(buf[:n], tracker, onEvent)
		// Only now is the sender told, because that is the promise: by the
		// time `tool-call start` returns, the call is open, so the next
		// thing the agent does is recorded as part of it. Nonsense gets an
		// answer too — the alternative is an agent waiting for nothing.
		if from != nil && from.Name != "" {
			l.conn.SetWriteDeadline(time.Now().Add(time.Second))
			l.conn.WriteToUnix([]byte{ackByte}, from)
			l.conn.SetWriteDeadline(time.Time{})
		}
	}
}

// apply records one announcement. Announcements that do not make sense are
// dropped: they come from inside the sandbox and are not to be trusted.
func (l *Listener) apply(datagram []byte, tracker *Tracker, onEvent func(Event)) {
	a, err := Parse(datagram)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	call, err := tracker.Apply(a, now)
	if err != nil {
		return
	}
	if a.Phase == PhaseEnd && call == nil {
		return // an end for a call that was never started
	}
	if onEvent != nil {
		onEvent(Record(a, call, now))
	}
}

// dialRaw opens the socket without sending anything, for tests that need
// to put malformed input on it.
func dialRaw(path string) (*net.UnixConn, error) {
	short, release, err := socketPath(path)
	if err != nil {
		return nil, err
	}
	defer release()
	return net.DialUnix("unixgram", nil, &net.UnixAddr{Name: short, Net: "unixgram"})
}

// ackByte is what the session sends back once an announcement has been
// applied, and ackTimeout is how long the sender waits for it.
const (
	ackByte    = 1
	ackTimeout = 2 * time.Second
)

// Send delivers one announcement to the socket at path and waits for the
// session to say it has been applied. It is what `glassjail tool-call`
// does, and what an agent's hook ends up calling.
//
// The wait is what makes attribution mean anything: without it, a program
// the agent starts immediately after announcing a call could be recorded
// before the announcement was applied, and so counted as activity during
// no call at all. A session that does not answer in time is not worth
// holding the agent up for, so the announcement is treated as sent.
func Send(path string, a Announcement) error {
	if err := a.Validate(); err != nil {
		return err
	}
	short, release, err := socketPath(path)
	if err != nil {
		return err
	}
	defer release()

	// A reply needs an address to go to, and an abstract one would not
	// cross the sandbox boundary (Landlock scopes those), so the socket is
	// a file in the directory the session granted for exactly this.
	reply, cleanup, err := replyAddr(path)
	if err != nil {
		return err
	}
	defer cleanup()

	conn, err := net.DialUnix("unixgram", reply, &net.UnixAddr{Name: short, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("intent: %w", err)
	}
	defer conn.Close()
	body, err := marshal(a)
	if err != nil {
		return err
	}
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(body); err != nil {
		return fmt.Errorf("intent: %w", err)
	}
	conn.SetReadDeadline(time.Now().Add(ackTimeout))
	conn.Read(make([]byte, 1))
	return nil
}

// replyAddr makes an address for the session's acknowledgement, beside the
// announcement socket. The name carries the process and a random number, so
// two announcements at once do not collide.
func replyAddr(socket string) (*net.UnixAddr, func(), error) {
	var random [4]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, nil, fmt.Errorf("intent: %w", err)
	}
	path := filepath.Join(filepath.Dir(socket), fmt.Sprintf("r%d.%x", os.Getpid(), random))
	short, release, err := socketPath(path)
	if err != nil {
		return nil, nil, err
	}
	return &net.UnixAddr{Name: short, Net: "unixgram"}, func() {
		release()
		os.Remove(path)
	}, nil
}
