// Package record stores GlassJail sessions: one directory per session with
// its metadata (session.json) and an append-only JSON Lines event log
// (events.jsonl).
package record

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	sessionFile = "session.json"
	eventsFile  = "events.jsonl"
)

// idPattern matches session IDs such as 20261204-183012-a1b2.
var idPattern = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9a-f]{4}$`)

// Format is what a recording made by this build holds, for readers that
// need to know what an older one lacks. Recordings from before it was
// written down are format 1.
const Format = FormatProxyCalls

// FormatProxyCalls is the first format in which the proxy's connections
// carry the tool call they were asked for during.
const FormatProxyCalls = 2

// Session describes one `glassjail run`.
type Session struct {
	ID           string    `json:"id"`
	Version      string    `json:"glassjail_version"`
	Format       int       `json:"format,omitempty"` // see Format; none means 1
	Started      time.Time `json:"started"`
	Ended        time.Time `json:"ended,omitzero"`
	Argv         []string  `json:"argv"`
	Dir          string    `json:"dir"`
	Walls        bool      `json:"walls"`
	Policy       string    `json:"policy,omitempty"`
	PolicyDigest string    `json:"policy_digest,omitempty"`
	Kernel       string    `json:"kernel,omitempty"`
	LandlockABI  int       `json:"landlock_abi,omitempty"`
	ExitCode     *int      `json:"exit_code,omitempty"` // nil until the session finishes
	Events       int       `json:"events"`
	Network      bool      `json:"network_proxy,omitempty"` // traffic goes through the egress proxy; watchers can connect
}

// Finished reports whether GlassJail recorded the session's end. A session
// that never finished means GlassJail itself was killed or crashed.
func (s *Session) Finished() bool { return s.ExitCode != nil }

// Duration is how long the session ran, or 0 if it never finished.
func (s *Session) Duration() time.Duration {
	if s.Ended.IsZero() {
		return 0
	}
	return s.Ended.Sub(s.Started)
}

// Store is a directory of sessions.
type Store struct {
	Dir string
}

// DefaultStore is $XDG_STATE_HOME/glassjail/sessions, by default
// ~/.local/state/glassjail/sessions.
func DefaultStore() (*Store, error) {
	base := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(base) {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("record: %w", err)
		}
		base = filepath.Join(home, ".local", "state")
	}
	return &Store{Dir: filepath.Join(base, "glassjail", "sessions")}, nil
}

// SessionDir is the directory holding session id.
func (s *Store) SessionDir(id string) string { return filepath.Join(s.Dir, id) }

// ControlPath is where a running session listens for watchers.
func (s *Store) ControlPath(id string) string { return filepath.Join(s.SessionDir(id), "control.sock") }

// TokenPath is the file holding a running session's watcher secret.
func (s *Store) TokenPath(id string) string { return filepath.Join(s.SessionDir(id), "control.token") }

// NewID returns a session ID that sorts by start time.
func NewID(t time.Time) string {
	var b [2]byte
	rand.Read(b[:])
	return t.UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b[:])
}

// Recorder appends events to one session. It is safe for concurrent use.
type Recorder struct {
	mu    sync.Mutex
	store *Store
	sess  Session
	f     *os.File
	enc   *json.Encoder
}

// Start creates a session (directory, metadata, empty event log) and returns
// its Recorder. ID and Started are filled in when empty. Everything is
// private to the user (directories 0700, files 0600).
func (s *Store) Start(sess Session) (*Recorder, error) {
	if sess.Started.IsZero() {
		sess.Started = time.Now().UTC()
	}
	if sess.ID == "" {
		sess.ID = NewID(sess.Started)
	}
	if !idPattern.MatchString(sess.ID) {
		return nil, fmt.Errorf("record: invalid session ID %q", sess.ID)
	}
	sess.Format = Format
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("record: %w", err)
	}
	dir := filepath.Join(s.Dir, sess.ID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, fmt.Errorf("record: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, eventsFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("record: %w", err)
	}
	r := &Recorder{store: s, sess: sess, f: f, enc: json.NewEncoder(f)}
	r.enc.SetEscapeHTML(false)
	if err := s.writeSession(&r.sess); err != nil {
		f.Close()
		return nil, err
	}
	return r, nil
}

// ID is the session's ID.
func (r *Recorder) ID() string { return r.sess.ID }

// Record appends one event as a JSON line.
func (r *Recorder) Record(event any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.enc.Encode(event); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	r.sess.Events++
	return nil
}

// Finish records the exit status, closes the event log, and returns the
// final session metadata.
func (r *Recorder) Finish(exitCode int) (Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sess.Ended = time.Now().UTC()
	r.sess.ExitCode = &exitCode
	closeErr := r.f.Close()
	if err := r.store.writeSession(&r.sess); err != nil {
		return r.sess, err
	}
	return r.sess, closeErr
}

// writeSession replaces session.json atomically.
func (s *Store) writeSession(sess *Session) error {
	b, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return fmt.Errorf("record: %w", err)
	}
	dir := filepath.Join(s.Dir, sess.ID)
	tmp, err := os.CreateTemp(dir, ".session-*.json") // mode 0600
	if err != nil {
		return fmt.Errorf("record: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return fmt.Errorf("record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, sessionFile))
}

// List returns every readable session, newest first.
func (s *Store) List() ([]Session, error) {
	entries, err := os.ReadDir(s.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("record: %w", err)
	}
	var out []Session
	for _, e := range entries {
		if !e.IsDir() || !idPattern.MatchString(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.Dir, e.Name(), sessionFile))
		if err != nil {
			continue
		}
		var sess Session
		if json.Unmarshal(b, &sess) != nil || sess.ID != e.Name() {
			continue
		}
		out = append(out, sess)
	}
	// IDs have one-second resolution, so order by the exact start time.
	slices.SortFunc(out, func(a, b Session) int {
		if c := b.Started.Compare(a.Started); c != 0 {
			return c
		}
		return strings.Compare(b.ID, a.ID)
	})
	return out, nil
}

// Find resolves "last", a full session ID, or a unique ID prefix.
func (s *Store) Find(ref string) (*Session, error) {
	all, err := s.List()
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, errors.New("no sessions recorded yet")
	}
	if ref == "" || ref == "last" {
		return &all[0], nil
	}
	var match []Session
	for _, sess := range all {
		if sess.ID == ref {
			return &sess, nil
		}
		if strings.HasPrefix(sess.ID, ref) {
			match = append(match, sess)
		}
	}
	switch len(match) {
	case 0:
		return nil, fmt.Errorf("no session matches %q", ref)
	case 1:
		return &match[0], nil
	default:
		return nil, fmt.Errorf("%q matches %d sessions; give more of the ID", ref, len(match))
	}
}

// Events calls fn with each recorded event line, in order.
func (s *Store) Events(id string, fn func(line []byte) error) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("record: invalid session ID %q", id)
	}
	f, err := os.Open(filepath.Join(s.Dir, id, eventsFile))
	if err != nil {
		return fmt.Errorf("record: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	for sc.Scan() {
		if err := fn(sc.Bytes()); err != nil {
			return err
		}
	}
	return sc.Err()
}
