// Package ui serves GlassJail's dashboard: session reports in a browser,
// a live feed of a running session, and approval prompts.
//
// The server listens on loopback only and requires a token created when it
// starts, so only the person who started it can reach the session data.
package ui

import (
	"encoding/json"
	"sync"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
	"github.com/PARTHSHARMA4010/GlassJail/internal/control"
)

// Update is one message sent to a browser watching a live session.
type Update struct {
	Kind    string           `json:"kind"` // "event", "request", "resolved", "note", "ended"
	Event   json.RawMessage  `json:"event,omitempty"`
	Request *approve.Request `json:"request,omitempty"`
	ID      uint64           `json:"id,omitempty"`
	Allow   bool             `json:"allow,omitempty"`
	Scope   approve.Scope    `json:"scope,omitempty"`
	Reason  string           `json:"reason,omitempty"`
	Text    string           `json:"text,omitempty"`
}

// Update kinds.
const (
	UpdateEvent    = "event"
	UpdateRequest  = "request"
	UpdateResolved = "resolved"
	UpdateNote     = "note"
	UpdateEnded    = "ended"
)

// Answerer answers approval prompts. A live session provides one; a
// finished session does not.
type Answerer interface {
	Answer(id uint64, allow bool, scope approve.Scope) error
}

// Live relays a running session to browsers: it holds the pending prompts
// and fans updates out to every connected page.
type Live struct {
	client *control.Client

	mu      sync.Mutex
	pending []approve.Request
	subs    map[int]chan Update
	nextSub int
	ended   bool
}

const updateQueue = 256

// NewLive starts relaying from c. Run must be called to pump messages.
func NewLive(c *control.Client) *Live {
	return &Live{client: c, subs: map[int]chan Update{}}
}

// Run reads from the control channel until the session ends.
func (l *Live) Run() {
	defer l.finish()
	for {
		m, err := l.client.Next()
		if err != nil {
			return
		}
		switch m.Type {
		case control.TypeHello:
			l.mu.Lock()
			l.pending = append(l.pending, m.Pending...)
			l.mu.Unlock()
		case control.TypeRequest:
			l.mu.Lock()
			l.pending = append(l.pending, *m.Request)
			l.mu.Unlock()
			l.broadcast(Update{Kind: UpdateRequest, Request: m.Request})
		case control.TypeResolved:
			l.mu.Lock()
			l.pending = removeRequest(l.pending, m.ID)
			l.mu.Unlock()
			l.broadcast(Update{Kind: UpdateResolved, ID: m.ID, Allow: m.Allow, Scope: m.Scope, Reason: m.Reason})
		case control.TypeEvent:
			l.broadcast(Update{Kind: UpdateEvent, Event: m.Event})
		case control.TypeNote:
			l.broadcast(Update{Kind: UpdateNote, Text: m.Text})
		case control.TypeBye:
			return
		}
	}
}

func (l *Live) finish() {
	l.mu.Lock()
	l.ended = true
	l.mu.Unlock()
	l.broadcast(Update{Kind: UpdateEnded})
	l.client.Close()
}

// Ended reports whether the session has finished.
func (l *Live) Ended() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ended
}

// Pending returns the prompts waiting for an answer.
func (l *Live) Pending() []approve.Request {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]approve.Request(nil), l.pending...)
}

// Answer forwards a decision to the session.
func (l *Live) Answer(id uint64, allow bool, scope approve.Scope) error {
	return l.client.Answer(id, allow, scope)
}

// Subscribe returns a channel of updates and a function to stop listening.
// A page that cannot keep up misses updates; it reloads to catch up.
func (l *Live) Subscribe() (<-chan Update, func()) {
	ch := make(chan Update, updateQueue)
	l.mu.Lock()
	id := l.nextSub
	l.nextSub++
	l.subs[id] = ch
	ended := l.ended
	l.mu.Unlock()
	if ended {
		ch <- Update{Kind: UpdateEnded}
	}
	return ch, func() {
		l.mu.Lock()
		if c, ok := l.subs[id]; ok {
			delete(l.subs, id)
			close(c)
		}
		l.mu.Unlock()
	}
}

func (l *Live) broadcast(u Update) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, ch := range l.subs {
		select {
		case ch <- u:
		default:
		}
	}
}

func removeRequest(queue []approve.Request, id uint64) []approve.Request {
	out := queue[:0]
	for _, r := range queue {
		if r.ID != id {
			out = append(out, r)
		}
	}
	return out
}
