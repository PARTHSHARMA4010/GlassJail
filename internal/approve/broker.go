// Package approve brokers approval prompts between the egress proxy, which
// needs a decision about a destination, and the people who can give one.
//
// Requests for the same destination that arrive while one is pending share a
// single prompt. A prompt that nobody answers within the timeout is denied.
package approve

import (
	"context"
	"net"
	"strconv"
	"sync"
	"time"
)

// DefaultTimeout is how long a prompt waits when none is configured.
const DefaultTimeout = 2 * time.Minute

// Key identifies a destination.
type Key struct {
	Host string
	Port int
}

func (k Key) String() string { return net.JoinHostPort(k.Host, strconv.Itoa(k.Port)) }

// Process describes the program behind a request, when it could be determined.
type Process struct {
	Pid int    `json:"pid"`
	Cmd string `json:"cmd"`
}

// Request is a pending approval.
type Request struct {
	ID     uint64    `json:"id"`
	Host   string    `json:"host"`
	Port   int       `json:"port"`
	Method string    `json:"method"` // "CONNECT" or "HTTP"
	Proc   *Process  `json:"proc,omitempty"`
	Time   time.Time `json:"time"`
}

// Key is the destination the request is about.
func (r Request) Key() Key { return Key{r.Host, r.Port} }

// Scope says how long an answer lasts.
type Scope string

const (
	ScopeOnce    Scope = "once"    // the connections waiting right now
	ScopeSession Scope = "session" // until the session ends
	ScopeAlways  Scope = "always"  // saved to the policy file, and for the session
)

// Answer is a decision on a request.
type Answer struct {
	Allow bool  `json:"allow"`
	Scope Scope `json:"scope"`
}

// Reason describes the answer for logs and reports.
func (a Answer) Reason() string {
	verb := "denied"
	if a.Allow {
		verb = "approved"
	}
	switch a.Scope {
	case ScopeSession:
		return verb + " for this session"
	case ScopeAlways:
		return verb + " always"
	default:
		return verb + " once"
	}
}

// Outcome of a resolved request, beyond the answer itself.
const (
	ByUser      = "answered"
	ByTimeout   = "timed out"
	BySession   = "earlier answer"
	ByAbandoned = "the program stopped waiting"
)

type pending struct {
	req    Request
	done   chan struct{}
	answer Answer
	by     string
	timer  *time.Timer
	// waiters is how many callers are waiting on this prompt. The last one
	// to give up withdraws it: a prompt nobody is behind would otherwise
	// stay on screen until it timed out, and the next request for the same
	// destination would join it and inherit what was left of its timer.
	waiters int
}

type subscriber struct {
	onRequest  func(Request)
	onResolved func(Request, Answer, string)
}

// Broker holds pending requests and session decisions. It is safe for
// concurrent use.
type Broker struct {
	timeout time.Duration

	mu        sync.Mutex
	nextID    uint64
	byKey     map[Key]*pending
	byID      map[uint64]*pending
	decisions map[Key]bool
	subs      map[int]subscriber
	nextSub   int
}

// NewBroker creates a broker whose prompts expire after timeout
// (DefaultTimeout if zero).
func NewBroker(timeout time.Duration) *Broker {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Broker{
		timeout:   timeout,
		byKey:     map[Key]*pending{},
		byID:      map[uint64]*pending{},
		decisions: map[Key]bool{},
		subs:      map[int]subscriber{},
	}
}

// Ask blocks until the request is answered, times out (denied), or ctx ends.
// A remembered session decision answers immediately.
func (b *Broker) Ask(ctx context.Context, req Request) (Answer, string, error) {
	key := req.Key()
	b.mu.Lock()
	if allow, ok := b.decisions[key]; ok {
		b.mu.Unlock()
		return Answer{Allow: allow, Scope: ScopeSession}, BySession, nil
	}
	p, joined := b.byKey[key]
	var notify []subscriber
	if !joined {
		b.nextID++
		req.ID = b.nextID
		if req.Time.IsZero() {
			req.Time = time.Now().UTC()
		}
		p = &pending{req: req, done: make(chan struct{})}
		p.timer = time.AfterFunc(b.timeout, func() {
			b.resolve(p.req.ID, Answer{Allow: false, Scope: ScopeOnce}, ByTimeout)
		})
		b.byKey[key], b.byID[req.ID] = p, p
		notify = b.snapshotSubs()
	}
	p.waiters++
	id := p.req.ID
	b.mu.Unlock()

	for _, s := range notify {
		s.onRequest(p.req)
	}
	select {
	case <-p.done:
		return p.answer, p.by, nil
	case <-ctx.Done():
		b.abandon(id)
		return Answer{}, "", ctx.Err()
	}
}

// abandon records that one caller has stopped waiting, and withdraws the
// prompt once nobody is behind it.
func (b *Broker) abandon(id uint64) {
	b.mu.Lock()
	p, ok := b.byID[id]
	if !ok {
		b.mu.Unlock() // already answered
		return
	}
	p.waiters--
	if p.waiters > 0 {
		b.mu.Unlock() // somebody else is still waiting for this answer
		return
	}
	a := Answer{Allow: false, Scope: ScopeOnce}
	subs := b.takeLocked(p, a, ByAbandoned)
	b.mu.Unlock()
	announce(p, subs)
}

// Respond answers a pending request. It reports false if the request was
// already resolved.
func (b *Broker) Respond(id uint64, a Answer) bool {
	return b.resolve(id, a, ByUser)
}

func (b *Broker) resolve(id uint64, a Answer, by string) bool {
	b.mu.Lock()
	p, ok := b.byID[id]
	if !ok {
		b.mu.Unlock()
		return false
	}
	subs := b.takeLocked(p, a, by)
	b.mu.Unlock()
	announce(p, subs)
	return true
}

// takeLocked settles a pending request and removes it, so no later caller
// can join a prompt that is already decided. b.mu must be held.
func (b *Broker) takeLocked(p *pending, a Answer, by string) []subscriber {
	p.timer.Stop()
	delete(b.byID, p.req.ID)
	delete(b.byKey, p.req.Key())
	if a.Scope == ScopeSession || a.Scope == ScopeAlways {
		b.decisions[p.req.Key()] = a.Allow
	}
	p.answer, p.by = a, by
	return b.snapshotSubs()
}

// announce wakes the callers waiting on a settled request and tells the
// watchers it is gone. It runs outside the lock: the callbacks are other
// people's code.
func announce(p *pending, subs []subscriber) {
	close(p.done)
	for _, s := range subs {
		s.onResolved(p.req, p.answer, p.by)
	}
}

// waiting is how many callers are waiting on the prompt for key, for tests.
func (b *Broker) waiting(key Key) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p, ok := b.byKey[key]; ok {
		return p.waiters
	}
	return 0
}

// Lookup returns a pending request by ID.
func (b *Broker) Lookup(id uint64) (Request, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p, ok := b.byID[id]; ok {
		return p.req, true
	}
	return Request{}, false
}

// Subscribe registers callbacks for new and resolved requests and returns
// the requests pending at that moment. The callbacks run on arbitrary
// goroutines and must not block. Call the returned function to unsubscribe.
func (b *Broker) Subscribe(onRequest func(Request), onResolved func(Request, Answer, string)) ([]Request, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	id := b.nextSub
	b.nextSub++
	b.subs[id] = subscriber{onRequest, onResolved}
	var pend []Request
	for _, p := range b.byID {
		pend = append(pend, p.req)
	}
	sortByID(pend)
	return pend, func() {
		b.mu.Lock()
		delete(b.subs, id)
		b.mu.Unlock()
	}
}

func (b *Broker) snapshotSubs() []subscriber {
	out := make([]subscriber, 0, len(b.subs))
	for _, s := range b.subs {
		out = append(out, s)
	}
	return out
}

func sortByID(reqs []Request) {
	for i := 1; i < len(reqs); i++ {
		for j := i; j > 0 && reqs[j].ID < reqs[j-1].ID; j-- {
			reqs[j], reqs[j-1] = reqs[j-1], reqs[j]
		}
	}
}
