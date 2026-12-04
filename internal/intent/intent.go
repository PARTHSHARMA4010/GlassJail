// Package intent records what an agent says it is doing, so it can be set
// beside what actually happened.
//
// An agent announces each tool call as it starts and finishes. GlassJail
// keeps those announcements as spans and marks every event it records with
// the span that was open at the time. Activity that falls outside every
// span is the interesting part: the agent did something it did not
// announce.
//
// Announcements are claims, not evidence. A confined command can say
// anything, or nothing. Nothing is trusted on their account; they are only
// a label to compare against the record.
package intent

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// EnvSocket names the environment variable carrying the socket an agent
// announces to.
const EnvSocket = "GLASSJAIL_TOOL_SOCKET"

// Phases of an announcement.
const (
	PhaseStart = "start"
	PhaseEnd   = "end"
)

// MaxAnnouncement bounds one datagram.
const MaxAnnouncement = 64 << 10

// Announcement is what an agent sends: one tool call starting or ending.
type Announcement struct {
	Phase string `json:"phase"`
	// ID pairs a start with its end. Empty means the most recent
	// unfinished call, which is enough for an agent that runs one at a time.
	ID     string `json:"id,omitempty"`
	Tool   string `json:"tool,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Validate checks an announcement before it is acted on.
func (a Announcement) Validate() error {
	switch a.Phase {
	case PhaseStart:
		if a.Tool == "" {
			return errors.New("a start needs a tool name")
		}
	case PhaseEnd:
	default:
		return fmt.Errorf("phase must be %q or %q, got %q", PhaseStart, PhaseEnd, a.Phase)
	}
	if len(a.Tool) > 200 || len(a.Detail) > 4000 || len(a.ID) > 200 {
		return errors.New("the announcement is too long")
	}
	return nil
}

// Call is one announced tool call.
type Call struct {
	Seq     int       `json:"seq"` // the order it was announced in
	ID      string    `json:"id,omitempty"`
	Tool    string    `json:"tool"`
	Detail  string    `json:"detail,omitempty"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended,omitzero"`
}

// Label names the call for a person, and for stamping events.
func (c Call) Label() string {
	if c.Detail == "" {
		return c.Tool
	}
	return c.Tool + " " + c.Detail
}

// maxOpen bounds how many unfinished calls are kept, so a command that
// only ever announces starts cannot grow the list without end.
const maxOpen = 64

// Tracker holds the calls that are open. It is safe for concurrent use.
//
// It deliberately keeps no history: every announcement is recorded in the
// session log, which is where reports read them from, so holding the whole
// list here would only let a command inside the sandbox grow the
// supervisor's memory by announcing in a loop. What is kept is bounded by
// maxOpen.
type Tracker struct {
	mu      sync.Mutex
	open    []*Call // most recently started last
	nextSeq int
	// OnChange is called after each announcement, for a live view.
	OnChange func()
}

// NewTracker creates an empty tracker.
func NewTracker() *Tracker { return &Tracker{} }

// Apply records an announcement and returns the call it concerns.
func (t *Tracker) Apply(a Announcement, now time.Time) (*Call, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	t.mu.Lock()
	var call *Call
	switch a.Phase {
	case PhaseStart:
		t.nextSeq++
		call = &Call{Seq: t.nextSeq, ID: a.ID, Tool: a.Tool, Detail: a.Detail, Started: now}
		t.open = append(t.open, call)
		if len(t.open) > maxOpen {
			// Drop the oldest unfinished call rather than keep them all.
			t.open = t.open[len(t.open)-maxOpen:]
		}
	case PhaseEnd:
		call = t.finish(a.ID, now)
	}
	onChange := t.OnChange
	t.mu.Unlock()
	if onChange != nil {
		onChange()
	}
	return call, nil
}

// finish closes a call, with the lock held.
func (t *Tracker) finish(id string, now time.Time) *Call {
	for i := len(t.open) - 1; i >= 0; i-- {
		if id == "" || t.open[i].ID == id {
			call := t.open[i]
			call.Ended = now
			t.open = append(t.open[:i], t.open[i+1:]...)
			return call
		}
	}
	return nil
}

// Current is the call an event should be attributed to: the most recently
// started one that has not finished. It returns nil when none is open.
func (t *Tracker) Current() *Call {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.open) == 0 {
		return nil
	}
	call := *t.open[len(t.open)-1]
	return &call
}

// Open returns the calls that have started and not finished, oldest first.
func (t *Tracker) Open() []Call {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Call, len(t.open))
	for i, c := range t.open {
		out[i] = *c
	}
	return out
}

// Announced reports whether anything was announced at all, which tells a
// report whether to mention attribution.
func (t *Tracker) Announced() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.nextSeq > 0
}

// Event is the record of an announcement, kept alongside the session's
// other events so a report can rebuild the spans.
type Event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	Phase  string    `json:"phase"`
	Seq    int       `json:"seq"`
	ID     string    `json:"id,omitempty"`
	Tool   string    `json:"tool,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// KindTool marks an announcement in the session record.
const KindTool = "tool"

// Record builds the event for an announcement about call.
func Record(a Announcement, call *Call, now time.Time) Event {
	e := Event{Time: now.UTC(), Kind: KindTool, Phase: a.Phase, Tool: a.Tool, Detail: a.Detail, ID: a.ID}
	if call != nil {
		e.Seq, e.Tool, e.Detail = call.Seq, call.Tool, call.Detail
		if a.Phase == PhaseEnd {
			e.ID = call.ID
		}
	}
	return e
}

// String renders the event as one readable line.
func (e Event) String() string {
	if e.Phase == PhaseEnd {
		return fmt.Sprintf("tool  end   #%d %s", e.Seq, e.Tool)
	}
	label := e.Tool
	if e.Detail != "" {
		label += " " + e.Detail
	}
	return fmt.Sprintf("tool  start #%d %s", e.Seq, label)
}

// Parse reads one announcement.
func Parse(data []byte) (Announcement, error) {
	if len(data) > MaxAnnouncement {
		return Announcement{}, errors.New("intent: the announcement is too long")
	}
	var a Announcement
	if err := json.Unmarshal(data, &a); err != nil {
		return Announcement{}, fmt.Errorf("intent: %w", err)
	}
	return a, a.Validate()
}
