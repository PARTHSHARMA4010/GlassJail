// Package control carries approval prompts and live events between a running
// session and the terminals that watch it, over a private UNIX socket.
//
// The socket is only for the person running GlassJail. A connection must
// present the session's secret token, which is stored with the session
// recording where the confined command cannot read it, and on Linux the
// peer must not be inside the sandbox.
//
// Messages are JSON objects, one per line.
package control

import (
	"encoding/json"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
)

// Message types sent by a client.
const (
	TypeAuth   = "auth"   // first message: Token
	TypeAnswer = "answer" // ID, Allow, Scope
)

// Message types sent by the server.
const (
	TypeHello    = "hello"    // Hello and the Pending requests
	TypeRequest  = "request"  // a new approval request
	TypeResolved = "resolved" // a request was answered, by someone or by the timeout
	TypeEvent    = "event"    // a live session event
	TypeNote     = "note"     // a message for the person watching
	TypeBye      = "bye"      // the session ended
)

// Hello introduces a session to a watcher.
type Hello struct {
	Session string    `json:"session"`
	Command []string  `json:"command"`
	Started time.Time `json:"started"`
}

// Message is one line of the protocol; which fields are set depends on Type.
type Message struct {
	Type    string            `json:"type"`
	Token   string            `json:"token,omitempty"`
	Hello   *Hello            `json:"hello,omitempty"`
	Pending []approve.Request `json:"pending,omitempty"`
	Request *approve.Request  `json:"request,omitempty"`
	ID      uint64            `json:"id,omitempty"`
	Allow   bool              `json:"allow,omitempty"`
	Scope   approve.Scope     `json:"scope,omitempty"`
	Reason  string            `json:"reason,omitempty"`
	Event   json.RawMessage   `json:"event,omitempty"`
	Text    string            `json:"text,omitempty"`
}

// MaxMessage bounds one protocol line.
const MaxMessage = 1 << 20
