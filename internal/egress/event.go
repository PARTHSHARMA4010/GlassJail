package egress

import (
	"fmt"
	"net"
	"strconv"
	"time"
)

// Event kinds written to the session record.
const (
	KindNet    = "net"     // a connection was allowed or denied
	KindNetEnd = "net_end" // an allowed connection finished
)

// Decisions.
const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"
)

// Event describes one destination decision, or the end of one connection.
type Event struct {
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"`
	Conn     uint64    `json:"conn"`             // ties a net event to its net_end
	Method   string    `json:"method,omitempty"` // "CONNECT" or "HTTP"
	Host     string    `json:"host"`
	Port     int       `json:"port"`
	Decision string    `json:"decision,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Pid      int       `json:"pid,omitempty"`
	Process  string    `json:"process,omitempty"`
	Sent     int64     `json:"sent,omitempty"`     // bytes from the command to the destination
	Received int64     `json:"received,omitempty"` // bytes from the destination to the command
	Millis   int64     `json:"millis,omitempty"`   // how long the connection lasted
	Err      string    `json:"error,omitempty"`
	// Tool names the agent tool call a connection was asked for during,
	// when the agent announced one, and Call its number, as on the
	// sandbox's own events. Only the decision carries them: the end comes
	// when the tunnel closes, which can be after the call has finished.
	Tool string `json:"tool,omitempty"`
	Call int    `json:"call,omitempty"`
}

// Dest is "host:port".
func (e Event) Dest() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

// String renders the event as one readable line.
func (e Event) String() string {
	who := ""
	if e.Process != "" {
		who = " [" + e.Process + "]"
	}
	switch e.Kind {
	case KindNetEnd:
		return fmt.Sprintf("net end   %s  sent %d B, received %d B%s", e.Dest(), e.Sent, e.Received, who)
	default:
		s := fmt.Sprintf("net %-5s %s", e.Decision, e.Dest())
		if e.Reason != "" {
			s += " (" + e.Reason + ")"
		}
		if e.Err != "" {
			s += ": " + e.Err
		}
		return s + who
	}
}
