// Package report turns a recorded session into a summary for people:
// which programs ran, how processes relate, and what happened when.
package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/PARTHSHARMA4010/GlassJail/internal/egress"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

// Program is one executable and how often it ran.
type Program struct {
	Path string `json:"path"`
	Runs int    `json:"runs"`
}

// Node is a process in the session's process tree, labelled with the last
// program it executed.
type Node struct {
	Pid      int      `json:"pid"`
	Path     string   `json:"path"`
	Argv     []string `json:"argv"`
	Children []*Node  `json:"children,omitempty"`
}

// Destination summarizes the connections to one host and port.
type Destination struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Allowed  int      `json:"allowed"`
	Denied   int      `json:"denied"`
	Sent     int64    `json:"sent"`
	Received int64    `json:"received"`
	Reasons  []string `json:"reasons,omitempty"` // why connections were decided as they were
	Programs []string `json:"programs,omitempty"`
	// Direct is true when the process opened the connection itself rather
	// than through the proxy, so no host name was involved.
	Direct bool `json:"direct,omitempty"`
}

// LocalSocket summarizes the connections to one socket on this machine,
// such as a container daemon's.
type LocalSocket struct {
	Path     string   `json:"path"`
	Abstract bool     `json:"abstract,omitempty"` // a name rather than a file
	Allowed  int      `json:"allowed"`
	Denied   int      `json:"denied"`
	Reasons  []string `json:"reasons,omitempty"`
}

// Summary describes a session.
type Summary struct {
	Session      record.Session  `json:"session"`
	Runs         int             `json:"runs"`          // executions of existing programs
	Lookups      int             `json:"path_lookups"`  // attempts on paths that didn't exist, e.g. PATH searches
	Programs     []Program       `json:"programs"`      // most-run first
	Tree         []*Node         `json:"tree"`          // processes whose parent isn't in the session
	Timeline     []sandbox.Event `json:"timeline"`      // executions, in order
	Destinations []Destination   `json:"destinations"`  // network destinations, blocked ones first
	LocalSockets []LocalSocket   `json:"local_sockets"` // sockets on this machine
}

// Build summarizes a session from its metadata and events.
func Build(sess record.Session, events []sandbox.Event, netEvents []egress.Event, direct []sandbox.ConnectEvent) *Summary {
	s := &Summary{Session: sess}
	s.Destinations, s.LocalSockets = summarizeNetwork(netEvents, direct)
	runs := map[string]int{}
	nodes := map[int]*Node{}
	var order []*Node
	parent := map[int]int{}

	for _, e := range events {
		if e.Kind != sandbox.KindExec {
			continue
		}
		if e.Missing {
			s.Lookups++
			continue
		}
		path := cmp.Or(e.Resolved, e.Path)
		s.Runs++
		runs[path]++
		s.Timeline = append(s.Timeline, e)

		n, seen := nodes[e.Pid]
		if !seen {
			n = &Node{Pid: e.Pid}
			nodes[e.Pid] = n
			order = append(order, n)
			parent[e.Pid] = e.PPid
		}
		n.Path, n.Argv = path, e.Argv // a process that execs again shows its latest program
	}

	for path, n := range runs {
		s.Programs = append(s.Programs, Program{Path: path, Runs: n})
	}
	slices.SortFunc(s.Programs, func(a, b Program) int {
		return cmp.Or(cmp.Compare(b.Runs, a.Runs), cmp.Compare(a.Path, b.Path))
	})

	for _, n := range order {
		if p, ok := nodes[parent[n.Pid]]; ok && p != n {
			p.Children = append(p.Children, n)
		} else {
			s.Tree = append(s.Tree, n)
		}
	}
	return s
}

// summarizeNetwork groups connections by destination: those the proxy
// decided, and those a process opened itself. Destinations with blocked
// connections come first, then the rest by traffic.
func summarizeNetwork(events []egress.Event, direct []sandbox.ConnectEvent) ([]Destination, []LocalSocket) {
	// Connections made through the proxy and connections a process opened
	// itself are counted separately, even to the same destination: they say
	// different things about what the command did.
	type key struct {
		host   string
		port   int
		direct bool
	}
	byKey := map[key]*Destination{}
	conn := map[uint64]*Destination{}
	var order []*Destination
	add := func(host string, port int, allowed bool, reason, program string, isDirect bool) *Destination {
		k := key{host, port, isDirect}
		d := byKey[k]
		if d == nil {
			d = &Destination{Host: host, Port: port, Direct: isDirect}
			byKey[k] = d
			order = append(order, d)
		}
		if allowed {
			d.Allowed++
		} else {
			d.Denied++
		}
		if reason != "" && !slices.Contains(d.Reasons, reason) {
			d.Reasons = append(d.Reasons, reason)
		}
		if program != "" && !slices.Contains(d.Programs, program) {
			d.Programs = append(d.Programs, program)
		}
		return d
	}

	for _, e := range events {
		if e.Kind != egress.KindNet {
			continue
		}
		conn[e.Conn] = add(e.Host, e.Port, e.Decision == egress.DecisionAllow, e.Reason, e.Process, false)
	}
	for _, e := range events {
		if d := conn[e.Conn]; e.Kind == egress.KindNetEnd && d != nil {
			d.Sent += e.Sent
			d.Received += e.Received
		}
	}

	sockets := map[string]*LocalSocket{}
	var socketOrder []*LocalSocket
	for _, e := range direct {
		allowed := e.Decision == sandbox.DecisionAllow
		if e.UnixPath != "" {
			s := sockets[e.UnixPath]
			if s == nil {
				s = &LocalSocket{Path: e.UnixPath, Abstract: e.Abstract}
				sockets[e.UnixPath] = s
				socketOrder = append(socketOrder, s)
			}
			if allowed {
				s.Allowed++
			} else {
				s.Denied++
			}
			if e.Reason != "" && !slices.Contains(s.Reasons, e.Reason) {
				s.Reasons = append(s.Reasons, e.Reason)
			}
			continue
		}
		if e.Host != "" {
			add(e.Host, e.Port, allowed, e.Reason, "", true)
		}
	}

	slices.SortStableFunc(order, func(a, b *Destination) int {
		return cmp.Or(
			cmp.Compare(b.Denied, a.Denied),
			cmp.Compare(b.Sent+b.Received, a.Sent+a.Received),
			cmp.Compare(a.Host, b.Host),
			cmp.Compare(a.Port, b.Port))
	})
	slices.SortStableFunc(socketOrder, func(a, b *LocalSocket) int {
		return cmp.Or(cmp.Compare(b.Denied, a.Denied), cmp.Compare(a.Path, b.Path))
	})

	out := make([]Destination, len(order))
	for i, d := range order {
		out[i] = *d
	}
	outSockets := make([]LocalSocket, len(socketOrder))
	for i, s := range socketOrder {
		outSockets[i] = *s
	}
	return out, outSockets
}

// Load reads a recorded session and builds its summary. Lines that aren't
// events this build understands are skipped.
func Load(store *record.Store, sess *record.Session) (*Summary, error) {
	var events []sandbox.Event
	var netEvents []egress.Event
	var direct []sandbox.ConnectEvent
	recorded := 0
	err := store.Events(sess.ID, func(line []byte) error {
		var head struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal(line, &head) != nil {
			return nil
		}
		recorded++
		switch head.Kind {
		case sandbox.KindExec:
			var e sandbox.Event
			if json.Unmarshal(line, &e) == nil {
				events = append(events, e)
			}
		case egress.KindNet, egress.KindNetEnd:
			var e egress.Event
			if json.Unmarshal(line, &e) == nil {
				netEvents = append(netEvents, e)
			}
		case sandbox.KindConnect:
			var e sandbox.ConnectEvent
			if json.Unmarshal(line, &e) == nil {
				direct = append(direct, e)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("report: %w", err)
	}
	// The stored count is written when a session ends, so a running
	// session's metadata still says zero. Report what is actually there.
	final := *sess
	final.Events = recorded
	return Build(final, events, netEvents, direct), nil
}
