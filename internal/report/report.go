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
}

// Summary describes a session.
type Summary struct {
	Session      record.Session  `json:"session"`
	Runs         int             `json:"runs"`         // executions of existing programs
	Lookups      int             `json:"path_lookups"` // attempts on paths that didn't exist, e.g. PATH searches
	Programs     []Program       `json:"programs"`     // most-run first
	Tree         []*Node         `json:"tree"`         // processes whose parent isn't in the session
	Timeline     []sandbox.Event `json:"timeline"`     // executions, in order
	Destinations []Destination   `json:"destinations"` // network destinations, blocked ones first
}

// Build summarizes a session from its metadata and events.
func Build(sess record.Session, events []sandbox.Event, netEvents []egress.Event) *Summary {
	s := &Summary{Session: sess}
	s.Destinations = summarizeNetwork(netEvents)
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

// summarizeNetwork groups network events by destination. Destinations with
// blocked connections come first, then the rest by traffic.
func summarizeNetwork(events []egress.Event) []Destination {
	type key struct {
		host string
		port int
	}
	byKey := map[key]*Destination{}
	conn := map[uint64]*Destination{}
	var order []*Destination
	for _, e := range events {
		if e.Kind != egress.KindNet {
			continue
		}
		k := key{e.Host, e.Port}
		d := byKey[k]
		if d == nil {
			d = &Destination{Host: e.Host, Port: e.Port}
			byKey[k] = d
			order = append(order, d)
		}
		if e.Decision == egress.DecisionAllow {
			d.Allowed++
		} else {
			d.Denied++
		}
		if e.Reason != "" && !slices.Contains(d.Reasons, e.Reason) {
			d.Reasons = append(d.Reasons, e.Reason)
		}
		if e.Process != "" && !slices.Contains(d.Programs, e.Process) {
			d.Programs = append(d.Programs, e.Process)
		}
		conn[e.Conn] = d
	}
	for _, e := range events {
		if d := conn[e.Conn]; e.Kind == egress.KindNetEnd && d != nil {
			d.Sent += e.Sent
			d.Received += e.Received
		}
	}
	slices.SortStableFunc(order, func(a, b *Destination) int {
		return cmp.Or(
			cmp.Compare(b.Denied, a.Denied),
			cmp.Compare(b.Sent+b.Received, a.Sent+a.Received),
			cmp.Compare(a.Host, b.Host),
			cmp.Compare(a.Port, b.Port))
	})
	out := make([]Destination, len(order))
	for i, d := range order {
		out[i] = *d
	}
	return out
}

// Load reads a recorded session and builds its summary. Lines that aren't
// events this build understands are skipped.
func Load(store *record.Store, sess *record.Session) (*Summary, error) {
	var events []sandbox.Event
	var netEvents []egress.Event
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
	return Build(final, events, netEvents), nil
}
