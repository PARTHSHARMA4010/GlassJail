// Package report turns a recorded session into a summary for people:
// which programs ran, how processes relate, and what happened when.
package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"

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

// Summary describes a session.
type Summary struct {
	Session  record.Session  `json:"session"`
	Runs     int             `json:"runs"`         // executions of existing programs
	Lookups  int             `json:"path_lookups"` // attempts on paths that didn't exist, e.g. PATH searches
	Programs []Program       `json:"programs"`     // most-run first
	Tree     []*Node         `json:"tree"`         // processes whose parent isn't in the session
	Timeline []sandbox.Event `json:"timeline"`     // executions, in order
}

// Build summarizes a session from its metadata and events.
func Build(sess record.Session, events []sandbox.Event) *Summary {
	s := &Summary{Session: sess}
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

// Load reads a recorded session and builds its summary. Lines that aren't
// events this build understands are skipped.
func Load(store *record.Store, sess *record.Session) (*Summary, error) {
	var events []sandbox.Event
	err := store.Events(sess.ID, func(line []byte) error {
		var e sandbox.Event
		if json.Unmarshal(line, &e) == nil && e.Kind != "" {
			events = append(events, e)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("report: %w", err)
	}
	return Build(*sess, events), nil
}
