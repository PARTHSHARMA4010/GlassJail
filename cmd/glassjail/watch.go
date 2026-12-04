package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
	"github.com/PARTHSHARMA4010/GlassJail/internal/control"
	"github.com/PARTHSHARMA4010/GlassJail/internal/egress"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

func watchCmd(in io.Reader, out io.Writer, args []string) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	verbose := fs.Bool("v", false, "also show every program run and every connection, live")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: glassjail watch [flags] [session]\n\n"+
			"Answers approval prompts for a running session. With no argument, it\n"+
			"connects to the newest running session that uses the egress proxy.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return 2
	}
	store, err := record.DefaultStore()
	if err != nil {
		errorf("%v", err)
		return 1
	}
	sess, err := findWatchable(store, fs.Arg(0))
	if err != nil {
		errorf("%v", err)
		return 1
	}
	tokenBytes, err := os.ReadFile(store.TokenPath(sess.ID))
	if err != nil {
		errorf("session %s is not accepting watchers (is it still running?): %v", sess.ID, err)
		return 1
	}
	c, err := control.Dial(store.ControlPath(sess.ID), strings.TrimSpace(string(tokenBytes)))
	if err != nil {
		errorf("session %s is not accepting watchers (is it still running?): %v", sess.ID, err)
		return 1
	}
	defer c.Close()
	return runWatch(in, out, c, *verbose)
}

// findWatchable picks the session to watch: the one named, or the newest
// running session that routes traffic through the proxy.
func findWatchable(store *record.Store, ref string) (*record.Session, error) {
	if ref != "" {
		s, err := store.Find(ref)
		if err != nil {
			return nil, err
		}
		if !s.Network || s.Finished() {
			return nil, fmt.Errorf("session %s is not a running session with approvals", s.ID)
		}
		return s, nil
	}
	all, err := store.List()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Network && !all[i].Finished() {
			if _, err := os.Stat(store.ControlPath(all[i].ID)); err == nil {
				return &all[i], nil
			}
		}
	}
	return nil, errors.New("no running session is waiting for a watcher; start one with 'glassjail run -policy <strict policy> -- <command>' (see 'glassjail policy init -strict')")
}

// answerKeys maps what the person types to an answer.
var answerKeys = map[string]struct {
	allow bool
	scope approve.Scope
	label string
}{
	"o": {true, approve.ScopeOnce, "allowed once"},
	"s": {true, approve.ScopeSession, "allowed for this session"},
	"a": {true, approve.ScopeAlways, "allowed always (saved to the policy)"},
	"d": {false, approve.ScopeOnce, "denied once"},
	"x": {false, approve.ScopeSession, "denied for this session"},
	"n": {false, approve.ScopeAlways, "denied always (saved to the policy)"},
}

// runWatch shows prompts from c and sends back the answers typed on in.
func runWatch(in io.Reader, out io.Writer, c *control.Client, verbose bool) int {
	type incoming struct {
		msg control.Message
		err error
	}
	msgs := make(chan incoming)
	go func() {
		for {
			m, err := c.Next()
			msgs <- incoming{m, err}
			if err != nil {
				return
			}
		}
	}()
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(in)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	var queue []approve.Request
	var current *approve.Request
	greeted := false
	prompt := func() {
		if current != nil || len(queue) == 0 {
			return
		}
		r := queue[0]
		queue = queue[1:]
		current = &r
		printPrompt(out, r, len(queue))
	}

	for {
		select {
		case in := <-msgs:
			if in.err != nil {
				switch {
				case control.IsClosed(in.err) && !greeted:
					errorf("the session refused this connection (it only accepts its owner, from outside the sandbox)")
					return 1
				case control.IsClosed(in.err):
					fmt.Fprintln(out, "\nThe session ended.")
					return 0
				default:
					errorf("%v", in.err)
					return 1
				}
			}
			m := in.msg
			switch m.Type {
			case control.TypeHello:
				greeted = true
				fmt.Fprintf(out, "Watching session %s: %s\n", m.Hello.Session, sandbox.FormatArgv(m.Hello.Command))
				fmt.Fprintln(out, "Prompts appear here when the command reaches for a destination your policy doesn't cover.")
				queue = append(queue, m.Pending...)
			case control.TypeRequest:
				queue = append(queue, *m.Request)
				if current != nil {
					fmt.Fprintf(out, "\n  + queued: %s\n> ", net.JoinHostPort(m.Request.Host, strconv.Itoa(m.Request.Port)))
				}
			case control.TypeResolved:
				queue = removeRequest(queue, m.ID)
				if current != nil && current.ID == m.ID {
					what := "already " + verdictWord(m.Allow)
					if m.Reason == approve.ByAbandoned {
						what = "withdrawn"
					}
					fmt.Fprintf(out, "  (%s: %s)\n", what, m.Reason)
					current = nil
				}
			case control.TypeEvent:
				if verbose {
					printEvent(out, m.Event)
				}
			case control.TypeNote:
				fmt.Fprintf(out, "  note: %s\n", m.Text)
			case control.TypeBye:
				fmt.Fprintln(out, "\nThe session ended.")
				return 0
			}
			prompt()

		case line, ok := <-lines:
			if !ok {
				return 0
			}
			if current == nil {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(line))
			a, valid := answerKeys[key]
			if !valid {
				fmt.Fprintln(out, "  Type one of: o s a (allow)  d x n (deny)")
				continue
			}
			if err := c.Answer(current.ID, a.allow, a.scope); err != nil {
				errorf("%v", err)
				return 1
			}
			fmt.Fprintf(out, "  → %s\n", a.label)
			current = nil
			prompt()
		}
	}
}

func verdictWord(allow bool) string {
	if allow {
		return "allowed"
	}
	return "denied"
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

func printPrompt(w io.Writer, r approve.Request, waiting int) {
	dest := net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	fmt.Fprintf(w, "\n─── approval needed · %s ───────────────────────\n", r.Time.Local().Format("15:04:05"))
	if r.Proc != nil && r.Proc.Cmd != "" {
		fmt.Fprintf(w, "  %s  (pid %d)\n", r.Proc.Cmd, r.Proc.Pid)
		fmt.Fprintf(w, "  wants to connect to  %s\n", dest)
	} else {
		fmt.Fprintf(w, "  A program wants to connect to  %s\n", dest)
	}
	fmt.Fprintln(w, "  [o] allow once   [s] allow for this session   [a] always allow")
	fmt.Fprintln(w, "  [d] deny once    [x] deny for this session    [n] always deny")
	if waiting > 0 {
		fmt.Fprintf(w, "  (%d more waiting)\n", waiting)
	}
	fmt.Fprint(w, "> ")
}

// printEvent renders a live event; unknown kinds are ignored.
func printEvent(w io.Writer, raw json.RawMessage) {
	var head struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(raw, &head) != nil {
		return
	}
	stamp := time.Now().Format("15:04:05")
	switch head.Kind {
	case sandbox.KindExec:
		var e sandbox.Event
		if json.Unmarshal(raw, &e) == nil && !e.Missing {
			fmt.Fprintf(w, "  %s  %s\n", stamp, e)
		}
	case egress.KindNet, egress.KindNetEnd:
		var e egress.Event
		if json.Unmarshal(raw, &e) == nil {
			fmt.Fprintf(w, "  %s  %s\n", stamp, e)
		}
	}
}
