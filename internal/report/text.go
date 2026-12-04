package report

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

// Limits on the default (non -all) text report.
const (
	defaultPrograms     = 15
	defaultTree         = 40
	defaultTimeline     = 20
	defaultDestinations = 15
)

// WriteText renders s for a terminal. With all, nothing is truncated.
func WriteText(w io.Writer, s *Summary, all bool) {
	sess := s.Session
	fmt.Fprintf(w, "Session   %s\n", sess.ID)
	fmt.Fprintf(w, "Command   %s\n", sandbox.FormatArgv(sess.Argv))
	fmt.Fprintf(w, "Started   %s\n", sess.Started.Local().Format("2006-01-02 15:04:05 MST"))
	if sess.Finished() {
		fmt.Fprintf(w, "Result    exit %d after %s\n", *sess.ExitCode, Round(sess.Duration()))
	} else {
		fmt.Fprintln(w, "Result    incomplete: GlassJail stopped before the command finished")
	}
	fmt.Fprintf(w, "Directory %s\n", sess.Dir)
	if sess.Walls {
		fmt.Fprintf(w, "Walls     on · %s policy · Landlock ABI %d\n", sess.Policy, sess.LandlockABI)
	} else {
		fmt.Fprintln(w, "Walls     off (observed only)")
	}

	fmt.Fprintf(w, "\nPrograms  %d runs of %d programs", s.Runs, len(s.Programs))
	if s.Lookups > 0 {
		fmt.Fprintf(w, " (%d lookups of missing paths not shown)", s.Lookups)
	}
	fmt.Fprintln(w)
	for i, p := range s.Programs {
		if !all && i == defaultPrograms {
			fmt.Fprintf(w, "  … %d more (use -all)\n", len(s.Programs)-i)
			break
		}
		fmt.Fprintf(w, "  %5d  %s\n", p.Runs, p.Path)
	}

	writeIntent(w, s, all)
	writeFiles(w, s, all)
	writeNetwork(w, s, all)

	if len(s.Tree) > 0 {
		fmt.Fprintln(w, "\nProcess tree")
		budget := defaultTree
		if all {
			budget = -1
		}
		shown := 0
		for _, root := range s.Tree {
			writeNode(w, root, "  ", "  ", &shown, budget)
		}
		if budget >= 0 && shown > budget {
			fmt.Fprintf(w, "  … %d more (use -all)\n", countNodes(s.Tree)-budget)
		}
	}

	if len(s.Timeline) > 0 {
		fmt.Fprintln(w, "\nTimeline")
		for i, e := range s.Timeline {
			if !all && i == defaultTimeline {
				fmt.Fprintf(w, "  … %d more (use -all)\n", len(s.Timeline)-i)
				break
			}
			fmt.Fprintf(w, "  %9s  %s\n", "+"+offset(e.Time.Sub(sess.Started)), e)
		}
	}
}

// writeIntent prints what the agent said it was doing beside what
// happened, and how much happened that it never mentioned.
func writeIntent(w io.Writer, s *Summary, all bool) {
	in := s.Intent
	if !in.Announced {
		return
	}
	fmt.Fprintf(w, "\nTool calls %d announced", len(in.Calls))
	if in.Unannounced > 0 {
		fmt.Fprintf(w, ", %d action%s during none of them", in.Unannounced, plural(in.Unannounced))
	}
	fmt.Fprintln(w)

	for i, c := range in.Calls {
		if !all && i == defaultDestinations {
			fmt.Fprintf(w, "  … %d more (use -all)\n", len(in.Calls)-i)
			break
		}
		label := c.Tool
		if c.Detail != "" {
			label += " " + c.Detail
		}
		fmt.Fprintf(w, "  #%-3d %s\n", c.Seq, truncate(label, 90))
		parts := []string{}
		if c.Programs > 0 {
			parts = append(parts, fmt.Sprintf("%d program%s", c.Programs, plural(c.Programs)))
		}
		if c.Network > 0 {
			parts = append(parts, fmt.Sprintf("%d connection%s", c.Network, plural(c.Network)))
		}
		if c.Files > 0 {
			parts = append(parts, fmt.Sprintf("%d file change%s", c.Files, plural(c.Files)))
		}
		if c.Refusals > 0 {
			parts = append(parts, fmt.Sprintf("%d REFUSED", c.Refusals))
		}
		if len(parts) == 0 {
			parts = append(parts, "nothing recorded")
		}
		fmt.Fprintf(w, "       %s\n", strings.Join(parts, ", "))
		if len(c.Destinations) > 0 {
			fmt.Fprintf(w, "       reached %s\n", strings.Join(c.Destinations, ", "))
		}
	}

	if in.Unannounced > 0 {
		fmt.Fprintf(w, "  %d action%s happened during no announced tool call", in.Unannounced, plural(in.Unannounced))
		var detail []string
		if in.UnannouncedNetwork > 0 {
			detail = append(detail, fmt.Sprintf("%d of them connections", in.UnannouncedNetwork))
		}
		if in.UnannouncedFiles > 0 {
			detail = append(detail, fmt.Sprintf("%d file change%s", in.UnannouncedFiles, plural(in.UnannouncedFiles)))
		}
		if len(detail) > 0 {
			fmt.Fprintf(w, " (%s)", strings.Join(detail, ", "))
		}
		fmt.Fprintln(w, ".")
		fmt.Fprintln(w, "  Some of that is normal: a session starts before the first call and ends after the last.")
	}
}

func writeFiles(w io.Writer, s *Summary, all bool) {
	f := s.Files
	if f.Changed == 0 && len(f.Refusals) == 0 {
		return
	}
	fmt.Fprintf(w, "\nFiles     %d changed", f.Changed)
	if f.Partial {
		fmt.Fprint(w, " (recording stopped short)")
	}
	if n := len(f.Refusals); n > 0 {
		fmt.Fprintf(w, ", %d path%s refused", n, plural(n))
	}
	fmt.Fprintln(w)

	for i, r := range f.Refusals {
		if !all && i == defaultDestinations {
			fmt.Fprintf(w, "  … %d more (use -all)\n", len(f.Refusals)-i)
			break
		}
		fmt.Fprintf(w, "  %-14s %s  (%s)\n", fmt.Sprintf("REFUSED %d", r.Count), r.Path,
			strings.Join(r.Operations, ", "))
		for _, reason := range r.Reasons {
			fmt.Fprintf(w, "  %-14s %s\n", "", reason)
		}
	}
	for _, d := range f.Busiest {
		fmt.Fprintf(w, "  %-14s %s\n", fmt.Sprintf("changed %d", d.Files), d.Path)
	}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func writeNetwork(w io.Writer, s *Summary, all bool) {
	if len(s.Destinations) == 0 {
		return
	}
	blocked := 0
	for _, d := range s.Destinations {
		if d.Denied > 0 {
			blocked++
		}
	}
	fmt.Fprintf(w, "\nNetwork   %d destinations", len(s.Destinations))
	if blocked > 0 {
		fmt.Fprintf(w, ", %d with blocked connections", blocked)
	}
	fmt.Fprintln(w)
	for i, d := range s.Destinations {
		if !all && i == defaultDestinations {
			fmt.Fprintf(w, "  … %d more (use -all)\n", len(s.Destinations)-i)
			break
		}
		traffic := ""
		if d.Sent+d.Received > 0 {
			traffic = fmt.Sprintf("  ↑%s ↓%s", byteSize(d.Sent), byteSize(d.Received))
		}
		direct := ""
		if d.Direct {
			direct = "  (opened directly)"
		}
		fmt.Fprintf(w, "  %-14s %s%s%s\n", status(d.Allowed, d.Denied),
			net.JoinHostPort(d.Host, strconv.Itoa(d.Port)), traffic, direct)
		for _, reason := range d.Reasons {
			fmt.Fprintf(w, "  %-14s %s\n", "", reason)
		}
	}

	if len(s.LocalSockets) == 0 {
		return
	}
	fmt.Fprintf(w, "\nLocal sockets on this machine (%d)\n", len(s.LocalSockets))
	for i, sock := range s.LocalSockets {
		if !all && i == defaultDestinations {
			fmt.Fprintf(w, "  … %d more (use -all)\n", len(s.LocalSockets)-i)
			break
		}
		name := sock.Path
		if sock.Abstract {
			name = "@" + name
		}
		fmt.Fprintf(w, "  %-14s %s\n", status(sock.Allowed, sock.Denied), name)
	}
}

// status renders the allowed and blocked counts for one destination.
func status(allowed, denied int) string {
	if denied == 0 {
		return fmt.Sprintf("allowed %d", allowed)
	}
	s := fmt.Sprintf("BLOCKED %d", denied)
	if allowed > 0 {
		s += fmt.Sprintf(", allowed %d", allowed)
	}
	return s
}

func byteSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f kB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// writeNode prints n and its children until budget lines are shown (budget
// < 0 means unlimited); shown counts every node visited, printed or not.
func writeNode(w io.Writer, n *Node, first, rest string, shown *int, budget int) {
	*shown++
	if budget >= 0 && *shown > budget {
		return
	}
	label := sandbox.FormatArgv(n.Argv)
	if len(n.Argv) == 0 {
		label = n.Path
	}
	fmt.Fprintf(w, "%s[%d] %s\n", first, n.Pid, truncate(label, 100))
	for i, c := range n.Children {
		if i == len(n.Children)-1 {
			writeNode(w, c, rest+"└─ ", rest+"   ", shown, budget)
		} else {
			writeNode(w, c, rest+"├─ ", rest+"│  ", shown, budget)
		}
	}
}

func countNodes(nodes []*Node) int {
	n := 0
	for _, c := range nodes {
		n += 1 + countNodes(c.Children)
	}
	return n
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

// Round shortens d for display: milliseconds below a second, tenths above.
func Round(d time.Duration) time.Duration {
	if d < time.Second {
		return d.Round(time.Millisecond)
	}
	return d.Round(100 * time.Millisecond)
}

func offset(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	return fmt.Sprintf("%.3fs", d.Seconds())
}
