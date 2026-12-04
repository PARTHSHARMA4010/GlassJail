package report

import (
	"fmt"
	"io"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

// Limits on the default (non -all) text report.
const (
	defaultPrograms = 15
	defaultTree     = 40
	defaultTimeline = 20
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
