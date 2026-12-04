package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/egress"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

var t0 = time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)

func exec(ms, pid, ppid int, path string, argv ...string) sandbox.Event {
	return sandbox.Event{Time: t0.Add(time.Duration(ms) * time.Millisecond), Kind: sandbox.KindExec,
		Pid: pid, PPid: ppid, Path: path, Resolved: path, Argv: argv}
}

func sampleEvents() []sandbox.Event {
	miss := exec(2, 11, 10, "/usr/local/bin/ls", "ls")
	miss.Missing = true
	return []sandbox.Event{
		exec(0, 10, 1, "/bin/sh", "sh", "-c", "ls; git status"),
		miss,
		exec(3, 11, 10, "/usr/bin/ls", "ls"),
		exec(5, 12, 10, "/usr/bin/git", "git", "status"),
		exec(7, 13, 12, "/usr/bin/git", "git", "rev-parse"),
		{Kind: "future-kind", Pid: 99}, // unknown kinds are ignored
	}
}

func sampleSession() record.Session {
	code := 0
	return record.Session{
		ID: "20261204-180000-aaaa", Started: t0, Ended: t0.Add(1500 * time.Millisecond), ExitCode: &code,
		Argv: []string{"sh", "-c", "ls; git status"}, Dir: "/work", Walls: true, Policy: "built-in default", LandlockABI: 8,
	}
}

func TestBuild(t *testing.T) {
	s := Build(sampleSession(), sampleEvents(), nil)
	if s.Runs != 4 || s.Lookups != 1 {
		t.Errorf("runs = %d, lookups = %d; want 4, 1", s.Runs, s.Lookups)
	}
	if len(s.Programs) != 3 || s.Programs[0] != (Program{"/usr/bin/git", 2}) {
		t.Errorf("programs = %+v, want git first with 2 runs", s.Programs)
	}
	if len(s.Tree) != 1 || s.Tree[0].Pid != 10 || len(s.Tree[0].Children) != 2 {
		t.Fatalf("tree = %+v, want sh with two children", s.Tree)
	}
	git := s.Tree[0].Children[1]
	if git.Pid != 12 || len(git.Children) != 1 || git.Children[0].Pid != 13 {
		t.Errorf("git node = %+v, want child 13", git)
	}
	if len(s.Timeline) != 4 {
		t.Errorf("timeline has %d entries, want 4 (missing lookups excluded)", len(s.Timeline))
	}
}

func TestReexecShowsLatestProgram(t *testing.T) {
	s := Build(sampleSession(), []sandbox.Event{
		exec(0, 10, 1, "/bin/sh", "sh", "-c", "exec ls"),
		exec(1, 10, 1, "/usr/bin/ls", "ls"),
	}, nil)
	if len(s.Tree) != 1 || s.Tree[0].Path != "/usr/bin/ls" {
		t.Errorf("tree = %+v, want one process now running ls", s.Tree)
	}
}

func netEvent(kind string, conn uint64, host string, port int, decision, reason string) egress.Event {
	return egress.Event{Kind: kind, Conn: conn, Host: host, Port: port, Decision: decision, Reason: reason}
}

func TestNetworkSummary(t *testing.T) {
	end := func(conn uint64, sent, recv int64) egress.Event {
		return egress.Event{Kind: egress.KindNetEnd, Conn: conn, Sent: sent, Received: recv}
	}
	events := []egress.Event{
		netEvent(egress.KindNet, 1, "github.com", 443, egress.DecisionAllow, "rule: github.com"),
		end(1, 1000, 50000),
		netEvent(egress.KindNet, 2, "github.com", 443, egress.DecisionAllow, "rule: github.com"),
		end(2, 500, 2500),
		netEvent(egress.KindNet, 3, "unknown.test", 443, egress.DecisionDeny, "denied once"),
		netEvent(egress.KindNet, 4, "unknown.test", 443, egress.DecisionDeny, "no answer in time"),
		netEvent(egress.KindNet, 5, "registry.test", 443, egress.DecisionAllow, "approved always"),
		end(5, 10, 10),
	}
	events[0].Process = "git push"
	s := Build(sampleSession(), nil, events)

	if len(s.Destinations) != 3 {
		t.Fatalf("destinations = %+v", s.Destinations)
	}
	blocked, github, registry := s.Destinations[0], s.Destinations[1], s.Destinations[2]
	if blocked.Host != "unknown.test" || blocked.Denied != 2 || len(blocked.Reasons) != 2 {
		t.Errorf("blocked destinations come first: %+v", blocked)
	}
	if github.Host != "github.com" || github.Allowed != 2 || github.Sent != 1500 || github.Received != 52500 ||
		len(github.Programs) != 1 || github.Programs[0] != "git push" {
		t.Errorf("github = %+v", github)
	}
	if registry.Host != "registry.test" || registry.Sent != 10 {
		t.Errorf("registry = %+v", registry)
	}

	var b bytes.Buffer
	WriteText(&b, s, false)
	out := b.String()
	for _, want := range []string{
		"Network   3 destinations, 1 with blocked connections",
		"BLOCKED 2      unknown.test:443",
		"no answer in time",
		"allowed 2      github.com:443  ↑1.5 kB ↓51.3 kB",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q\n---\n%s", want, out)
		}
	}
}

func TestWriteText(t *testing.T) {
	var b bytes.Buffer
	WriteText(&b, Build(sampleSession(), sampleEvents(), nil), false)
	out := b.String()
	for _, want := range []string{
		"Session   20261204-180000-aaaa",
		`Command   sh -c "ls; git status"`,
		"Result    exit 0 after 1.5s",
		"Walls     on · built-in default policy · Landlock ABI 8",
		"4 runs of 3 programs (1 lookups of missing paths not shown)",
		"      2  /usr/bin/git",
		`  [10] sh -c "ls; git status"`,
		"  ├─ [11] ls",
		"  └─ [12] git status",
		"     └─ [13] git rev-parse",
		"+0.005s  exec [12] /usr/bin/git status",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q\n---\n%s", want, out)
		}
	}
}

func TestWriteTextIncompleteAndTruncated(t *testing.T) {
	sess := sampleSession()
	sess.ExitCode, sess.Ended = nil, time.Time{}
	var events []sandbox.Event
	for i := range 60 {
		events = append(events, exec(i, 100+i, 1, "/usr/bin/true", "true"))
	}
	var b bytes.Buffer
	WriteText(&b, Build(sess, events, nil), false)
	out := b.String()
	for _, want := range []string{"incomplete", "… 40 more (use -all)", "… 20 more (use -all)"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q\n---\n%s", want, out)
		}
	}
	b.Reset()
	WriteText(&b, Build(sess, events, nil), true)
	if strings.Contains(b.String(), "more (use -all)") {
		t.Error("-all output was truncated")
	}
}
