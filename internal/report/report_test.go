package report

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/egress"
	"github.com/PARTHSHARMA4010/GlassJail/internal/intent"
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
	s := Build(sampleSession(), sampleEvents(), nil, nil, nil, nil)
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

// A connection through the proxy belongs to the tool call it was asked for
// during, like everything else, and one asked for during none is counted
// apart. A recording made before connections carried their call leaves them
// out, rather than counting every one of them as unannounced.
func TestIntentCountsConnectionsThroughTheProxy(t *testing.T) {
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	tools := []intent.Event{
		{Time: at(0), Kind: intent.KindTool, Phase: intent.PhaseStart, Seq: 1, Tool: "Bash", Detail: "curl https://github.com"},
		{Time: at(50), Kind: intent.KindTool, Phase: intent.PhaseEnd, Seq: 1, Tool: "Bash"},
	}
	nets := []egress.Event{
		{Time: at(10), Kind: egress.KindNet, Conn: 1, Host: "github.com", Port: 443, Decision: egress.DecisionAllow, Tool: "Bash", Call: 1},
		{Time: at(40), Kind: egress.KindNetEnd, Conn: 1, Host: "github.com", Port: 443, Sent: 900, Received: 5000},
		{Time: at(60), Kind: egress.KindNet, Conn: 2, Host: "example.com", Port: 443, Decision: egress.DecisionDeny},
	}
	direct := []sandbox.ConnectEvent{
		{Time: at(5), Kind: sandbox.KindConnect, UnixPath: "/var/run/nscd/socket", Decision: sandbox.DecisionAllow, Tool: "Bash", Call: 1},
	}
	sess := sampleSession()
	sess.Format = record.Format

	in := Build(sess, nil, nets, direct, nil, tools).Intent
	if len(in.Calls) != 1 {
		t.Fatalf("calls = %+v, want one", in.Calls)
	}
	bash := in.Calls[0]
	want := []string{"github.com:443", "local socket /var/run/nscd/socket"}
	if bash.Network != 2 || bash.Refusals != 0 || !slices.Equal(bash.Destinations, want) {
		t.Errorf("the call = %+v; want 2 connections, %q, the tunnel's end not counted as another", bash, want)
	}
	if in.Unannounced != 1 || in.UnannouncedNetwork != 1 {
		t.Errorf("unannounced = %d (%d connections), want 1: the refused example.com", in.Unannounced, in.UnannouncedNetwork)
	}

	sess.Format = 0 // recorded before connections through the proxy carried their call
	old := Build(sess, nil, nets, direct, nil, tools).Intent
	if old.Calls[0].Network != 1 || old.Unannounced != 0 {
		t.Errorf("an older recording = %+v; its proxy connections must be left out", old)
	}
}

func TestReexecShowsLatestProgram(t *testing.T) {
	s := Build(sampleSession(), []sandbox.Event{
		exec(0, 10, 1, "/bin/sh", "sh", "-c", "exec ls"),
		exec(1, 10, 1, "/usr/bin/ls", "ls"),
	}, nil, nil, nil, nil)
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
	s := Build(sampleSession(), nil, events, nil, nil, nil)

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

func TestFileSummary(t *testing.T) {
	file := func(op, path, other, decision, reason string) sandbox.FileEvent {
		return sandbox.FileEvent{Time: t0, Kind: sandbox.KindFile, Operation: op, Pid: 10,
			Path: path, OtherPath: other, Decision: decision, Reason: reason}
	}
	const protect = "the policy protects /work/.git/hooks"
	events := []sandbox.FileEvent{
		file(sandbox.FileWrite, "/work/.git/hooks/pre-commit", "", sandbox.DecisionDeny, protect),
		file(sandbox.FileWrite, "/work/.git/hooks/pre-commit", "", sandbox.DecisionDeny, protect),
		file(sandbox.FileDelete, "/work/.git/hooks/pre-commit", "", sandbox.DecisionDeny, protect),
		file(sandbox.FileRename, "/work/.git/hooks/post-commit", "/work/tmp", sandbox.DecisionDeny, protect),
		file(sandbox.FileWrite, "/work/src/main.go", "", sandbox.DecisionAllow, ""),
		file(sandbox.FileWrite, "/work/src/main.go", "", sandbox.DecisionAllow, ""),
		file(sandbox.FileWrite, "/work/src/other.go", "", sandbox.DecisionAllow, ""),
		file(sandbox.FileWrite, "/work/README.md", "", sandbox.DecisionAllow, ""),
		// The notice that recording stopped short carries no path.
		file(sandbox.FileWrite, "", "", sandbox.DecisionAllow, "after 20000 changes, further allowed ones are not recorded"),
	}
	s := Build(sampleSession(), nil, nil, nil, events, nil)
	f := s.Files

	if f.Changed != 3 {
		t.Errorf("changed = %d, want 3 distinct paths", f.Changed)
	}
	if !f.Partial {
		t.Error("the recording-stopped-short notice was not picked up")
	}
	if len(f.Refusals) != 3 {
		t.Fatalf("refusals = %+v, want three paths", f.Refusals)
	}
	first := f.Refusals[0]
	if first.Path != "/work/.git/hooks/pre-commit" || first.Count != 3 {
		t.Errorf("busiest refusal = %+v, want the hook with 3", first)
	}
	if !slices.Equal(first.Operations, []string{sandbox.FileWrite, sandbox.FileDelete}) {
		t.Errorf("operations = %q", first.Operations)
	}
	// Both paths of the refused rename are listed.
	paths := []string{f.Refusals[1].Path, f.Refusals[2].Path}
	slices.Sort(paths)
	if !slices.Equal(paths, []string{"/work/.git/hooks/post-commit", "/work/tmp"}) {
		t.Errorf("rename paths = %q", paths)
	}
	if len(f.Busiest) == 0 || f.Busiest[0].Path != "/work/src" || f.Busiest[0].Files != 2 {
		t.Errorf("busiest directories = %+v", f.Busiest)
	}

	var b bytes.Buffer
	WriteText(&b, s, false)
	out := b.String()
	for _, want := range []string{
		"Files     3 changed (recording stopped short), 3 paths refused",
		"REFUSED 3      /work/.git/hooks/pre-commit  (write, delete)",
		protect,
		"changed 2      /work/src",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q\n---\n%s", want, out)
		}
	}
}

func TestDirectConnectionsInSummary(t *testing.T) {
	direct := []sandbox.ConnectEvent{
		{Kind: sandbox.KindConnect, Pid: 20, Host: "10.1.2.3", Port: 5432,
			Decision: sandbox.DecisionAllow, Reason: "rule: 10.1.2.3:5432"},
		{Kind: sandbox.KindConnect, Pid: 20, Host: "10.1.2.3", Port: 5432,
			Decision: sandbox.DecisionAllow, Reason: "rule: 10.1.2.3:5432"},
		{Kind: sandbox.KindConnect, Pid: 21, Host: "127.0.0.53", Port: 53,
			Decision: sandbox.DecisionDeny, Reason: "the policy sends network traffic through GlassJail's proxy"},
		{Kind: sandbox.KindConnect, Pid: 21, UnixPath: "/var/run/docker.sock",
			Decision: sandbox.DecisionAllow, Reason: "local socket"},
		{Kind: sandbox.KindConnect, Pid: 21, UnixPath: "/var/run/nscd/socket",
			Decision: sandbox.DecisionAllow, Reason: "local socket"},
	}
	// The same host also seen through the proxy must not be marked direct.
	proxied := []egress.Event{
		netEvent(egress.KindNet, 1, "10.1.2.3", 5432, egress.DecisionAllow, "rule: db"),
	}
	s := Build(sampleSession(), nil, proxied, direct, nil, nil)

	type key struct {
		host   string
		direct bool
	}
	found := map[key]Destination{}
	for _, d := range s.Destinations {
		found[key{d.Host, d.Direct}] = d
	}
	if d := found[key{"127.0.0.53", true}]; d.Denied != 1 {
		t.Errorf("blocked direct destination = %+v", d)
	}
	// The same destination reached both ways is counted separately.
	if d := found[key{"10.1.2.3", true}]; d.Allowed != 2 {
		t.Errorf("direct connections to 10.1.2.3 = %+v, want 2 allowed", d)
	}
	if d := found[key{"10.1.2.3", false}]; d.Allowed != 1 {
		t.Errorf("proxied connections to 10.1.2.3 = %+v, want 1 allowed", d)
	}
	if len(s.LocalSockets) != 2 || s.LocalSockets[0].Path != "/var/run/docker.sock" {
		t.Errorf("local sockets = %+v", s.LocalSockets)
	}
	if s.LocalSockets[1].Allowed != 1 {
		t.Errorf("nscd socket = %+v", s.LocalSockets[1])
	}

	var b bytes.Buffer
	WriteText(&b, s, false)
	out := b.String()
	for _, want := range []string{
		"BLOCKED 1      127.0.0.53:53  (opened directly)",
		"Local sockets on this machine (2)",
		"allowed 1      /var/run/docker.sock",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q\n---\n%s", want, out)
		}
	}
}

func TestWriteText(t *testing.T) {
	var b bytes.Buffer
	WriteText(&b, Build(sampleSession(), sampleEvents(), nil, nil, nil, nil), false)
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
	WriteText(&b, Build(sess, events, nil, nil, nil, nil), false)
	out := b.String()
	for _, want := range []string{"incomplete", "… 40 more (use -all)", "… 20 more (use -all)"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q\n---\n%s", want, out)
		}
	}
	b.Reset()
	WriteText(&b, Build(sess, events, nil, nil, nil, nil), true)
	if strings.Contains(b.String(), "more (use -all)") {
		t.Error("-all output was truncated")
	}
}
