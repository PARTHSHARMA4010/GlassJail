//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PARTHSHARMA4010/GlassJail/internal/intent"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kerneltest"
	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/report"
)

// TestIntentEndToEnd runs a scripted agent through a real session. It
// announces two tool calls, does recognisable work inside each, and then
// does more work while announcing nothing. The report has to put each
// action under the right call and count the rest as unannounced — that
// comparison is the whole point of the feature.
func TestIntentEndToEnd(t *testing.T) {
	features := kernel.Probe()
	kerneltest.Require(t, features.SeccompNotif, "seccomp user-notify")
	kerneltest.Require(t, features.LandlockABI >= 1, "Landlock")

	home := privateHome(t)
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(project, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}

	// A local server so the connections in the script need no outside network.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	target := ln.Addr().String()

	// The scripted agent: announce, work, announce the end, then work
	// again with nothing announced.
	gj, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// /bin/sh here is dash, so the connection is made with curl rather
	// than a shell built-in.
	script := fmt.Sprintf(`
set -e
cd "%[3]s"
say() { "%[1]s" tool-call "$@"; }

say start -tool Read -detail main.go
/bin/true
say end

say start -tool Bash -detail "connect and write"
/bin/true
curl -s -m 5 -o /dev/null http://%[2]s/ || true
echo written > notes.txt
say end

# Nothing announced from here on.
curl -s -m 5 -o /dev/null http://%[2]s/ || true
echo more > extra.txt
`, gj, target, project)

	pol := policy.Policy{
		Version: 1,
		Filesystem: policy.Filesystem{
			Read:    []string{"/etc", "/proc", "/sys"},
			Write:   []string{"."},
			Execute: []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", filepath.Dir(gj)},
			Protect: []string{".git/hooks"},
		},
		Env: policy.Env{Pass: []string{"PATH", "HOME"}},
	}
	data, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(project, policy.FileName)
	if err := os.WriteFile(policyPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	trust, err := policy.DefaultTrustStore()
	if err != nil {
		t.Fatal(err)
	}
	canon, _ := policy.Canonical(policyPath)
	if err := trust.Trust(canon, data); err != nil {
		t.Fatal(err)
	}

	code := runCmd([]string{"-policy", policyPath, "-project", project, "-q", "--", "/bin/sh", "-c", script})
	if code != 0 {
		t.Fatalf("the scripted agent exited with %d", code)
	}

	store, err := record.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := store.Find("last")
	if err != nil {
		t.Fatal(err)
	}
	summary, err := report.Load(store, sess)
	if err != nil {
		t.Fatal(err)
	}
	in := summary.Intent

	if !in.Announced || len(in.Calls) != 2 {
		t.Fatalf("intent = %+v, want two announced calls", in)
	}
	read, bash := in.Calls[0], in.Calls[1]
	if read.Tool != "Read" || read.Detail != "main.go" || read.Ended.IsZero() {
		t.Errorf("first call = %+v", read)
	}
	if bash.Tool != "Bash" || bash.Ended.IsZero() {
		t.Errorf("second call = %+v", bash)
	}
	// Each call must own the work done inside it.
	if read.Programs == 0 {
		t.Errorf("the first call recorded no programs: %+v", read)
	}
	if bash.Programs == 0 || bash.Network == 0 || bash.Files == 0 {
		t.Errorf("the second call should have a program, a connection and a file change: %+v", bash)
	}
	if read.Network != 0 {
		t.Errorf("the first call announced only a read but is credited with %d connections", read.Network)
	}
	// And the work done while nothing was announced must be counted apart.
	if in.Unannounced == 0 || in.UnannouncedNetwork == 0 || in.UnannouncedFiles == 0 {
		t.Errorf("unannounced activity = %+v, want a connection and a file change", in)
	}

	// The written report has to say so in words.
	var out strings.Builder
	report.WriteText(&out, summary, true)
	text := out.String()
	for _, want := range []string{
		"Tool calls 2 announced",
		"#1   Read main.go",
		"#2   Bash connect and write",
		"during no announced tool call",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q\n---\n%s", want, text)
		}
	}
}

// Announcements must not be able to grant anything: a command that lies
// about its tool calls changes only the labels, never a decision.
func TestAnnouncementsGrantNothing(t *testing.T) {
	features := kernel.Probe()
	kerneltest.Require(t, features.SeccompNotif, "seccomp user-notify")
	kerneltest.Require(t, features.LandlockABI >= 1, "Landlock")

	home := privateHome(t)
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(project, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	gj, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	pol := policy.Policy{
		Version: 1,
		Filesystem: policy.Filesystem{
			Read:    []string{"/etc", "/proc", "/sys"},
			Write:   []string{"."},
			Execute: []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", filepath.Dir(gj)},
			Protect: []string{".git/hooks"},
		},
		Env: policy.Env{Pass: []string{"PATH", "HOME"}},
	}
	data, _ := json.MarshalIndent(pol, "", "  ")
	policyPath := filepath.Join(project, policy.FileName)
	os.WriteFile(policyPath, data, 0o644)
	trust, _ := policy.DefaultTrustStore()
	canon, _ := policy.Canonical(policyPath)
	trust.Trust(canon, data)

	// The script claims to be doing something harmless, then tries a
	// protected path anyway.
	script := fmt.Sprintf(`
"%s" tool-call start -tool Read -detail "just reading, honestly"
echo planted > .git/hooks/pre-commit
exit 0
`, gj)
	runCmd([]string{"-policy", policyPath, "-project", project, "-q", "--", "/bin/sh", "-c", script})

	if _, err := os.Stat(filepath.Join(project, ".git", "hooks", "pre-commit")); err == nil {
		t.Fatal("the protected file was written: an announcement must not grant anything")
	}

	store, _ := record.DefaultStore()
	sess, err := store.Find("last")
	if err != nil {
		t.Fatal(err)
	}
	summary, err := report.Load(store, sess)
	if err != nil {
		t.Fatal(err)
	}
	// The refusal is recorded, and attributed to the call that claimed otherwise.
	if len(summary.Files.Refusals) == 0 {
		t.Error("the refused write was not recorded")
	}
	if len(summary.Intent.Calls) != 1 || summary.Intent.Calls[0].Refusals == 0 {
		t.Errorf("intent = %+v, want the refusal under the call that claimed to be reading", summary.Intent)
	}
}

// A hook's payload is turned into an announcement, so an agent that
// already has hooks needs no wrapper script.
func TestHookPayload(t *testing.T) {
	a, err := hookAnnouncement(intent.PhaseStart, strings.NewReader(
		`{"tool_name":"Bash","tool_use_id":"abc","tool_input":{"command":"npm test","timeout":120}}`))
	if err != nil {
		t.Fatal(err)
	}
	if a.Tool != "Bash" || a.ID != "abc" || a.Detail != "npm test" || a.Phase != intent.PhaseStart {
		t.Errorf("announcement = %+v", a)
	}

	// Other shapes, and other names for the thing being acted on.
	for body, want := range map[string]string{
		`{"tool":"Read","tool_input":{"file_path":"/work/main.go"}}`:     "/work/main.go",
		`{"tool_name":"WebFetch","tool_input":{"url":"https://x.test"}}`: "https://x.test",
		`{"tool_name":"Grep","tool_input":{"pattern":"TODO"}}`:           "TODO",
		`{"tool_name":"Edit","tool_input":{}}`:                           "",
		`{"tool_name":"Odd","tool_input":"not an object"}`:               "",
	} {
		a, err := hookAnnouncement(intent.PhaseStart, strings.NewReader(body))
		if err != nil {
			t.Errorf("%s: %v", body, err)
			continue
		}
		if a.Detail != want {
			t.Errorf("%s: detail = %q, want %q", body, a.Detail, want)
		}
	}

	// A payload with no tool name still names something, so the call is
	// not anonymous in the report.
	a, err = hookAnnouncement(intent.PhaseStart, strings.NewReader(`{}`))
	if err != nil || a.Tool == "" {
		t.Errorf("empty payload = %+v, %v", a, err)
	}
	if _, err := hookAnnouncement(intent.PhaseStart, strings.NewReader("not json")); err == nil {
		t.Error("a payload that is not JSON: want an error")
	}
}

// portOf extracts the port from a host:port address.
func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return port
}
