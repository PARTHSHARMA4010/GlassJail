package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/egress"
	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

// seedRefusedSession records a session that was refused several
// destinations, as `policy suggest` reads them.
func seedRefusedSession(t *testing.T, policyPath, digest string) *record.Session {
	t.Helper()
	store, err := record.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := store.Start(record.Session{
		Argv: []string{"claude", "-p", "say hi"}, Dir: "/work", Walls: true, Network: true,
		Policy: policyPath, PolicyDigest: digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	events := []any{
		egress.Event{Time: now, Kind: egress.KindNet, Conn: 1, Host: "api.anthropic.com", Port: 443,
			Decision: egress.DecisionDeny, Reason: "denied by rule: default"},
		egress.Event{Time: now, Kind: egress.KindNet, Conn: 2, Host: "api.anthropic.com", Port: 443,
			Decision: egress.DecisionDeny, Reason: "denied by rule: default"},
		egress.Event{Time: now, Kind: egress.KindNet, Conn: 3, Host: "telemetry.test", Port: 8443,
			Decision: egress.DecisionDeny, Reason: "denied by rule: default"},
		egress.Event{Time: now, Kind: egress.KindNet, Conn: 4, Host: "allowed.test", Port: 443,
			Decision: egress.DecisionAllow, Reason: "rule: allowed.test"},
		sandbox.ConnectEvent{Time: now, Kind: sandbox.KindConnect, Pid: 9, Host: "10.0.0.7", Port: 5432,
			Decision: sandbox.DecisionDeny, Reason: "the policy sends network traffic through GlassJail's proxy"},
	}
	for _, e := range events {
		if err := rec.Record(e); err != nil {
			t.Fatal(err)
		}
	}
	sess, err := rec.Finish(1)
	if err != nil {
		t.Fatal(err)
	}
	return &sess
}

// privateHome points GlassJail's state at a temporary home.
func privateHome(t *testing.T) string {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "gj")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	return home
}

func TestPolicySuggestListsRefusedDestinations(t *testing.T) {
	home := privateHome(t)
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(project, policy.FileName)
	content := policy.StrictJSON()
	if err := os.WriteFile(policyPath, content, 0o644); err != nil {
		t.Fatal(err)
	}
	seedRefusedSession(t, policyPath, policy.Digest(content))

	var out bytes.Buffer
	if code := policySuggest(&out, nil); code != 0 {
		t.Fatalf("exit = %d\n%s", code, out.String())
	}
	got := out.String()
	for _, want := range []string{
		"api.anthropic.com",
		"telemetry.test:8443", // a port other than 80 or 443 is kept
		"10.0.0.7:5432",       // a direct attempt is listed separately
		"opened directly",
		"network.connect: [5432]",
		"not a list of what it ought to reach",
		"-apply",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q\n---\n%s", want, got)
		}
	}
	if strings.Contains(got, "allowed.test") {
		t.Error("a destination that was allowed must not be suggested")
	}
}

func TestPolicySuggestApplies(t *testing.T) {
	home := privateHome(t)
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(project, policy.FileName)
	content := policy.StrictJSON()
	if err := os.WriteFile(policyPath, content, 0o644); err != nil {
		t.Fatal(err)
	}
	seedRefusedSession(t, policyPath, policy.Digest(content))

	var out bytes.Buffer
	if code := policySuggest(&out, []string{"-apply"}); code != 0 {
		t.Fatalf("exit = %d\n%s", code, out.String())
	}
	updated, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(updated)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"api.anthropic.com", "telemetry.test:8443"} {
		if !slices.Contains(p.Network.Proxy.Allow, want) {
			t.Errorf("allow list %q lacks %s", p.Network.Proxy.Allow, want)
		}
	}
	// The direct connection is not added: it would open a port on every host.
	for _, a := range p.Network.Proxy.Allow {
		if strings.HasPrefix(a, "10.0.0.7") {
			t.Errorf("a direct destination was added to the proxy rules: %s", a)
		}
	}
	// The updated file must be approved, so the next run can use it.
	store, err := policy.DefaultTrustStore()
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.Trusted(policyPath, updated); !ok {
		t.Error("the updated policy was not approved")
	}
}

func TestPolicySuggestWithNothingRefused(t *testing.T) {
	privateHome(t)
	store, err := record.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := store.Start(record.Session{Argv: []string{"true"}, Walls: true})
	if err != nil {
		t.Fatal(err)
	}
	rec.Finish(0)

	var out bytes.Buffer
	if code := policySuggest(&out, nil); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(out.String(), "nothing to add") {
		t.Errorf("output = %q", out.String())
	}
}

func TestPolicySuggestApplyNeedsAPolicyFile(t *testing.T) {
	privateHome(t)
	seedRefusedSession(t, "", "") // a session that used the built-in policy
	var out bytes.Buffer
	if code := policySuggest(&out, []string{"-apply"}); code == 0 {
		t.Errorf("exit = 0, want a failure explaining that there is no policy file\n%s", out.String())
	}
}
