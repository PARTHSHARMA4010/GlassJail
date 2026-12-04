package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

func TestToWallsMergesAccessPerPath(t *testing.T) {
	r := &policy.Resolved{
		Read:    []string{"/etc", "/work"},
		Write:   []string{"/work", "/tmp"},
		Execute: []string{"/usr", "/tmp"},
		Network: &policy.Network{Connect: []uint16{443}, Bind: []uint16{0}},
	}
	w := toWalls(r)
	want := []sandbox.PathRule{
		{Path: "/etc", Access: sandbox.AccessRead},
		{Path: "/work", Access: sandbox.AccessRead | sandbox.AccessWrite},
		{Path: "/tmp", Access: sandbox.AccessWrite | sandbox.AccessExecute},
		{Path: "/usr", Access: sandbox.AccessExecute},
	}
	if !slices.Equal(w.Paths, want) {
		t.Errorf("Paths = %+v\nwant    %+v", w.Paths, want)
	}
	if !w.RestrictNetwork || !slices.Equal(w.Connect, []uint16{443}) || !slices.Equal(w.Bind, []uint16{0}) {
		t.Errorf("network = %v %v %v", w.RestrictNetwork, w.Connect, w.Bind)
	}
	if toWalls(&policy.Resolved{}).RestrictNetwork {
		t.Error("no network section must leave the network unrestricted")
	}
}

// testGuarded places GlassJail's state under home. Only the locations
// matter; nothing is created.
func testGuarded(home string) guarded {
	return guarded{
		trustDir:    filepath.Join(home, ".config", "glassjail"),
		sessionsDir: filepath.Join(home, ".local", "state", "glassjail", "sessions"),
	}
}

func setupWith(t *testing.T, policyJSON string) (*setup, error) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	pol, err := policy.Parse([]byte(policyJSON))
	if err != nil {
		t.Fatal(err)
	}
	return resolveSetup(pol, policy.Source{Path: "/p/.glassjail.json"}, t.TempDir(), testGuarded(home))
}

func TestResolveSetupProtectsGlassJailState(t *testing.T) {
	tests := []struct {
		name, policy, wantErr string
	}{
		{"trust store writable", `{"version":1,"filesystem":{"write":["~/.config"]}}`, "trusted policies"},
		{"recordings writable", `{"version":1,"filesystem":{"write":["~/.local"]}}`, "session recordings"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := setupWith(t, tt.policy); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want a refusal mentioning %q", err, tt.wantErr)
			}
		})
	}

	s, err := setupWith(t, `{"version":1,"filesystem":{"read":["~"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.warnings) != 1 || !strings.Contains(s.warnings[0], "session recordings") {
		t.Errorf("warnings = %q, want one about readable recordings", s.warnings)
	}
}

func TestResolveSetupScrubsEnvironment(t *testing.T) {
	t.Setenv("GLASSJAIL_TEST_TOKEN", "secret")
	t.Setenv("PATH", "/usr/bin")
	// The guarded directories must lie outside every path the default policy
	// makes writable, temp directories included.
	g := testGuarded("/nonexistent-glassjail-home")
	s, err := resolveSetup(policy.Default(), policy.Source{}, t.TempDir(), g)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.env, "PATH=/usr/bin") || !slices.Contains(s.env, "GLASSJAIL=1") {
		t.Errorf("env %q lacks PATH or GLASSJAIL", s.env)
	}
	for _, kv := range s.env {
		if strings.HasPrefix(kv, "GLASSJAIL_TEST_TOKEN=") {
			t.Errorf("secret leaked into the environment: %s", kv)
		}
	}
}
