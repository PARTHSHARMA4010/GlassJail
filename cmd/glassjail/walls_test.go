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

func TestResolveSetupRefusesWritableTrustStore(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	store := &policy.TrustStore{Path: filepath.Join(home, ".config", "glassjail", "trusted.json")}
	pol, err := policy.Parse([]byte(`{"version":1,"filesystem":{"write":["~/.config"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = resolveSetup(pol, policy.Source{Path: "/p/.glassjail.json"}, t.TempDir(), store)
	if err == nil || !strings.Contains(err.Error(), "trusted policies") {
		t.Errorf("err = %v, want refusal to grant write access to the trust store", err)
	}
}

func TestResolveSetupScrubsEnvironment(t *testing.T) {
	t.Setenv("GLASSJAIL_TEST_TOKEN", "secret")
	t.Setenv("PATH", "/usr/bin")
	// Only the store's location matters here, and it must lie outside every
	// path the default policy makes writable (temp directories included).
	store := &policy.TrustStore{Path: "/nonexistent-glassjail-test/trusted.json"}
	s, err := resolveSetup(policy.Default(), policy.Source{}, t.TempDir(), store)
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
