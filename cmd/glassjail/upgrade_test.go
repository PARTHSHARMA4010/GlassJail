package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
)

// writePolicy puts content at the project's policy file and approves it.
func writePolicy(t *testing.T, home, content string) string {
	t.Helper()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(project, policy.FileName)
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPolicyUpgradeAddsWhatLaterVersionsAdded(t *testing.T) {
	home := privateHome(t)
	// A policy as an earlier version wrote it: no resolver paths, nothing
	// protected.
	path := writePolicy(t, home, `{
  "version": 1,
  "filesystem": {
    "read": ["/etc"],
    "write": ["."],
    "execute": ["/usr", "/bin"]
  },
  "env": { "pass": ["PATH"] }
}
`)

	var out bytes.Buffer
	if code := policyUpgrade(&out, []string{path}); code != 0 {
		t.Fatalf("exit = %d\n%s", code, out.String())
	}
	listing := out.String()
	for _, want := range []string{
		"/run/systemd/resolve", // the fix for name lookups inside the walls
		".git/hooks",           // files that run later
		"protect",
		"Nothing is removed",
		"-apply",
	} {
		if !strings.Contains(listing, want) {
			t.Errorf("listing lacks %q\n---\n%s", want, listing)
		}
	}

	out.Reset()
	if code := policyUpgrade(&out, []string{"-apply", path}); code != 0 {
		t.Fatalf("apply exit = %d\n%s", code, out.String())
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(updated)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.Filesystem.Read, "/run/systemd/resolve") {
		t.Errorf("read list = %q", p.Filesystem.Read)
	}
	if !slices.Contains(p.Filesystem.Protect, ".git/hooks") {
		t.Errorf("protect list = %q", p.Filesystem.Protect)
	}
	// What was already there is kept, and nothing is dropped.
	if !slices.Contains(p.Filesystem.Read, "/etc") || !slices.Contains(p.Filesystem.Write, ".") {
		t.Errorf("the original entries were lost: %+v", p.Filesystem)
	}
	if len(p.Env.Pass) != 1 || p.Env.Pass[0] != "PATH" {
		t.Errorf("the rest of the policy changed: %+v", p.Env)
	}
	// The file keeps its permissions and ends up approved.
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, %v; want 640", info.Mode().Perm(), err)
	}
	store, err := policy.DefaultTrustStore()
	if err != nil {
		t.Fatal(err)
	}
	// Approval is recorded under the canonical path, which is what a run looks up.
	canon, err := policy.Canonical(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.Trusted(canon, updated); !ok {
		t.Error("the upgraded policy was not approved")
	}

	// Running it again has nothing left to do.
	out.Reset()
	if code := policyUpgrade(&out, []string{path}); code != 0 {
		t.Fatalf("second run exit = %d", code)
	}
	if !strings.Contains(out.String(), "already has everything") {
		t.Errorf("second run said: %q", out.String())
	}
}

func TestPolicyUpgradeRejectsUnparsableFiles(t *testing.T) {
	home := privateHome(t)
	path := writePolicy(t, home, `{"version": 1, "nonsense":`)
	var out bytes.Buffer
	if code := policyUpgrade(&out, []string{path}); code == 0 {
		t.Error("exit = 0 for a file that does not parse")
	}
}
