package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

func TestFileWatcherDecides(t *testing.T) {
	r := &policy.Resolved{
		Write:   []string{"/work/app", "/tmp"},
		Protect: []string{"/work/app/.git/hooks", "/work/app/.envrc"},
	}
	w := newFileWatcher(r, "", func(any) {})
	if !w.watching() {
		t.Fatal("watching() = false with paths to protect")
	}
	tests := []struct {
		name, path string
		allow      bool
		reason     string
	}{
		{"inside the project", "/work/app/src/main.go", true, ""},
		{"a protected directory", "/work/app/.git/hooks/pre-commit", false, "protects /work/app/.git/hooks"},
		{"a protected file", "/work/app/.envrc", false, "protects /work/app/.envrc"},
		{"not writable at all", "/etc/passwd", false, "does not allow changing anything here"},
		{"a standard device", "/dev/null", true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if strings.HasPrefix(tt.path, "/dev/") && len(sandbox.StandardDevices()) == 0 {
				t.Skip("the device list is Linux-only")
			}
			v := w.verdict(sandbox.FileOp{Kind: sandbox.FileWrite, Resolved: tt.path})
			if v.Allow != tt.allow || !strings.Contains(v.Reason, tt.reason) {
				t.Errorf("verdict(%s) = %+v, want allow=%v mentioning %q", tt.path, v, tt.allow, tt.reason)
			}
		})
	}
}

// An unreadable operation, or one whose path could not be resolved, is
// refused: the watcher never allows what it cannot see.
func TestFileWatcherRefusesWhatItCannotRead(t *testing.T) {
	w := newFileWatcher(&policy.Resolved{Write: []string{"/"}, Protect: []string{"/x"}}, "", func(any) {})
	for _, op := range []sandbox.FileOp{
		{Kind: sandbox.FileWrite, Err: os.ErrInvalid, Resolved: "/anything"},
		{Kind: sandbox.FileWrite, Resolved: ""},
	} {
		if v := w.verdict(op); v.Allow {
			t.Errorf("verdict(%+v) allowed it", op)
		}
	}
}

// Writing to /dev/null or a terminal is not a change worth recording: a
// shell redirect would otherwise show up as a file the agent edited.
func TestFileWatcherSkipsDeviceWrites(t *testing.T) {
	if len(sandbox.StandardDevices()) == 0 {
		t.Skip("the device list is Linux-only")
	}
	var events int
	w := newFileWatcher(&policy.Resolved{Write: []string{"/work"}, Protect: []string{"/work/.git"}},
		"", func(any) { events++ })
	w.decide(sandbox.FileOp{Kind: sandbox.FileWrite, Resolved: "/dev/null"})
	if events != 0 {
		t.Errorf("recorded %d events for a write to /dev/null", events)
	}
	w.decide(sandbox.FileOp{Kind: sandbox.FileWrite, Resolved: "/work/out.txt"})
	if events != 1 {
		t.Errorf("recorded %d events for a write to the project, want 1", events)
	}
}

// Allowed changes stop being recorded past the limit, with one event saying
// so; refusals are always recorded.
func TestFileWatcherRecordingLimit(t *testing.T) {
	var allowed, denied int
	w := newFileWatcher(&policy.Resolved{Write: []string{"/work"}, Protect: []string{"/work/.git"}}, "", func(e any) {
		if ev, ok := e.(sandbox.FileEvent); ok && ev.Decision == sandbox.DecisionAllow {
			allowed++
		} else {
			denied++
		}
	})
	for i := 0; i < maxRecordedWrites+10; i++ {
		w.decide(sandbox.FileOp{Kind: sandbox.FileWrite, Resolved: "/work/out.txt"})
	}
	if allowed != maxRecordedWrites+1 { // the limit, plus the one that says so
		t.Errorf("recorded %d allowed changes, want %d", allowed, maxRecordedWrites+1)
	}
	for i := 0; i < 3; i++ {
		w.decide(sandbox.FileOp{Kind: sandbox.FileWrite, Resolved: "/work/.git/config"})
	}
	if denied != 3 {
		t.Errorf("recorded %d refusals, want 3", denied)
	}
}

// Reaching a project through a symbolic link is ordinary: a home directory
// on another disk, a checkout under /home that is really elsewhere. The
// kernel resolves the path an operation names before GlassJail sees it, so
// a policy whose paths were only expanded, never resolved, refused every
// change in the project and blamed the policy for it.
func TestSetupCanonicalizesPathsThroughSymlinks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	real := filepath.Join(home, "disk", "proj")
	if err := os.MkdirAll(filepath.Join(real, ".git", "hooks"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "proj")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	// The guarded directories have to lie outside everything the default
	// policy makes writable, temp directories included.
	s, err := resolveSetup(policy.Default(), policy.Source{}, link, testGuarded("/nonexistent-glassjail-home"))
	if err != nil {
		t.Fatal(err)
	}
	w := newFileWatcher(s.resolved, "", func(any) {})
	realPath := func(parts ...string) string {
		return filepath.Join(append([]string{policy.Canonicalize(real)}, parts...)...)
	}
	if v := w.verdict(sandbox.FileOp{Kind: sandbox.FileWrite, Resolved: realPath("src", "main.go")}); !v.Allow {
		t.Errorf("writing inside the project was refused: %s", v.Reason)
	}
	if v := w.verdict(sandbox.FileOp{Kind: sandbox.FileWrite, Resolved: realPath(".git", "hooks", "pre-commit")}); v.Allow {
		t.Error("writing a protected path through a symbolic link was allowed")
	}
}

// A tool call announcing itself writes a socket in the directory the
// session granted for that, and GlassJail's own machinery is not activity
// by the agent: it must be allowed whatever the policy says about the
// directory it happens to live in, and must not appear as a file change.
func TestFileWatcherIgnoresItsOwnAnnouncementChannel(t *testing.T) {
	announce := filepath.Join(t.TempDir(), "glassjail-20261205-000000-abcd")
	var events int
	w := newFileWatcher(&policy.Resolved{Write: []string{"/work"}, Protect: []string{"/work/.git"}},
		announce, func(any) { events++ })

	// The kernel reports resolved paths, and so does the watcher's own copy.
	op := sandbox.FileOp{Kind: sandbox.FileWrite, Resolved: policy.Canonicalize(announce) + "/r1234.beef"}
	if v := w.decide(op); !v.Allow {
		t.Errorf("writing the announcement channel was refused: %s", v.Reason)
	}
	if events != 0 {
		t.Errorf("recorded %d events for GlassJail's own channel", events)
	}
	// Anything outside it is judged as usual.
	if v := w.decide(sandbox.FileOp{Kind: sandbox.FileWrite, Resolved: "/work/.git/config"}); v.Allow {
		t.Error("a protected path was allowed")
	}
	if events != 1 {
		t.Errorf("recorded %d events, want the refusal", events)
	}
}
