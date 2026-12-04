//go:build linux

package sandbox

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kerneltest"
)

func TestMain(m *testing.M) {
	MaybeLaunch()
	if spec := os.Getenv(helperEnv); spec != "" {
		os.Exit(runHelper(spec)) // this process is a sandboxed test helper
	}
	os.Exit(m.Run())
}

type runResult struct {
	code   int
	events []Event
	stdout string
	stderr string
}

func run(t *testing.T, argv ...string) runResult {
	t.Helper()
	return runWith(t, Options{Argv: argv})
}

func runWith(t *testing.T, opts Options) runResult {
	t.Helper()
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")

	var (
		mu             sync.Mutex
		events         []Event
		stdout, stderr bytes.Buffer
	)
	opts.Stdin = strings.NewReader("")
	opts.Stdout, opts.Stderr = &stdout, &stderr
	opts.OnEvent = func(e Event) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, e)
	}
	code, err := Run(opts)
	if err != nil {
		t.Fatalf("Run(%q): %v\nstderr: %s", opts.Argv, err, stderr.String())
	}
	return runResult{code, events, stdout.String(), stderr.String()}
}

// found returns the executed (non-missing) events whose resolved path has the given base name.
func found(events []Event, base string) []Event {
	var out []Event
	for _, e := range events {
		if !e.Missing && filepath.Base(e.Resolved) == base {
			out = append(out, e)
		}
	}
	return out
}

func TestRunReportsExecs(t *testing.T) {
	r := run(t, "/bin/sh", "-c", "/bin/echo hi; ls / >/dev/null")
	if r.code != 0 {
		t.Fatalf("exit code = %d, want 0\nstderr: %s", r.code, r.stderr)
	}
	if r.stdout != "hi\n" {
		t.Errorf("stdout = %q, want %q", r.stdout, "hi\n")
	}
	if len(r.events) == 0 {
		t.Fatal("no events")
	}

	first := r.events[0]
	if first.Resolved != "/bin/sh" || !slices.Equal(first.Argv, []string{"/bin/sh", "-c", "/bin/echo hi; ls / >/dev/null"}) {
		t.Errorf("first event = %+v, want the launch of /bin/sh with its argv", first)
	}

	echo := found(r.events, "echo")
	if len(echo) != 1 || !slices.Equal(echo[0].Argv, []string{"/bin/echo", "hi"}) {
		t.Errorf("echo events = %+v, want one exec with argv [/bin/echo hi]", echo)
	}
	if ls := found(r.events, "ls"); len(ls) != 1 || ls[0].Argv[0] != "ls" {
		t.Errorf("ls events = %+v, want one exec found through PATH", ls)
	}

	for _, e := range r.events {
		if e.Kind != KindExec || e.Pid <= 0 || e.PPid <= 0 || e.Cwd == "" || e.Err != "" {
			t.Errorf("incomplete event: %+v", e)
		}
	}
}

func TestRunResolvesRelativePaths(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "hello.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := run(t, "/bin/sh", "-c", "cd "+dir+" && ./hello.sh")
	if r.code != 0 {
		t.Fatalf("exit code = %d\nstderr: %s", r.code, r.stderr)
	}
	got := found(r.events, "hello.sh")
	if len(got) != 1 || got[0].Path != "./hello.sh" || got[0].Resolved != script || got[0].Cwd != dir {
		t.Errorf("script events = %+v, want path ./hello.sh resolved to %s", got, script)
	}
}

func TestRunExitStatus(t *testing.T) {
	notExecutable := filepath.Join(t.TempDir(), "data.txt")
	if err := os.WriteFile(notExecutable, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		argv       []string
		want       int
		wantEvents bool
	}{
		{"success", []string{"true"}, 0, true},
		{"exit code", []string{"sh", "-c", "exit 7"}, 7, true},
		{"killed by signal", []string{"sh", "-c", "kill -TERM $$"}, 128 + 15, true},
		{"not found", []string{"glassjail-test-no-such-command"}, ExitNotFound, false},
		{"not executable", []string{notExecutable}, ExitNotExecutable, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := run(t, tt.argv...)
			if r.code != tt.want {
				t.Errorf("exit code = %d, want %d\nstderr: %s", r.code, tt.want, r.stderr)
			}
			if got := len(r.events) > 0; got != tt.wantEvents {
				t.Errorf("events = %+v, want events: %v", r.events, tt.wantEvents)
			}
		})
	}
}
