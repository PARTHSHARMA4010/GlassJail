//go:build linux

package seccomp

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kerneltest"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

const (
	childEnv       = "GLASSJAIL_SECCOMP_TEST_CHILD"
	childArgvEnv   = "GLASSJAIL_SECCOMP_TEST_ARGV"
	exitExecDenied = 42
	exitSetupError = 3
)

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "exec" {
		execChild()
		return
	}
	os.Exit(m.Run())
}

// execChild installs the filter, hands the listener number to the parent
// over fd 3, waits for a byte on fd 4, then executes the command in
// childArgvEnv (default /bin/true). Programs it starts inherit the filter,
// so one listener covers them all.
func execChild() {
	runtime.LockOSThread()
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "child:", err)
		os.Exit(exitSetupError)
	}

	prog, err := Build(FilterSpec{
		Arch:      sys.AuditArch,
		RejectX32: sys.RejectX32,
		Notify:    []Trap{{Nr: sys.SysExecve}, {Nr: sys.SysExecveat}},
	})
	if err != nil {
		fail(err)
	}
	fd, err := Install(prog)
	if err != nil {
		fail(err)
	}

	report, start := os.NewFile(3, "report"), os.NewFile(4, "start")
	if _, err := fmt.Fprintf(report, "%d\n", fd); err != nil {
		fail(err)
	}
	report.Close()
	if _, err := start.Read(make([]byte, 1)); err != nil {
		fail(err)
	}

	argv := []string{"/bin/true"}
	if spec := os.Getenv(childArgvEnv); spec != "" {
		argv = strings.Split(spec, "\x1f")
	}
	err = syscall.Exec(argv[0], argv, os.Environ())
	if err == syscall.EPERM {
		os.Exit(exitExecDenied)
	}
	fail(err)
}

// child is a started test child whose filter the parent now owns.
type child struct {
	cmd      *exec.Cmd
	listener *Listener
	start    *os.File
}

// startChild launches the helper, takes over its listener, and returns
// before releasing it, so the caller can begin serving first.
func startChild(t *testing.T, argv ...string) *child {
	t.Helper()
	reportR, reportW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	startR, startW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), childEnv+"=exec", "GORACE=atexit_sleep_ms=0")
	if len(argv) > 0 {
		cmd.Env = append(cmd.Env, childArgvEnv+"="+strings.Join(argv, "\x1f"))
	}
	cmd.ExtraFiles = []*os.File{reportW, startR}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reportW.Close()
	startR.Close()

	line, err := bufio.NewReader(reportR).ReadString('\n')
	if err != nil {
		cmd.Wait()
		t.Fatalf("read listener fd from child: %v", err)
	}
	childFD, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	fd, err := sys.GetFD(cmd.Process.Pid, childFD)
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(fd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return &child{cmd: cmd, listener: l, start: startW}
}

// release lets the child proceed to its exec.
func (c *child) release(t *testing.T) {
	t.Helper()
	if _, err := c.start.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	c.start.Close()
}

// wait returns the child's exit status.
func (c *child) wait(t *testing.T) int {
	t.Helper()
	if err := c.cmd.Wait(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		return ee.ExitCode()
	}
	return 0
}

// execPath reads the program path from a paused exec call.
func execPath(t *testing.T, l *Listener, n *Notification) string {
	t.Helper()
	mem, err := l.OpenMemory(n)
	if err != nil {
		return ""
	}
	defer mem.Close()
	path, err := mem.ReadString(n.Data.Args[0], 4096)
	if err != nil {
		return ""
	}
	return path
}

// A decision can wait on a person, so one slow decision must not hold up
// the rest of the sandbox.
func TestSlowDecisionDoesNotBlockOthers(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")

	trueBin, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	slowPath := filepath.Join(dir, "slow")
	if err := os.WriteFile(slowPath, trueBin, 0o755); err != nil {
		t.Fatal(err)
	}

	// The shell starts the slow program and three quick ones at once.
	script := slowPath + " & /bin/true & /bin/true & /bin/true & wait"
	c := startChild(t, "/bin/sh", "-c", script)

	var mu sync.Mutex
	var answered []string
	held := make(chan struct{})
	served := make(chan error, 1)
	go func() {
		served <- c.listener.Serve(func(n *Notification) Verdict {
			path := execPath(t, c.listener, n)
			if path == slowPath {
				<-held // stand in for a person taking their time
			}
			mu.Lock()
			answered = append(answered, filepath.Base(path))
			mu.Unlock()
			return Verdict{Allow: true}
		})
	}()
	c.release(t)

	// The quick calls must be answered while the slow one is still waiting.
	deadline := time.Now().Add(15 * time.Second)
	for {
		mu.Lock()
		quick := 0
		for _, name := range answered {
			if name == "true" {
				quick++
			}
		}
		mu.Unlock()
		if quick >= 3 {
			break
		}
		if time.Now().After(deadline) {
			mu.Lock()
			t.Fatalf("only %v were answered; the quick calls are stuck behind the slow one", answered)
			mu.Unlock()
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(held)

	if code := c.wait(t); code != 0 {
		t.Errorf("child exited with %d", code)
	}
	c.listener.Stop()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if last := answered[len(answered)-1]; last != "slow" {
		t.Errorf("answers = %v, want the slow one last", answered)
	}
}

func TestNotifyExec(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	for _, allow := range []bool{true, false} {
		t.Run(fmt.Sprintf("allow=%v", allow), func(t *testing.T) {
			paths, exitCode := runExecChild(t, allow)
			if len(paths) != 1 || paths[0] != "/bin/true" {
				t.Errorf("intercepted exec paths = %q, want [/bin/true]", paths)
			}
			want := 0
			if !allow {
				want = exitExecDenied
			}
			if exitCode != want {
				t.Errorf("child exit code = %d, want %d", exitCode, want)
			}
		})
	}
}

func runExecChild(t *testing.T, allow bool) (paths []string, exitCode int) {
	t.Helper()
	c := startChild(t)
	var mu sync.Mutex
	served := make(chan error, 1)
	go func() {
		served <- c.listener.Serve(func(n *Notification) Verdict {
			mem, err := c.listener.OpenMemory(n)
			if err != nil {
				t.Errorf("open target memory: %v", err)
				return Verdict{Allow: allow}
			}
			defer mem.Close()
			path, err := mem.ReadString(n.Data.Args[0], 4096)
			if err != nil {
				t.Errorf("read exec path: %v", err)
			}
			argv, truncated, err := mem.ReadStrings(n.Data.Args[1], 16, 4096)
			if err != nil || truncated || len(argv) != 1 || argv[0] != "/bin/true" {
				t.Errorf("exec argv = %q (truncated=%v, err=%v), want [/bin/true]", argv, truncated, err)
			}
			mu.Lock()
			paths = append(paths, path)
			mu.Unlock()
			return Verdict{Allow: allow}
		})
	}()

	c.release(t)
	exitCode = c.wait(t)
	c.listener.Stop()

	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after the child exited")
	}
	mu.Lock()
	defer mu.Unlock()
	return paths, exitCode
}
