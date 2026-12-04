//go:build linux

package seccomp

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kerneltest"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

const (
	childEnv       = "GLASSJAIL_SECCOMP_TEST_CHILD"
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
// over fd 3, waits for a byte on fd 4, then executes /bin/true.
func execChild() {
	runtime.LockOSThread()
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "child:", err)
		os.Exit(exitSetupError)
	}

	prog, err := Build(FilterSpec{
		Arch:      sys.AuditArch,
		RejectX32: sys.RejectX32,
		Notify:    []uint32{sys.SysExecve, sys.SysExecveat},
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

	err = syscall.Exec("/bin/true", []string{"true"}, nil)
	if err == syscall.EPERM {
		os.Exit(exitExecDenied)
	}
	fail(err)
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
	reportR, reportW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	startR, startW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), childEnv+"=exec")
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
	defer l.Close()

	served := make(chan error, 1)
	go func() {
		served <- l.Serve(func(n *Notification) Verdict {
			mem, err := l.OpenMemory(n)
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
			if err != nil || truncated || len(argv) != 1 || argv[0] != "true" {
				t.Errorf("exec argv = %q (truncated=%v, err=%v), want [true]", argv, truncated, err)
			}
			paths = append(paths, path)
			return Verdict{Allow: allow}
		})
	}()

	startW.Write([]byte{1})
	startW.Close()
	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); !ok {
			t.Fatal(err)
		} else {
			exitCode = ee.ExitCode()
		}
	}

	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after the child exited")
	}
	return paths, exitCode
}
