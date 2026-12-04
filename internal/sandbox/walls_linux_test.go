//go:build linux

package sandbox

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kerneltest"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// The test binary doubles as a sandboxed helper: with helperEnv set to
// "op:arg" it performs one operation and exits with a helper status.
const (
	helperEnv     = "GLASSJAIL_TEST_HELPER"
	helperOK      = 0
	helperDenied  = 13 // EACCES or EPERM
	helperFailure = 1
)

func runHelper(spec string) int {
	op, arg, _ := strings.Cut(spec, ":")
	var err error
	switch op {
	case "read":
		_, err = os.ReadFile(arg)
	case "write":
		err = os.WriteFile(arg, []byte("x"), 0o600)
	case "connect":
		var c net.Conn
		if c, err = net.DialTimeout("tcp", arg, 5*time.Second); err == nil {
			c.Close()
		}
	case "signal":
		pid, _ := strconv.Atoi(arg)
		err = syscall.Kill(pid, 0) // permission check only; delivers nothing
	case "env":
		for _, kv := range os.Environ() {
			fmt.Println(kv)
		}
	case "execveat":
		err = execveat(arg)
	default:
		err = fmt.Errorf("unknown helper op %q", op)
	}
	switch {
	case err == nil:
		return helperOK
	case errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM):
		return helperDenied
	default:
		fmt.Fprintln(os.Stderr, "helper:", err)
		return helperFailure
	}
}

// execveat runs path with execveat(AT_FDCWD, path, ...); it returns only on failure.
func execveat(path string) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	argv, err := syscall.SlicePtrFromStrings([]string{path})
	if err != nil {
		return err
	}
	envv, err := syscall.SlicePtrFromStrings(os.Environ())
	if err != nil {
		return err
	}
	dirfd := atFDCWD
	_, _, errno := syscall.Syscall6(sys.SysExecveat, uintptr(dirfd),
		uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&argv[0])), uintptr(unsafe.Pointer(&envv[0])), 0, 0)
	return errno
}

// testWalls lets the test binary and system libraries run, plus extra.
func testWalls(t *testing.T, extra ...PathRule) *Walls {
	t.Helper()
	kerneltest.Require(t, kernel.Probe().LandlockABI >= 1, "Landlock")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return &Walls{Paths: append([]PathRule{
		{"/usr", AccessExecute}, {"/bin", AccessExecute}, {"/lib", AccessExecute}, {"/lib64", AccessExecute},
		{"/etc", AccessRead}, {"/proc", AccessRead}, {"/sys", AccessRead},
		{filepath.Dir(exe), AccessExecute},
	}, extra...)}
}

func helper(t *testing.T, walls *Walls, spec string) runResult {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The race detector otherwise sleeps a second before every exit.
	env := []string{helperEnv + "=" + spec, "GORACE=atexit_sleep_ms=0"}
	return runWith(t, Options{Argv: []string{exe}, Env: env, Walls: walls})
}

func writeFile(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func TestWallsFilesystem(t *testing.T) {
	readable, writable, hidden := t.TempDir(), t.TempDir(), t.TempDir()
	for _, dir := range []string{readable, writable, hidden} {
		writeFile(t, filepath.Join(dir, "file.txt"), "data", 0o644)
	}
	walls := testWalls(t, PathRule{readable, AccessRead}, PathRule{writable, AccessWrite})

	tests := []struct {
		name, spec string
		want       int
	}{
		{"read granted", "read:" + readable + "/file.txt", helperOK},
		{"read outside the walls", "read:" + hidden + "/file.txt", helperDenied},
		{"write granted", "write:" + writable + "/new.txt", helperOK},
		{"write to a read-only path", "write:" + readable + "/new.txt", helperDenied},
		{"write outside the walls", "write:" + hidden + "/new.txt", helperDenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if r := helper(t, walls, tt.spec); r.code != tt.want {
				t.Errorf("exit = %d, want %d\nstderr: %s", r.code, tt.want, r.stderr)
			}
		})
	}
	for _, dir := range []string{readable, hidden} {
		if _, err := os.Stat(filepath.Join(dir, "new.txt")); err == nil {
			t.Errorf("a denied write created %s/new.txt", dir)
		}
	}
}

func TestWallsExecute(t *testing.T) {
	trueBin, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	runnable, notRunnable := t.TempDir(), t.TempDir()
	for _, dir := range []string{runnable, notRunnable} {
		writeFile(t, filepath.Join(dir, "true"), string(trueBin), 0o755)
	}
	walls := testWalls(t, PathRule{runnable, AccessExecute}, PathRule{notRunnable, AccessRead})

	if r := runWith(t, Options{Argv: []string{runnable + "/true"}, Walls: walls}); r.code != 0 {
		t.Errorf("program in an execute path: exit = %d\nstderr: %s", r.code, r.stderr)
	}
	r := runWith(t, Options{Argv: []string{notRunnable + "/true"}, Walls: walls})
	if r.code != ExitNotExecutable || !strings.Contains(r.stderr, "permission denied") {
		t.Errorf("program in a read-only path: exit = %d, stderr = %q; want %d and a permission error", r.code, r.stderr, ExitNotExecutable)
	}
}

func TestWallsNetwork(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().LandlockABI >= 4, "Landlock ABI 4 (TCP rules)")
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
	addr := ln.Addr().(*net.TCPAddr)

	unrestricted := testWalls(t)
	denyAll := testWalls(t)
	denyAll.RestrictNetwork = true
	allowPort := testWalls(t)
	allowPort.RestrictNetwork, allowPort.Connect = true, []uint16{uint16(addr.Port)}

	tests := []struct {
		name  string
		walls *Walls
		want  int
	}{
		{"network unrestricted", unrestricted, helperOK},
		{"port not allowed", denyAll, helperDenied},
		{"port allowed", allowPort, helperOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if r := helper(t, tt.walls, "connect:"+addr.String()); r.code != tt.want {
				t.Errorf("exit = %d, want %d\nstderr: %s", r.code, tt.want, r.stderr)
			}
		})
	}
}

func TestWallsBlockSignalsOutside(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().LandlockABI >= 6, "Landlock ABI 6 (scoping)")
	spec := fmt.Sprintf("signal:%d", os.Getpid())
	if r := helper(t, nil, spec); r.code != helperOK {
		t.Fatalf("without walls: exit = %d, want %d (same user may signal)\nstderr: %s", r.code, helperOK, r.stderr)
	}
	if r := helper(t, testWalls(t), spec); r.code != helperDenied {
		t.Errorf("with walls: exit = %d, want %d\nstderr: %s", r.code, helperDenied, r.stderr)
	}
}

func TestCommandGetsExactlyThePlanEnvironment(t *testing.T) {
	t.Setenv("GLASSJAIL_TEST_SECRET", "must-not-leak")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := []string{helperEnv + "=env", "ONLY_THIS=1"}
	r := runWith(t, Options{Argv: []string{exe}, Env: env})
	if got := strings.Fields(r.stdout); !slices.Equal(got, env) {
		t.Errorf("environment = %q, want %q", got, env)
	}
}

func TestOnlyStandardDescriptorsReachTheCommand(t *testing.T) {
	// The shell lists its own open descriptors.
	r := run(t, "/bin/sh", "-c", "ls /proc/$$/fd")
	if got := strings.Fields(r.stdout); !slices.Equal(got, []string{"0", "1", "2"}) {
		t.Errorf("descriptors = %q, want [0 1 2]", got)
	}
}

func TestLeftoverProcessesAreEnded(t *testing.T) {
	const marker = "297.5" // unusual sleep duration to find the process
	start := time.Now()
	r := run(t, "/bin/sh", "-c", "sleep "+marker+" & exit 0")
	if r.code != 0 {
		t.Fatalf("exit = %d\nstderr: %s", r.code, r.stderr)
	}
	if elapsed := time.Since(start); elapsed > leftoverGrace+5*time.Second {
		t.Errorf("Run took %v; leftovers should end within the grace period", elapsed)
	}
	procs, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range procs {
		if b, err := os.ReadFile(p); err == nil && bytes.Equal(b, []byte("sleep\x00"+marker+"\x00")) {
			t.Errorf("leftover process still running: %s", p)
		}
	}
}

func TestReportsExecveat(t *testing.T) {
	r := helper(t, nil, "execveat:/bin/true")
	if r.code != 0 {
		t.Fatalf("exit = %d\nstderr: %s", r.code, r.stderr)
	}
	for _, e := range r.events {
		if e.Path == "/bin/true" && e.Resolved == "/bin/true" && slices.Equal(e.Argv, []string{"/bin/true"}) {
			return
		}
	}
	t.Errorf("no execveat event for /bin/true in %+v", r.events)
}
