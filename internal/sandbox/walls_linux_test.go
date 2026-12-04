//go:build linux

package sandbox

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	case "unix":
		var c net.Conn
		if c, err = net.DialTimeout("unix", arg, 5*time.Second); err == nil {
			c.Close()
		}
	case "sendto", "sendmsg", "sendmmsg", "sendconnected":
		err = sendDatagram(op, arg)
	case "iouring":
		// Report the error the kernel gives, so the test can tell a
		// refusal from whatever this kernel would normally answer.
		_, _, errno := syscall.Syscall(uintptr(sys.SysIoUringSetup), 1, 0, 0)
		return int(errno)
	case "openat2":
		return int(openat2Errno(arg))
	case "raceconnect":
		return raceConnect(arg)
	case "raceopen":
		return raceOpen(arg)
	case "racerename":
		return raceRename(arg)
	case "racesend":
		return raceSend(arg)
	case "threadconnect":
		return threadConnect(arg)
	case "delete":
		err = os.Remove(arg)
	case "rename":
		from, to, _ := strings.Cut(arg, "\x1f")
		err = os.Rename(from, to)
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

// sendDatagram sends one datagram to addr by the named route, so each way
// of carrying a destination can be exercised.
func sendDatagram(how, addr string) error {
	dest, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	sa := &syscall.SockaddrInet4{Port: dest.Port}
	copy(sa.Addr[:], dest.IP.To4())

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	payload := []byte("hello")

	switch how {
	case "sendto":
		return syscall.Sendto(fd, payload, 0, sa)
	case "sendmsg":
		return syscall.Sendmsg(fd, payload, nil, sa, 0)
	case "sendmmsg":
		// Go has no wrapper, so the call is made directly with one message.
		rawAddr, addrLen, err := sockaddrBytes(sa)
		if err != nil {
			return err
		}
		iov := syscall.Iovec{Base: &payload[0], Len: uint64(len(payload))}
		type mmsghdr struct {
			Hdr syscall.Msghdr
			Len uint32
		}
		var m mmsghdr
		m.Hdr.Name = &rawAddr[0]
		m.Hdr.Namelen = addrLen
		m.Hdr.Iov = &iov
		m.Hdr.Iovlen = 1
		_, _, errno := syscall.Syscall6(uintptr(sys.SysSendmmsg), uintptr(fd),
			uintptr(unsafe.Pointer(&m)), 1, 0, 0, 0)
		if errno != 0 {
			return errno
		}
		return nil
	default: // sendconnected: no destination travels with the message
		if err := syscall.Connect(fd, sa); err != nil {
			return err
		}
		_, err := syscall.Write(fd, payload)
		return err
	}
}

// sockaddrBytes renders an address the way the kernel expects it.
func sockaddrBytes(sa *syscall.SockaddrInet4) ([]byte, uint32, error) {
	raw := make([]byte, sizeInet)
	binary.LittleEndian.PutUint16(raw[0:], afInet)
	binary.BigEndian.PutUint16(raw[2:], uint16(sa.Port))
	copy(raw[4:8], sa.Addr[:])
	return raw, sizeInet, nil
}

// echoServer starts a loopback server that accepts and closes, and returns
// its port.
func echoServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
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

// Connections a process opens itself are reported, and a refusal takes
// effect: the call never runs.
func TestWatchesDirectConnections(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	port := echoServer(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	target := fmt.Sprintf("127.0.0.1:%d", port)

	for _, allow := range []bool{true, false} {
		t.Run(fmt.Sprintf("allow=%v", allow), func(t *testing.T) {
			var mu sync.Mutex
			var seen []ConnectAttempt
			opts := Options{
				Argv: []string{exe},
				Env:  []string{helperEnv + "=connect:" + target, "GORACE=atexit_sleep_ms=0"},
				OnConnect: func(a ConnectAttempt) ConnectVerdict {
					mu.Lock()
					seen = append(seen, a)
					mu.Unlock()
					return ConnectVerdict{Allow: allow, Errno: syscall.EACCES}
				},
			}
			r := runWith(t, opts)
			want := helperOK
			if !allow {
				want = helperDenied
			}
			if r.code != want {
				t.Errorf("exit = %d, want %d\nstderr: %s", r.code, want, r.stderr)
			}

			mu.Lock()
			defer mu.Unlock()
			var found bool
			for _, a := range seen {
				if a.Addr.String() == target {
					found = true
					if !a.Known || a.Err != nil || a.Pid <= 0 {
						t.Errorf("attempt = %+v, want a known destination", a)
					}
				}
			}
			if !found {
				t.Errorf("the connection to %s was not reported; saw %+v", target, seen)
			}
		})
	}
}

// A local socket is reported with its path, so a connection to something
// like a container daemon is visible.
func TestWatchesLocalSockets(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	dir, err := os.MkdirTemp("/tmp", "gj")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "probe.sock")
	ln, err := net.Listen("unix", sock)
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

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var paths []string
	runWith(t, Options{
		Argv: []string{exe},
		Env:  []string{helperEnv + "=unix:" + sock, "GORACE=atexit_sleep_ms=0"},
		OnConnect: func(a ConnectAttempt) ConnectVerdict {
			mu.Lock()
			if a.UnixPath != "" {
				paths = append(paths, a.UnixPath)
			}
			mu.Unlock()
			return ConnectVerdict{Allow: true}
		},
	})
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(paths, sock) {
		t.Errorf("local socket paths = %q, want %s", paths, sock)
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
