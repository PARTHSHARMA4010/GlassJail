//go:build linux

package sandbox

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kerneltest"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// The test these races are about: a decision made by reading another
// process's memory is worth nothing if the kernel reads that memory again
// afterwards. One thread asks to connect to a destination the policy
// allows; another rewrites the destination in a tight loop. If the kernel
// ran the call, it would sometimes run the rewritten one.
//
// The supervisor carries the connection out itself instead, on the
// process's own socket, to the address it checked — so the refused port
// must never see a connection, however often the race is lost.
func TestConnectCannotBeRacedPastTheDecision(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	allowed, allowedCount := countingListener(t)
	refused, refusedCount := countingListener(t)

	var decisions, denials atomic.Int64
	r := runWith(t, Options{
		Argv: []string{exe},
		Env: []string{helperEnv + "=raceconnect:" + fmt.Sprintf("%d,%d", allowed, refused),
			"GORACE=atexit_sleep_ms=0"},
		OnConnect: func(a ConnectAttempt) ConnectVerdict {
			decisions.Add(1)
			if a.Addr.Port() == uint16(refused) {
				denials.Add(1)
				return ConnectVerdict{Errno: syscall.EACCES, Reason: "the policy refuses this port"}
			}
			// Pin: a policy that names destinations, so the decision has
			// to be carried out rather than handed back to the kernel.
			return ConnectVerdict{Allow: true, Pin: true, Reason: "the policy allows this port"}
		},
	})
	if r.code != helperOK {
		t.Fatalf("helper exited %d\nstderr: %s", r.code, r.stderr)
	}
	if decisions.Load() == 0 {
		t.Fatal("no connection reached the supervisor")
	}
	if allowedCount.Load() == 0 {
		t.Error("no connection reached the allowed port: the race test proves nothing")
	}
	if got := refusedCount.Load(); got != 0 {
		t.Errorf("%d connections reached the refused port out of %d decisions (%d refused): "+
			"the destination was read again after the decision",
			got, decisions.Load(), denials.Load())
	}
}

// bytesIn is the size of a file, or zero when it does not exist.
func bytesIn(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

// countingListener accepts on loopback and counts what arrives.
func countingListener(t *testing.T) (port int, count *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	count = new(atomic.Int64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			c.Close()
		}
	}()
	_, portText, _ := net.SplitHostPort(ln.Addr().String())
	port, err = strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return port, count
}

// raceConnect is the sandboxed half of the test. It connects to the first
// port while another thread rewrites the port in the address it passes, so
// that any gap between the supervisor's decision and the kernel's use of
// that address is hit.
func raceConnect(arg string) int {
	first, second, ok := strings.Cut(arg, ",")
	allowed, err1 := strconv.Atoi(first)
	refused, err2 := strconv.Atoi(second)
	if !ok || err1 != nil || err2 != nil {
		fmt.Println("raceconnect needs allowedPort,refusedPort")
		return helperFailure
	}

	// struct sockaddr_in for 127.0.0.1. The family and the port share the
	// first 32-bit word, so a single atomic store swaps the destination
	// without the two threads tearing each other's writes.
	var sa [16]byte
	binary.LittleEndian.PutUint16(sa[0:2], afInet)
	copy(sa[4:8], []byte{127, 0, 0, 1})
	word := (*uint32)(unsafe.Pointer(&sa[0]))
	portWord := func(port int) uint32 {
		var w [4]byte
		binary.LittleEndian.PutUint16(w[0:2], afInet)
		binary.BigEndian.PutUint16(w[2:4], uint16(port))
		return binary.LittleEndian.Uint32(w[:])
	}
	allowedWord, refusedWord := portWord(allowed), portWord(refused)
	atomic.StoreUint32(word, allowedWord)

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				atomic.StoreUint32(word, refusedWord)
				atomic.StoreUint32(word, allowedWord)
			}
		}
	}()

	for range 400 {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err != nil {
			continue
		}
		// The raw call, so the address stays in the buffer the other
		// thread is rewriting rather than being copied by the runtime.
		syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa[0])), uintptr(len(sa)))
		syscall.Close(fd)
	}
	return helperOK
}

// The same race, for a file: one thread asks to open a file the policy
// allows while another rewrites the path. The supervisor opens the path it
// checked and hands back the descriptor, so the protected file must never
// be created, however often the rewrite lands between the two.
func TestOpenCannotBeRacedPastTheDecision(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	allowed := filepath.Join(dir, "ok.txt")
	refused := filepath.Join(dir, "no.txt")

	var decisions, denials atomic.Int64
	r := runWith(t, Options{
		Argv: []string{exe},
		Env:  []string{helperEnv + "=raceopen:" + dir, "GORACE=atexit_sleep_ms=0"},
		OnFile: func(op FileOp) FileVerdict {
			decisions.Add(1)
			for _, target := range op.Targets() {
				if target == refused {
					denials.Add(1)
					return FileVerdict{Errno: syscall.EACCES, Reason: "the policy protects this path"}
				}
			}
			return FileVerdict{Allow: true}
		},
	})
	if r.code != helperOK {
		t.Fatalf("helper exited %d\nstderr: %s", r.code, r.stderr)
	}
	if decisions.Load() == 0 {
		t.Fatal("no open reached the supervisor")
	}
	if _, err := os.Stat(allowed); err != nil {
		t.Errorf("the allowed file was not created: %v; the race test proves nothing", err)
	}
	// The helper appends one byte through every descriptor it is given, so
	// the refused file's size is exactly how many opens landed on it.
	if landed := bytesIn(refused); landed > 0 {
		t.Errorf("%d of %d opens landed on the refused file (%d were refused): "+
			"the path was resolved again after the decision", landed, decisions.Load(), denials.Load())
	}
}

// raceOpen is the sandboxed half: it opens "ok.txt" in dir while another
// thread rewrites the name in the buffer it passes to "no.txt". Both names
// are four bytes before the suffix, so one atomic store swaps them whole.
func raceOpen(dir string) int {
	name := []byte(dir + "/ok.txt\x00")
	swap := len(name) - 7 // the four bytes "ok.t", after the last slash
	word := (*uint32)(unsafe.Pointer(&name[swap]))
	allowedWord := binary.LittleEndian.Uint32([]byte("ok.t"))
	refusedWord := binary.LittleEndian.Uint32([]byte("no.t"))
	atomic.StoreUint32(word, allowedWord)

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				atomic.StoreUint32(word, refusedWord)
				atomic.StoreUint32(word, allowedWord)
			}
		}
	}()

	dirfd := atFDCWD
	mark := []byte{'x'}
	for range 400 {
		fd, _, errno := syscall.Syscall6(uintptr(sys.SysOpenat), uintptr(dirfd),
			uintptr(unsafe.Pointer(&name[0])), syscall.O_WRONLY|syscall.O_CREAT|syscall.O_APPEND, 0o600, 0, 0)
		if errno == 0 {
			// One byte per descriptor, so whichever file this turned out
			// to be can be counted by its size afterwards. Writing is not
			// intercepted; only the open was.
			syscall.Write(int(fd), mark)
			syscall.Close(int(fd))
		}
	}
	return helperOK
}

// A notification names the thread that made the call, and a descriptor
// belongs to the thread's process, so borrowing one has to look past the
// thread. curl resolves names on a thread of its own: until this worked,
// every name lookup it made was refused.
func TestConnectFromAThreadIsNotRefused(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	port, arrived := countingListener(t)
	r := runWith(t, Options{
		Argv: []string{exe},
		Env:  []string{helperEnv + "=threadconnect:" + strconv.Itoa(port), "GORACE=atexit_sleep_ms=0"},
		OnConnect: func(ConnectAttempt) ConnectVerdict {
			return ConnectVerdict{Allow: true, Pin: true, Reason: "allowed"}
		},
	})
	if r.code != helperOK {
		t.Fatalf("a connection from a thread failed: helper exited %d\nstderr: %s", r.code, r.stderr)
	}
	if arrived.Load() == 0 {
		t.Error("the connection from the thread never arrived")
	}
}

// threadConnect connects from a thread that is not the process's first, so
// that the notification's PID is a thread ID with no process of its own.
func threadConnect(arg string) int {
	port, err := strconv.Atoi(arg)
	if err != nil {
		fmt.Println("threadconnect needs a port")
		return helperFailure
	}
	runtime.LockOSThread() // pin this goroutine to the process's first thread
	done := make(chan int, 1)
	go func() {
		runtime.LockOSThread() // so this one is certainly another
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, "helper: dial from thread:", err)
			done <- helperDenied
			return
		}
		c.Close()
		done <- helperOK
	}()
	return <-done
}

// Renaming onto a protected path is the other half of the same attack:
// write the file you are allowed to write, then move it over the git hook.
// The supervisor performs the rename itself, between the two directories it
// checked, so the protected name must never be the one that ends up there.
func TestRenameCannotBeRacedPastTheDecision(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	var decisions, denials atomic.Int64
	r := runWith(t, Options{
		Argv: []string{exe},
		Env:  []string{helperEnv + "=racerename:" + dir, "GORACE=atexit_sleep_ms=0"},
		OnFile: func(op FileOp) FileVerdict {
			decisions.Add(1)
			for _, target := range op.Targets() {
				// Every name beginning "no." is refused, and the helper
				// numbers them, so each landing leaves its own file behind.
				if strings.HasPrefix(filepath.Base(target), "no.") {
					denials.Add(1)
					return FileVerdict{Errno: syscall.EACCES, Reason: "the policy protects this path"}
				}
			}
			return FileVerdict{Allow: true}
		},
	})
	if r.code != helperOK {
		t.Fatalf("helper exited %d\nstderr: %s", r.code, r.stderr)
	}
	if decisions.Load() == 0 {
		t.Fatal("no rename reached the supervisor")
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, "ok.*")); len(matches) == 0 {
		t.Error("the allowed rename never happened; the race test proves nothing")
	}
	if landed, _ := filepath.Glob(filepath.Join(dir, "no.*")); len(landed) > 0 {
		t.Errorf("%d of %d renames landed on a refused name (%d were refused): "+
			"the path was resolved again after the decision", len(landed), decisions.Load(), denials.Load())
	}
}

// raceRename renames a file onto "ok.NNN" while another thread rewrites the
// destination to "no.NNN". The number makes every landing a file of its own,
// so they can be counted.
func raceRename(dir string) int {
	from := []byte(dir + "/src.txt\x00")
	to := []byte(dir + "/ok.000\x00")
	word := (*uint32)(unsafe.Pointer(&to[len(to)-7]))
	allowedWord := binary.LittleEndian.Uint32([]byte("ok.0"))
	refusedWord := binary.LittleEndian.Uint32([]byte("no.0"))
	atomic.StoreUint32(word, allowedWord)

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				atomic.StoreUint32(word, refusedWord)
				atomic.StoreUint32(word, allowedWord)
			}
		}
	}()

	dirfd := atFDCWD
	for i := range 400 {
		if err := os.WriteFile(dir+"/src.txt", []byte("x"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "helper:", err)
			return helperFailure
		}
		// The last two characters number this attempt, outside the word
		// the other thread is rewriting.
		to[len(to)-3] = byte('0' + (i/10)%10)
		to[len(to)-2] = byte('0' + i%10)
		syscall.Syscall6(uintptr(sys.SysRenameat), uintptr(dirfd), uintptr(unsafe.Pointer(&from[0])),
			uintptr(dirfd), uintptr(unsafe.Pointer(&to[0])), 0, 0)
	}
	return helperOK
}

// A datagram is the other way out: a program could put whatever it liked
// inside a name lookup. The destination is in memory like any other, so the
// supervisor sends the datagram itself, and the refused address must never
// receive one.
func TestDatagramCannotBeRacedPastTheDecision(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	allowed, allowedCount := countingDatagramListener(t)
	refused, refusedCount := countingDatagramListener(t)

	var decisions, denials atomic.Int64
	r := runWith(t, Options{
		Argv: []string{exe},
		Env: []string{helperEnv + "=racesend:" + fmt.Sprintf("%d,%d", allowed, refused),
			"GORACE=atexit_sleep_ms=0"},
		OnConnect: func(a ConnectAttempt) ConnectVerdict {
			decisions.Add(1)
			if a.Addr.Port() == uint16(refused) {
				denials.Add(1)
				return ConnectVerdict{Errno: syscall.EACCES, Reason: "the policy refuses this port"}
			}
			return ConnectVerdict{Allow: true, Pin: true, Reason: "the policy allows this port"}
		},
	})
	if r.code != helperOK {
		t.Fatalf("helper exited %d\nstderr: %s", r.code, r.stderr)
	}
	if decisions.Load() == 0 {
		t.Fatal("no datagram reached the supervisor")
	}
	if allowedCount.Load() == 0 {
		t.Error("no datagram reached the allowed port: the race test proves nothing")
	}
	if got := refusedCount.Load(); got != 0 {
		t.Errorf("%d datagrams reached the refused port out of %d decisions (%d refused): "+
			"the destination was read again after the decision", got, decisions.Load(), denials.Load())
	}
}

// countingDatagramListener counts the datagrams that arrive on loopback.
func countingDatagramListener(t *testing.T) (port int, count *atomic.Int64) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	count = new(atomic.Int64)
	go func() {
		buf := make([]byte, 64)
		for {
			if _, _, err := conn.ReadFrom(buf); err != nil {
				return
			}
			count.Add(1)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port, count
}

// raceSend sends datagrams to the first port while another thread rewrites
// the port in the address it passes.
func raceSend(arg string) int {
	first, second, ok := strings.Cut(arg, ",")
	allowed, err1 := strconv.Atoi(first)
	refused, err2 := strconv.Atoi(second)
	if !ok || err1 != nil || err2 != nil {
		fmt.Println("racesend needs allowedPort,refusedPort")
		return helperFailure
	}
	var sa [16]byte
	binary.LittleEndian.PutUint16(sa[0:2], afInet)
	copy(sa[4:8], []byte{127, 0, 0, 1})
	word := (*uint32)(unsafe.Pointer(&sa[0]))
	portWord := func(port int) uint32 {
		var w [4]byte
		binary.LittleEndian.PutUint16(w[0:2], afInet)
		binary.BigEndian.PutUint16(w[2:4], uint16(port))
		return binary.LittleEndian.Uint32(w[:])
	}
	allowedWord, refusedWord := portWord(allowed), portWord(refused)
	atomic.StoreUint32(word, allowedWord)

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				atomic.StoreUint32(word, refusedWord)
				atomic.StoreUint32(word, allowedWord)
			}
		}
	}()

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "helper:", err)
		return helperFailure
	}
	defer syscall.Close(fd)
	payload := []byte("hello")
	for range 400 {
		syscall.Syscall6(uintptr(sys.SysSendto), uintptr(fd), uintptr(unsafe.Pointer(&payload[0])),
			uintptr(len(payload)), 0, uintptr(unsafe.Pointer(&sa[0])), uintptr(len(sa)))
	}
	return helperOK
}
