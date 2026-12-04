//go:build linux

package sandbox

import (
	"fmt"
	"net"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kerneltest"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// TestMessageHeaderLayout checks the offsets used to read a datagram's
// destination against the kernel's own type, rather than trusting them.
func TestMessageHeaderLayout(t *testing.T) {
	var hdr syscall.Msghdr
	if got := unsafe.Sizeof(hdr); got != msghdrSize {
		t.Errorf("sizeof(msghdr) = %d, the code assumes %d", got, msghdrSize)
	}
	if got := unsafe.Offsetof(hdr.Name); got != msghdrNameOffset {
		t.Errorf("msg_name is at offset %d, the code assumes %d", got, msghdrNameOffset)
	}
	if got := unsafe.Offsetof(hdr.Namelen); got != msghdrNameLen {
		t.Errorf("msg_namelen is at offset %d, the code assumes %d", got, msghdrNameLen)
	}
	if got := unsafe.Sizeof(hdr.Namelen); got != 4 {
		t.Errorf("msg_namelen is %d bytes, the code reads 4", got)
	}
	// struct mmsghdr is a msghdr followed by a length, padded to alignment.
	type mmsghdr struct {
		Hdr syscall.Msghdr
		Len uint32
	}
	if got := unsafe.Sizeof(mmsghdr{}); got != mmsghdrSize {
		t.Errorf("sizeof(mmsghdr) = %d, the code assumes %d", got, mmsghdrSize)
	}
}

// TestSendSyscallNumbers checks the numbers against the running kernel.
func TestSendSyscallNumbers(t *testing.T) {
	badFD := uintptr(^uint32(0) - 1)
	for _, nr := range sendSyscalls {
		// A bad descriptor must give EBADF; a wrong number gives ENOSYS.
		_, _, errno := syscall.Syscall6(uintptr(nr), badFD, 0, 0, 0, 0, 0)
		if errno == syscall.ENOSYS {
			t.Errorf("syscall %d does not exist on this kernel: the number is wrong", nr)
		}
		if errno == 0 {
			t.Errorf("syscall %d unexpectedly succeeded", nr)
		}
	}
}

// A datagram carrying its own destination must be judged like a connect,
// and a send on a connected socket must not reach the supervisor at all.
func TestDatagramDestinationsAreJudged(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// A local server to aim at, so the test needs no outside network.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	target := conn.LocalAddr().String()

	for _, how := range []string{"sendto", "sendmsg", "sendmmsg"} {
		for _, allow := range []bool{true, false} {
			// With pin, the policy named the destination, so the
			// supervisor sends the datagram itself rather than letting the
			// kernel read the address again. A multi-message send cannot
			// be carried out that way and is refused instead.
			for _, pin := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/allow=%v/pin=%v", how, allow, pin), func(t *testing.T) {
					var mu sync.Mutex
					var seen []ConnectAttempt
					r := runWith(t, Options{
						Argv: []string{exe},
						Env:  []string{helperEnv + "=" + how + ":" + target, "GORACE=atexit_sleep_ms=0"},
						OnConnect: func(a ConnectAttempt) ConnectVerdict {
							mu.Lock()
							seen = append(seen, a)
							mu.Unlock()
							return ConnectVerdict{Allow: allow, Pin: pin, Errno: syscall.EACCES}
						},
					})
					want := helperOK
					if !allow || (pin && how == "sendmmsg") {
						want = helperDenied
					}
					if r.code != want {
						t.Errorf("exit = %d, want %d\nstderr: %s", r.code, want, r.stderr)
					}
					if want == helperOK {
						conn.SetReadDeadline(time.Now().Add(5 * time.Second))
						buf := make([]byte, 16)
						k, _, err := conn.ReadFrom(buf)
						if err != nil || string(buf[:k]) != "hello" {
							t.Errorf("the datagram did not arrive: %q, %v", buf[:k], err)
						}
					}

					mu.Lock()
					defer mu.Unlock()
					found := slices.ContainsFunc(seen, func(a ConnectAttempt) bool {
						return a.Datagram && a.Addr.String() == target
					})
					if !found {
						t.Errorf("the destination %s was not reported as a datagram; saw %+v", target, seen)
					}
				})
			}
		}
	}
}

// A send on a connected socket carries no destination, so the kernel
// filter drops it and the supervisor never sees it.
func TestConnectedSendsAreNotIntercepted(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	target := conn.LocalAddr().String()

	var mu sync.Mutex
	var datagrams int
	r := runWith(t, Options{
		Argv: []string{exe},
		Env:  []string{helperEnv + "=sendconnected:" + target, "GORACE=atexit_sleep_ms=0"},
		OnConnect: func(a ConnectAttempt) ConnectVerdict {
			mu.Lock()
			if a.Datagram {
				datagrams++
			}
			mu.Unlock()
			return ConnectVerdict{Allow: true}
		},
	})
	if r.code != helperOK {
		t.Fatalf("exit = %d\nstderr: %s", r.code, r.stderr)
	}
	mu.Lock()
	defer mu.Unlock()
	if datagrams != 0 {
		t.Errorf("%d sends on a connected socket were intercepted; the filter should drop them", datagrams)
	}
}

func TestSendTrapsCoverEveryKnownCall(t *testing.T) {
	traps, byNr := sendTraps()
	if len(traps) != len(sendSyscalls) || len(byNr) != len(sendSyscalls) {
		t.Fatalf("%d traps for %d calls", len(traps), len(sendSyscalls))
	}
	for _, nr := range sendSyscalls {
		if !byNr[int32(nr)] {
			t.Errorf("syscall %d has no trap", nr)
		}
	}
	// sendto is the common one, and must be narrowed to calls that carry
	// a destination; the others cannot be, so they are not.
	for _, trap := range traps {
		if trap.Nr == uint32(sys.SysSendto) && trap.Test != 2 /* seccomp.TestNonZero */ {
			t.Errorf("sendto trap = %+v, want a test for a destination being set", trap)
		}
	}
}
