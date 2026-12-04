//go:build linux

package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"syscall"

	"github.com/PARTHSHARMA4010/GlassJail/internal/seccomp"
)

// Address families and socket sizes from the kernel headers.
const (
	afUnix  = 1
	afInet  = 2
	afInet6 = 10

	sizeInet    = 16  // struct sockaddr_in
	sizeInet6   = 28  // struct sockaddr_in6
	maxUnix     = 110 // struct sockaddr_un
	maxSockaddr = 128
)

// describeConnect reads the destination of a paused connect call. Families
// other than IP and local sockets yield an attempt with Known false: those
// are kernel interfaces such as netlink, which carry no destination.
func describeConnect(l *seccomp.Listener, n *seccomp.Notification) (ConnectAttempt, error) {
	mem, err := l.OpenMemory(n)
	if err != nil {
		return ConnectAttempt{Pid: int(n.Pid)}, err
	}
	defer mem.Close()
	return readSockaddr(mem, n.Data.Args[1], int(int32(n.Data.Args[2])), int(n.Pid))
}

// readSockaddr reads a socket address of the given length from a process's
// memory. The same shape serves a connect and a datagram's destination.
func readSockaddr(mem *seccomp.Memory, addr uint64, size, pid int) (ConnectAttempt, error) {
	a := ConnectAttempt{Pid: pid}
	if size < 2 || size > maxSockaddr {
		return a, fmt.Errorf("address length %d is out of range", size)
	}
	raw, err := mem.Read(addr, size)
	if err != nil {
		return a, err
	}

	switch family := binary.LittleEndian.Uint16(raw); family {
	case afInet:
		if size < sizeInet {
			return a, fmt.Errorf("IPv4 address is %d bytes, want %d", size, sizeInet)
		}
		ip := netip.AddrFrom4([4]byte(raw[4:8]))
		a.Addr = netip.AddrPortFrom(ip, binary.BigEndian.Uint16(raw[2:4]))
		a.Known = true
	case afInet6:
		if size < sizeInet6 {
			return a, fmt.Errorf("IPv6 address is %d bytes, want %d", size, sizeInet6)
		}
		ip := netip.AddrFrom16([16]byte(raw[8:24]))
		if scope := binary.LittleEndian.Uint32(raw[24:28]); scope != 0 {
			ip = ip.WithZone(fmt.Sprint(scope))
		}
		a.Addr = netip.AddrPortFrom(ip, binary.BigEndian.Uint16(raw[2:4]))
		a.Known = true
	case afUnix:
		path := raw[2:min(len(raw), maxUnix)]
		if len(path) > 0 && path[0] == 0 {
			// An abstract name: not a file, and the rest is not NUL-terminated.
			a.Abstract = true
			a.UnixPath = string(trimNUL(path[1:]))
		} else {
			a.UnixPath = string(cString(path))
		}
		a.Known = true
	}
	return a, nil
}

// cString returns the bytes before the first NUL.
func cString(b []byte) []byte {
	for i, c := range b {
		if c == 0 {
			return b[:i]
		}
	}
	return b
}

// trimNUL drops trailing NUL padding.
func trimNUL(b []byte) []byte {
	for len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return b
}

// The protocol of an intercepted socket is deliberately not reported.
// Borrowing the target's descriptor to ask the kernel worked only some of
// the time, so the same destination appeared with and without it, and the
// destination and port already say what matters.

// sockaddrOf rebuilds the destination the supervisor decided about, so the
// connection is made to that address and not to whatever the calling
// process's memory holds by now.
//
// Only IP addresses are rebuilt. A local socket is left to the kernel: the
// filesystem walls decide which socket files the command may reach, and the
// supervisor is not inside those walls, so performing such a connection on
// the command's behalf would hand it one the kernel had refused.
func sockaddrOf(a ConnectAttempt) (syscall.Sockaddr, bool) {
	if !a.Addr.IsValid() || a.UnixPath != "" || a.Abstract {
		return nil, false
	}
	ip := a.Addr.Addr()
	if ip.Is4() {
		return &syscall.SockaddrInet4{Port: int(a.Addr.Port()), Addr: ip.As4()}, true
	}
	sa := &syscall.SockaddrInet6{Port: int(a.Addr.Port()), Addr: ip.As16()}
	if zone := ip.Zone(); zone != "" {
		if scope, err := strconv.Atoi(zone); err == nil {
			sa.ZoneId = uint32(scope)
		}
	}
	return sa, true
}

// connectFor completes a paused connect itself, using the address the
// policy approved.
//
// This is what makes an approval a boundary rather than a statement. The
// alternative — letting the kernel run the call — means the kernel reads
// the address out of the process's memory a second time, and another thread
// can have changed it in between. Here the supervisor borrows the process's
// own socket and connects that socket to the address it checked, so the
// decision and the connection are the same act.
//
// Two consequences worth knowing. The call runs in the supervisor, so a
// signal arriving while a slow connection is being made no longer
// interrupts it; a process that retries sees EISCONN, which is what a
// restarted connect reports for a socket that is already connected. And a
// blocking connect holds one of the supervisor's decision slots for as long
// as it takes.
func connectFor(l *seccomp.Listener, n *seccomp.Notification, a ConnectAttempt) (seccomp.Verdict, error) {
	sa, ok := sockaddrOf(a)
	if !ok {
		return seccomp.Verdict{Allow: true}, nil // left to the kernel and its walls
	}
	fd, err := l.BorrowFd(n, int(int32(n.Data.Args[0])))
	if err != nil {
		return seccomp.Verdict{}, err
	}
	defer syscall.Close(fd)

	switch err := syscall.Connect(fd, sa); {
	case err == nil:
		return seccomp.Verdict{Done: true}, nil
	case errors.Is(err, syscall.EINPROGRESS), errors.Is(err, syscall.EALREADY):
		// A non-blocking socket: the connection is under way on the
		// process's own socket, and this is the answer it expects.
		return seccomp.Verdict{Errno: syscall.EINPROGRESS}, nil
	default:
		var errno syscall.Errno
		if !errors.As(err, &errno) {
			errno = syscall.EACCES
		}
		return seccomp.Verdict{Errno: errno}, nil
	}
}
