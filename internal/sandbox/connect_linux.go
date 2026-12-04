//go:build linux

package sandbox

import (
	"encoding/binary"
	"fmt"
	"net/netip"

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
	a := ConnectAttempt{Pid: int(n.Pid)}
	addr, size := n.Data.Args[1], int(int32(n.Data.Args[2]))
	if size < 2 || size > maxSockaddr {
		return a, fmt.Errorf("address length %d is out of range", size)
	}

	mem, err := l.OpenMemory(n)
	if err != nil {
		return a, err
	}
	defer mem.Close()
	raw, err := mem.Read(addr, size)
	if err != nil {
		return a, err
	}

	switch family := binary.NativeEndian.Uint16(raw); family {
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
		if scope := binary.NativeEndian.Uint32(raw[24:28]); scope != 0 {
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

// The protocol of the socket is deliberately not reported. Borrowing the
// target's descriptor to ask the kernel worked only some of the time, which
// made the same destination appear with and without it, and the destination
// and port already say what matters.
