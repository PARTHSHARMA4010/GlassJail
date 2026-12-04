//go:build linux

package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"

	"github.com/PARTHSHARMA4010/GlassJail/internal/seccomp"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// A datagram can carry its destination with it, so a process can reach the
// network without ever calling connect. These are the calls that allow it.
//
// On kernels with Landlock ABI 10 the kernel can restrict UDP ports
// directly; below that, watching these calls is the only way to see where a
// datagram is going. They are rare in practice — a session makes a handful,
// against hundreds of file opens — so watching them costs almost nothing.
var sendSyscalls = []int{sys.SysSendto, sys.SysSendmsg, sys.SysSendmmsg}

// Layout of struct msghdr and struct mmsghdr on 64-bit Linux, confirmed
// against the kernel's own types by TestMessageHeaderLayout.
const (
	msghdrSize       = 56
	msghdrNameOffset = 0
	msghdrNameLen    = 8 // offset of msg_namelen
	mmsghdrSize      = 64
)

// maxDatagrams bounds how many destinations one sendmmsg call is inspected
// for. A call carrying more is refused rather than waved through.
const maxDatagrams = 64

// sendTraps returns the traps needed to see every datagram destination.
func sendTraps() ([]seccomp.Trap, map[int32]bool) {
	traps := []seccomp.Trap{
		// A send on a connected socket passes no address, and there is
		// nothing to judge; the kernel filter drops those.
		{Nr: uint32(sys.SysSendto), Test: seccomp.TestNonZero, ArgIndex: 4},
		// The address of these sits inside a struct, so every call has to
		// be looked at. They are rare enough for that to be fine.
		{Nr: uint32(sys.SysSendmsg)},
		{Nr: uint32(sys.SysSendmmsg)},
	}
	byNr := map[int32]bool{}
	for _, t := range traps {
		byNr[int32(t.Nr)] = true
	}
	return traps, byNr
}

// describeSends reads the destinations a paused send call carries. An empty
// result means the call carries none, which is a plain write to a connected
// socket.
func describeSends(l *seccomp.Listener, n *seccomp.Notification) ([]ConnectAttempt, error) {
	mem, err := l.OpenMemory(n)
	if err != nil {
		return nil, err
	}
	defer mem.Close()

	switch int(n.Data.Nr) {
	case sys.SysSendto:
		a, err := readSockaddr(mem, n.Data.Args[4], int(int32(n.Data.Args[5])), int(n.Pid))
		if err != nil {
			return nil, err
		}
		return []ConnectAttempt{a}, nil

	case sys.SysSendmsg:
		a, ok, err := readMsghdr(mem, n.Data.Args[1], int(n.Pid))
		if err != nil || !ok {
			return nil, err
		}
		return []ConnectAttempt{a}, nil

	case sys.SysSendmmsg:
		count := int(int32(n.Data.Args[2]))
		if count < 0 {
			return nil, fmt.Errorf("message count %d is out of range", count)
		}
		if count > maxDatagrams {
			return nil, fmt.Errorf("the call carries %d messages, more than the %d inspected", count, maxDatagrams)
		}
		var out []ConnectAttempt
		for i := range count {
			a, ok, err := readMsghdr(mem, n.Data.Args[1]+uint64(i*mmsghdrSize), int(n.Pid))
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, a)
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("syscall %d is not a send", n.Data.Nr)
}

// readMsghdr reads the destination a message header points at. ok is false
// when it names none.
func readMsghdr(mem *seccomp.Memory, at uint64, pid int) (a ConnectAttempt, ok bool, err error) {
	raw, err := mem.Read(at, msghdrSize)
	if err != nil {
		return a, false, err
	}
	name := binary.LittleEndian.Uint64(raw[msghdrNameOffset:])
	size := int(int32(binary.LittleEndian.Uint32(raw[msghdrNameLen:])))
	if name == 0 || size == 0 {
		return a, false, nil // a connected socket: nothing to judge
	}
	a, err = readSockaddr(mem, name, size, pid)
	return a, err == nil, err
}

// Layout of struct iovec, and the rest of struct msghdr, on 64-bit Linux.
const (
	msghdrIovOffset     = 16 // msg_iov
	msghdrIovlenOffset  = 24 // msg_iovlen
	msghdrControlOffset = 32 // msg_control
	msghdrControlLen    = 40 // msg_controllen
	msghdrFlagsOffset   = 48 // msg_flags
	iovecSize           = 16

	// maxPayload bounds how much of a datagram the supervisor will copy to
	// send it. A datagram cannot exceed 64 KiB on the wire anyway.
	maxPayload = 1 << 16
	// maxIovecs bounds how many pieces one message may be assembled from.
	maxIovecs = 64
)

// sendFor sends a datagram the policy allowed, from the supervisor, to the
// destination it checked.
//
// Where it cannot do that faithfully — a message carrying ancillary data
// such as a descriptor, or a multi-message send whose per-message results
// must be written back into the process's memory — it refuses rather than
// let the kernel read the destination again. A refusal is honest; an
// approval that cannot be enforced is not.
func sendFor(l *seccomp.Listener, n *seccomp.Notification, attempts []ConnectAttempt) (seccomp.Verdict, error) {
	if len(attempts) != 1 || int(n.Data.Nr) == sys.SysSendmmsg {
		return seccomp.Verdict{Allow: false, Errno: syscall.EACCES}, nil
	}
	sa, ok := sockaddrOf(attempts[0])
	if !ok {
		// A local socket: the filesystem walls decide those, and the
		// supervisor is not inside them.
		return seccomp.Verdict{Allow: true}, nil
	}

	var payload []byte
	var flags int
	switch int(n.Data.Nr) {
	case sys.SysSendto:
		size := int(int64(n.Data.Args[2]))
		if size < 0 || size > maxPayload {
			return seccomp.Verdict{Allow: false, Errno: syscall.EMSGSIZE}, nil
		}
		flags = int(int32(n.Data.Args[3]))
		var err error
		if payload, err = readPayload(l, n, []iovec{{base: n.Data.Args[1], len: uint64(size)}}); err != nil {
			return seccomp.Verdict{}, err
		}
	case sys.SysSendmsg:
		iovs, control, msgFlags, err := readMessage(l, n, n.Data.Args[1])
		if err != nil {
			return seccomp.Verdict{}, err
		}
		if control {
			// Ancillary data can carry a descriptor, which cannot be
			// copied from one process to another and back again.
			return seccomp.Verdict{Allow: false, Errno: syscall.EACCES}, nil
		}
		flags = int(int32(n.Data.Args[2])) | msgFlags
		if payload, err = readPayload(l, n, iovs); err != nil {
			return seccomp.Verdict{}, err
		}
	default:
		return seccomp.Verdict{Allow: false, Errno: syscall.EACCES}, nil
	}

	fd, err := l.BorrowFd(n, int(int32(n.Data.Args[0])))
	if err != nil {
		return seccomp.Verdict{}, err
	}
	defer syscall.Close(fd)
	sent, err := sendto(fd, payload, flags, sa)
	if err != nil {
		var errno syscall.Errno
		if !errors.As(err, &errno) {
			errno = syscall.EACCES
		}
		return seccomp.Verdict{Allow: false, Errno: errno}, nil
	}
	return seccomp.Verdict{Done: true, Value: int64(sent)}, nil
}

// iovec is one piece of a message in the target's memory.
type iovec struct {
	base uint64
	len  uint64
}

// readMessage reads a message header: where its pieces are, whether it
// carries ancillary data, and the flags it sets of its own.
func readMessage(l *seccomp.Listener, n *seccomp.Notification, at uint64) (iovs []iovec, control bool, flags int, err error) {
	mem, err := l.OpenMemory(n)
	if err != nil {
		return nil, false, 0, err
	}
	defer mem.Close()

	raw, err := mem.Read(at, msghdrSize)
	if err != nil {
		return nil, false, 0, err
	}
	controlPtr := binary.LittleEndian.Uint64(raw[msghdrControlOffset:])
	controlLen := binary.LittleEndian.Uint64(raw[msghdrControlLen:])
	if controlPtr != 0 && controlLen != 0 {
		return nil, true, 0, nil
	}
	flags = int(int32(binary.LittleEndian.Uint32(raw[msghdrFlagsOffset:])))

	iovPtr := binary.LittleEndian.Uint64(raw[msghdrIovOffset:])
	count := int(int64(binary.LittleEndian.Uint64(raw[msghdrIovlenOffset:])))
	if count < 0 || count > maxIovecs {
		return nil, false, 0, fmt.Errorf("the message has %d pieces, more than the %d allowed", count, maxIovecs)
	}
	for i := range count {
		piece, err := mem.Read(iovPtr+uint64(i*iovecSize), iovecSize)
		if err != nil {
			return nil, false, 0, err
		}
		iovs = append(iovs, iovec{
			base: binary.LittleEndian.Uint64(piece[0:8]),
			len:  binary.LittleEndian.Uint64(piece[8:16]),
		})
	}
	return iovs, false, flags, nil
}

// readPayload copies a message out of the target's memory, so that what is
// sent is what the supervisor read rather than whatever is there later.
func readPayload(l *seccomp.Listener, n *seccomp.Notification, iovs []iovec) ([]byte, error) {
	total := uint64(0)
	for _, iov := range iovs {
		total += iov.len
		if total > maxPayload {
			return nil, fmt.Errorf("the message is more than the %d bytes that can be carried", maxPayload)
		}
	}
	mem, err := l.OpenMemory(n)
	if err != nil {
		return nil, err
	}
	defer mem.Close()

	out := make([]byte, 0, total)
	for _, iov := range iovs {
		if iov.len == 0 {
			continue
		}
		piece, err := mem.Read(iov.base, int(iov.len))
		if err != nil {
			return nil, err
		}
		out = append(out, piece...)
	}
	return out, nil
}

// sendto sends one datagram, returning how many bytes went.
func sendto(fd int, payload []byte, flags int, to syscall.Sockaddr) (int, error) {
	if err := syscall.Sendto(fd, payload, flags, to); err != nil {
		return 0, err
	}
	return len(payload), nil
}
