//go:build linux

package sandbox

import (
	"encoding/binary"
	"fmt"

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
