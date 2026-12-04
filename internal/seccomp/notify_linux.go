//go:build linux

package seccomp

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

const (
	setModeFilter         = 1      // SECCOMP_SET_MODE_FILTER
	getNotifSizes         = 3      // SECCOMP_GET_NOTIF_SIZES
	flagNewListener       = 1 << 3 // SECCOMP_FILTER_FLAG_NEW_LISTENER
	userNotifFlagContinue = 1      // SECCOMP_USER_NOTIF_FLAG_CONTINUE

	// ioctl requests on the listener: _IOWR('!', 0, struct seccomp_notif),
	// _IOWR('!', 1, struct seccomp_notif_resp), _IOW('!', 2, __u64).
	ioctlNotifRecv    = 0xc0502100
	ioctlNotifSend    = 0xc0182101
	ioctlNotifIDValid = 0x40082102
)

// ErrGone means the target is no longer paused in the notified call: it was
// interrupted by a signal or exited, and its PID may already be reused.
var ErrGone = errors.New("seccomp: target is no longer paused in the notified call")

// Data mirrors struct seccomp_data.
type Data struct {
	Nr                 int32
	Arch               uint32
	InstructionPointer uint64
	Args               [6]uint64
}

// Notification mirrors struct seccomp_notif: one paused system call.
type Notification struct {
	ID    uint64
	Pid   uint32
	Flags uint32
	Data  Data
}

type response struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

type sockFprog struct {
	Len    uint16
	Filter *Instruction
}

type notifSizes struct {
	Notif, Resp, Data uint16
}

// Install sets no_new_privs and applies prog to the calling thread, returning
// the listener descriptor (close-on-exec). Seccomp filters are per thread, so
// the caller must hold runtime.LockOSThread and later exec from this thread.
func Install(prog []Instruction) (int, error) {
	if len(prog) == 0 {
		return -1, errors.New("seccomp: empty program")
	}
	if err := sys.SetNoNewPrivs(); err != nil {
		return -1, err
	}
	fprog := sockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	fd, _, errno := syscall.Syscall(sys.SysSeccomp, setModeFilter, flagNewListener, uintptr(unsafe.Pointer(&fprog)))
	runtime.KeepAlive(prog)
	if errno != 0 {
		return -1, fmt.Errorf("seccomp: install filter: %w", errno)
	}
	return int(fd), nil
}

// Listener receives and answers paused system calls.
type Listener struct {
	fd int
}

// NewListener wraps a listener descriptor. It refuses kernels whose
// notification structs are larger than ours, because receiving into a
// smaller buffer would corrupt memory.
func NewListener(fd int) (*Listener, error) {
	var s notifSizes
	if _, _, errno := syscall.Syscall(sys.SysSeccomp, getNotifSizes, 0, uintptr(unsafe.Pointer(&s))); errno != 0 {
		return nil, fmt.Errorf("seccomp: get notification sizes: %w", errno)
	}
	if uintptr(s.Notif) > unsafe.Sizeof(Notification{}) ||
		uintptr(s.Resp) > unsafe.Sizeof(response{}) ||
		uintptr(s.Data) > unsafe.Sizeof(Data{}) {
		return nil, fmt.Errorf("seccomp: kernel notification structs (%d/%d/%d bytes) are newer than supported", s.Notif, s.Resp, s.Data)
	}
	return &Listener{fd: fd}, nil
}

// Close releases the listener. Calls still paused fail with ENOSYS.
func (l *Listener) Close() error { return syscall.Close(l.fd) }

func (l *Listener) ioctl(req uintptr, arg unsafe.Pointer) error {
	for {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(l.fd), req, uintptr(arg))
		switch errno {
		case 0:
			return nil
		case syscall.EINTR:
			continue
		default:
			return errno
		}
	}
}

// Receive blocks until a sandboxed thread is paused in an intercepted call.
func (l *Listener) Receive() (*Notification, error) {
	n := new(Notification) // the kernel requires a zeroed buffer
	if err := l.ioctl(ioctlNotifRecv, unsafe.Pointer(n)); err != nil {
		return nil, err
	}
	return n, nil
}

// Valid reports whether n's target is still paused in that call.
func (l *Listener) Valid(n *Notification) bool {
	id := n.ID
	return l.ioctl(ioctlNotifIDValid, unsafe.Pointer(&id)) == nil
}

// Continue lets the paused call run with its current arguments. Arguments in
// memory can change after inspection, so this is only safe where a kernel
// rule (such as Landlock) would still block a harmful version of the call.
func (l *Listener) Continue(n *Notification) error {
	r := response{ID: n.ID, Flags: userNotifFlagContinue}
	return l.ioctl(ioctlNotifSend, unsafe.Pointer(&r))
}

// Deny fails the paused call with errno without running it.
func (l *Listener) Deny(n *Notification, errno syscall.Errno) error {
	r := response{ID: n.ID, Error: -int32(errno)}
	return l.ioctl(ioctlNotifSend, unsafe.Pointer(&r))
}

// ReadString copies a NUL-terminated string (at most max bytes) from the
// paused process's memory, re-validating the notification afterwards.
func (l *Listener) ReadString(n *Notification, addr uint64, max int) (string, error) {
	if !l.Valid(n) {
		return "", ErrGone
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", n.Pid))
	if err != nil {
		return "", fmt.Errorf("open target memory: %w", err)
	}
	defer f.Close()

	page := uint64(os.Getpagesize())
	var out []byte
	for len(out) < max {
		at := addr + uint64(len(out))
		// Read at most to the end of the current page: the next may be unmapped.
		chunk := min(int(page-at%page), max-len(out))
		buf := make([]byte, chunk)
		k, err := f.ReadAt(buf, int64(at))
		if i := bytes.IndexByte(buf[:k], 0); i >= 0 {
			out = append(out, buf[:i]...)
			if !l.Valid(n) {
				return "", ErrGone
			}
			return string(out), nil
		}
		out = append(out, buf[:k]...)
		if err != nil {
			return "", fmt.Errorf("read target memory: %w", err)
		}
	}
	return "", fmt.Errorf("string exceeds %d bytes", max)
}

// Verdict is the supervisor's decision for one paused call.
type Verdict struct {
	Allow bool
	Errno syscall.Errno // returned to the caller when Allow is false; default EPERM
}

// Serve answers notifications with decide until every process using the
// filter has exited and been reaped.
func (l *Listener) Serve(decide func(*Notification) Verdict) error {
	epfd, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return fmt.Errorf("epoll_create1: %w", err)
	}
	defer syscall.Close(epfd)

	ev := syscall.EpollEvent{Events: syscall.EPOLLIN, Fd: int32(l.fd)}
	if err := syscall.EpollCtl(epfd, syscall.EPOLL_CTL_ADD, l.fd, &ev); err != nil {
		return fmt.Errorf("epoll_ctl: %w", err)
	}

	events := make([]syscall.EpollEvent, 1)
	for {
		k, err := syscall.EpollWait(epfd, events, -1)
		if errors.Is(err, syscall.EINTR) || k == 0 {
			continue
		}
		if err != nil {
			return fmt.Errorf("epoll_wait: %w", err)
		}
		if events[0].Events&syscall.EPOLLIN == 0 {
			return nil // EPOLLHUP: no sandboxed process is left
		}

		n, err := l.Receive()
		if errors.Is(err, syscall.ENOENT) {
			continue // the target was interrupted or died before we received it
		}
		if err != nil {
			return fmt.Errorf("receive notification: %w", err)
		}

		v := decide(n)
		if v.Allow {
			err = l.Continue(n)
		} else {
			errno := v.Errno
			if errno == 0 {
				errno = syscall.EPERM
			}
			err = l.Deny(n, errno)
		}
		if err != nil && !errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("send response: %w", err)
		}
	}
}
