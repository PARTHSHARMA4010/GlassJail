//go:build linux

package seccomp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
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
	// _IOW('!', 3, struct seccomp_notif_addfd), Linux 5.9+. The SEND flag
	// (5.14+) installs the descriptor and answers the call with its number
	// in one step, so there is no moment where one has happened and not
	// the other.
	ioctlNotifAddfd = 0x40182103
	addfdFlagSend   = 1 << 1 // SECCOMP_ADDFD_FLAG_SEND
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

// addfd mirrors struct seccomp_notif_addfd.
type addfd struct {
	ID        uint64
	Flags     uint32
	SrcFd     uint32
	NewFd     uint32
	NewFdFlag uint32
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
	fd           int
	wakeR, wakeW int // Stop writes here to end Serve
	// done is closed by Stop, for the parts of Serve that wait on
	// something other than the descriptors.
	done chan struct{}

	stopOnce sync.Once
	errMu    sync.Mutex
	err      error // the first failure while answering, returned by Serve
}

// NewListener takes ownership of a listener descriptor. It refuses kernels
// whose notification structs are larger than ours, because receiving into a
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
	var p [2]int
	if err := syscall.Pipe2(p[:], syscall.O_CLOEXEC|syscall.O_NONBLOCK); err != nil {
		return nil, fmt.Errorf("seccomp: wake pipe: %w", err)
	}
	return &Listener{fd: fd, wakeR: p[0], wakeW: p[1], done: make(chan struct{})}, nil
}

// Close releases the listener. Calls still paused, and any intercepted call
// made afterwards, fail with ENOSYS: the sandbox fails closed.
func (l *Listener) Close() error {
	syscall.Close(l.wakeR)
	syscall.Close(l.wakeW)
	return syscall.Close(l.fd)
}

// Stop makes a running Serve return. It is safe to call more than once and
// from any goroutine.
func (l *Listener) Stop() {
	l.stopOnce.Do(func() {
		close(l.done)
		syscall.Write(l.wakeW, []byte{0})
	})
}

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

// Return finishes the paused call with value, without the kernel running
// it. It is how the supervisor answers a call it carried out itself: the
// decision and the effect are then the same act, which no amount of
// changing memory afterwards can separate.
func (l *Listener) Return(n *Notification, value int64) error {
	r := response{ID: n.ID, Val: value}
	return l.ioctl(ioctlNotifSend, unsafe.Pointer(&r))
}

// GiveFd installs fd in the paused target and finishes the call with the
// descriptor number as its result, both in one kernel operation.
//
// It is how the supervisor answers an open it performed itself: the process
// receives a descriptor for the file the policy was asked about, and the
// kernel never resolves a path of its own, so there is nothing to race.
// cloexec sets FD_CLOEXEC on the descriptor the process receives.
func (l *Listener) GiveFd(n *Notification, fd int, cloexec bool) error {
	a := addfd{ID: n.ID, Flags: addfdFlagSend, SrcFd: uint32(fd)}
	if cloexec {
		a.NewFdFlag = syscall.O_CLOEXEC
	}
	// SEND needs a target descriptor number to report; with SETFD unset the
	// kernel picks the lowest free one, as open would.
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(l.fd), ioctlNotifAddfd, uintptr(unsafe.Pointer(&a)))
	for errno == syscall.EINTR {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(l.fd), ioctlNotifAddfd, uintptr(unsafe.Pointer(&a)))
	}
	if errno != 0 {
		return fmt.Errorf("seccomp: add descriptor: %w", errno)
	}
	return nil
}

// BorrowFd duplicates one of the target's descriptors into this process, so
// the supervisor can act on the very object the paused call named — a
// socket, or a directory a path is relative to. The target is pinned by a
// pidfd before the notification is revalidated, which is what proves the
// descriptor came from the process that is paused and not from another one
// that reused its PID.
//
// The caller closes the returned descriptor. It refers to the same open
// file as the target's, so work done on it is work done on theirs.
func (l *Listener) BorrowFd(n *Notification, targetFd int) (int, error) {
	if targetFd < 0 {
		return -1, syscall.EBADF
	}
	fd, err := borrow(int(n.Pid), targetFd)
	if err != nil {
		return -1, err
	}
	if !l.Valid(n) {
		syscall.Close(fd)
		return -1, ErrGone
	}
	return fd, nil
}

// borrow duplicates descriptor targetFd out of thread tid.
//
// A notification names the thread that made the call, and plenty of calls
// come from threads: curl resolves names on one, so every borrow from it
// failed until this looked past the thread to its process. Descriptors
// belong to the process, and pidfd_open takes a process, so the fallback
// asks the thread's own group leader — after checking that the descriptor
// number means the same open file there, since a thread can in principle
// have been given a table of its own.
func borrow(tid, targetFd int) (int, error) {
	fd, err := sys.GetFD(tid, targetFd)
	if err == nil {
		return fd, nil
	}
	leader, lerr := threadGroupOf(tid)
	if lerr != nil || leader == tid {
		return -1, err
	}
	mine, err1 := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", tid, targetFd))
	theirs, err2 := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", leader, targetFd))
	if err1 != nil || err2 != nil {
		return -1, err
	}
	if mine != theirs {
		return -1, fmt.Errorf("descriptor %d of thread %d is not its process's: %q against %q",
			targetFd, tid, mine, theirs)
	}
	return sys.GetFD(leader, targetFd)
}

// threadGroupOf returns the process a thread belongs to.
func threadGroupOf(tid int) (int, error) {
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		if rest, ok := strings.CutPrefix(line, "Tgid:"); ok {
			return strconv.Atoi(strings.TrimSpace(rest))
		}
	}
	return 0, errors.New("no Tgid line in /proc status")
}

// Memory reads the address space of a paused target. Every read is followed
// by a validity check, so data from a target that was interrupted or exited
// (and whose PID may have been reused) is never returned.
type Memory struct {
	l *Listener
	n *Notification
	f *os.File
}

// OpenMemory opens n's target memory. Validating after the open, as
// seccomp_unotify(2) prescribes, proves the descriptor belongs to the target.
func (l *Listener) OpenMemory(n *Notification) (*Memory, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", n.Pid))
	if err != nil {
		return nil, fmt.Errorf("open target memory: %w", err)
	}
	if !l.Valid(n) {
		f.Close()
		return nil, ErrGone
	}
	return &Memory{l: l, n: n, f: f}, nil
}

// Close releases the memory descriptor.
func (m *Memory) Close() error { return m.f.Close() }

func (m *Memory) check() error {
	if !m.l.Valid(m.n) {
		return ErrGone
	}
	return nil
}

// Read copies n bytes from addr.
func (m *Memory) Read(addr uint64, n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("read %d bytes", n)
	}
	buf := make([]byte, n)
	if err := m.readFull(buf, addr); err != nil {
		return nil, err
	}
	return buf, m.check()
}

// ReadString copies a NUL-terminated string of at most max bytes.
func (m *Memory) ReadString(addr uint64, max int) (string, error) {
	s, err := m.readString(addr, max)
	if err != nil {
		return "", err
	}
	return s, m.check()
}

// ReadStrings copies a NULL-terminated array of string pointers (such as
// execve's argv), reading at most maxCount strings of at most maxLen bytes.
// truncated reports whether the array had more than maxCount entries.
func (m *Memory) ReadStrings(addr uint64, maxCount, maxLen int) (strs []string, truncated bool, err error) {
	var word [8]byte
	for i := 0; ; i++ {
		if i == maxCount {
			return strs, true, m.check()
		}
		if err := m.readFull(word[:], addr+uint64(8*i)); err != nil {
			return nil, false, err
		}
		p := binary.NativeEndian.Uint64(word[:])
		if p == 0 {
			return strs, false, m.check()
		}
		s, err := m.readString(p, maxLen)
		if err != nil {
			return nil, false, err
		}
		strs = append(strs, s)
	}
}

func (m *Memory) readString(addr uint64, max int) (string, error) {
	page := uint64(os.Getpagesize())
	var out []byte
	for len(out) < max {
		at := addr + uint64(len(out))
		// Read at most to the end of the current page: the next may be unmapped.
		buf := make([]byte, min(int(page-at%page), max-len(out)))
		k, err := m.f.ReadAt(buf, int64(at))
		if i := bytes.IndexByte(buf[:k], 0); i >= 0 {
			return string(append(out, buf[:i]...)), nil
		}
		out = append(out, buf[:k]...)
		if err != nil {
			return "", fmt.Errorf("read target memory: %w", err)
		}
	}
	return "", fmt.Errorf("string exceeds %d bytes", max)
}

// readFull reads len(buf) bytes at addr, splitting reads at page boundaries.
func (m *Memory) readFull(buf []byte, addr uint64) error {
	page := uint64(os.Getpagesize())
	for off := 0; off < len(buf); {
		at := addr + uint64(off)
		end := off + min(int(page-at%page), len(buf)-off)
		k, err := m.f.ReadAt(buf[off:end], int64(at))
		off += k
		if err != nil {
			return fmt.Errorf("read target memory: %w", err)
		}
	}
	return nil
}

// Verdict is the supervisor's decision for one paused call.
type Verdict struct {
	Allow bool
	Errno syscall.Errno // returned to the caller when Allow is false; default EPERM
	// Done says the supervisor carried the call out itself, with the
	// arguments it checked, and Value is what the caller gets back. The
	// kernel then never runs the call, so there is nothing left for the
	// calling process to change after the decision. Allow is ignored.
	Done  bool
	Value int64
	// Answered says the paused call has already been replied to — by
	// GiveFd, which installs a descriptor and answers in one operation.
	// Nothing further is sent.
	Answered bool
}

// maxDeciding bounds the decisions running at once. A decision can take a
// long time (a person answering a prompt), so they run on their own
// goroutines; this caps how many a runaway process can tie up, and the
// receive loop then applies backpressure.
const maxDeciding = 64

// Serve answers notifications with decide until Stop is called or every
// process using the filter has exited and been reaped.
//
// Decisions run concurrently, so a slow one cannot hold up the rest of the
// sandbox. decide may therefore be called from several goroutines at once.
func (l *Listener) Serve(decide func(*Notification) Verdict) error {
	slots := make(chan struct{}, maxDeciding)
	var running sync.WaitGroup
	defer running.Wait()

	return l.receiveLoop(func(n *Notification) {
		select {
		case slots <- struct{}{}:
		case <-l.done:
			// Every slot is busy and Serve is stopping: leave this call
			// paused rather than wait for a slot that may never come free.
			// Closing the listener fails it with ENOSYS, so the sandbox
			// still fails closed.
			return
		}
		running.Add(1)
		go func() {
			defer running.Done()
			defer func() { <-slots }()
			l.respond(n, decide(n))
		}()
	})
}

// respond sends the verdict for one notification. An answer the kernel no
// longer wants (the target was interrupted or exited) is not an error.
func (l *Listener) respond(n *Notification, v Verdict) {
	var err error
	if v.Answered {
		return
	}
	if v.Done {
		err = l.Return(n, v.Value)
	} else if v.Allow {
		err = l.Continue(n)
	} else {
		errno := v.Errno
		if errno == 0 {
			errno = syscall.EPERM
		}
		err = l.Deny(n, errno)
	}
	if err != nil && !errors.Is(err, syscall.ENOENT) {
		l.failOnce(fmt.Errorf("send response: %w", err))
	}
}

// failOnce records the first error that ends the loop and wakes it.
func (l *Listener) failOnce(err error) {
	l.errMu.Lock()
	if l.err == nil {
		l.err = err
	}
	l.errMu.Unlock()
	l.Stop()
}

func (l *Listener) receiveLoop(handle func(*Notification)) error {
	epfd, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return fmt.Errorf("epoll_create1: %w", err)
	}
	defer syscall.Close(epfd)

	for _, fd := range []int{l.fd, l.wakeR} {
		ev := syscall.EpollEvent{Events: syscall.EPOLLIN, Fd: int32(fd)}
		if err := syscall.EpollCtl(epfd, syscall.EPOLL_CTL_ADD, fd, &ev); err != nil {
			return fmt.Errorf("epoll_ctl: %w", err)
		}
	}

	events := make([]syscall.EpollEvent, 2)
	for {
		k, err := syscall.EpollWait(epfd, events, -1)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("epoll_wait: %w", err)
		}
		ready := false
		for _, ev := range events[:k] {
			switch {
			case int(ev.Fd) == l.wakeR:
				return l.stopError()
			case ev.Events&syscall.EPOLLIN != 0:
				ready = true
			default:
				return l.stopError() // EPOLLHUP: no sandboxed process is left
			}
		}
		if !ready {
			continue
		}

		n, err := l.Receive()
		if errors.Is(err, syscall.ENOENT) {
			continue // the target was interrupted or died before we received it
		}
		if err != nil {
			return fmt.Errorf("receive notification: %w", err)
		}
		handle(n)
	}
}

// stopError is the error that ended the loop, if a response failed.
func (l *Listener) stopError() error {
	l.errMu.Lock()
	defer l.errMu.Unlock()
	return l.err
}
