//go:build linux

// Package sys holds the raw Linux system-call plumbing GlassJail needs
// beyond the standard library's syscall package.
package sys

import (
	"fmt"
	"syscall"
	"unsafe"
)

// System calls added after the unified syscall table share one number on
// every architecture.
const (
	SysPidfdOpen             = 434
	SysPidfdGetfd            = 438
	SysLandlockCreateRuleset = 444
	SysLandlockAddRule       = 445
	SysLandlockRestrictSelf  = 446
)

// BypassSyscalls are calls that would let a process do watched work
// unwatched, and so are refused outright while anything is being watched.
//
// io_uring is the one that matters: a program submits file and network
// operations through a shared queue, and the kernel carries them out
// without those operations passing through a seccomp filter. Every
// protection that works by watching calls would be beside the point if a
// program could simply ask io_uring instead. Refused with the error a
// kernel without io_uring gives, so libraries fall back to ordinary calls.
var BypassSyscalls = []uint32{
	SysIoUringSetup,
	SysIoUringEnter,
	SysIoUringRegister,
}

// FileBypassSyscalls are refused while file operations are watched.
//
// openat2 is the only call that keeps its open flags in memory rather than
// in a register. A decision made by reading them is not sound: the kernel
// reads the struct again when the call is allowed to continue, and another
// thread can change it in between — so a call that showed itself as a
// harmless read could become a write to a protected path, with nothing
// recorded. Registers cannot be changed that way, so every other call's
// flags can be trusted. Refused with the error a kernel too old to have it
// gives, which is what its callers check for before falling back to openat.
var FileBypassSyscalls = []uint32{SysOpenat2}

const (
	SysCloseRange = 436

	// Numbers assigned after the architectures were unified, so they are
	// the same everywhere.
	SysIoUringSetup    = 425
	SysIoUringEnter    = 426
	SysIoUringRegister = 427

	prSetChildSubreaper = 36     // PR_SET_CHILD_SUBREAPER
	prSetNoNewPrivs     = 38     // PR_SET_NO_NEW_PRIVS
	closeRangeCloexec   = 1 << 2 // CLOSE_RANGE_CLOEXEC
)

// SetChildSubreaper makes orphaned descendants of this process become its
// children instead of init's, so it can find and reap them.
func SetChildSubreaper() error {
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_CHILD_SUBREAPER): %w", errno)
	}
	return nil
}

const (
	pPID    = 1          // P_PID
	wExited = 4          // WEXITED
	wNoWait = 0x01000000 // WNOWAIT
)

// WaitExited blocks until child process pid has exited, without reaping it,
// so a later wait still collects its status. It returns ECHILD if the child
// was already reaped.
func WaitExited(pid int) error {
	var info [128]byte // siginfo_t
	for {
		_, _, errno := syscall.Syscall6(SysWaitid, pPID, uintptr(pid), uintptr(unsafe.Pointer(&info[0])), wExited|wNoWait, 0, 0)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

// CloseOnExecFrom marks every descriptor numbered first or higher
// close-on-exec (close_range, Linux 5.11+).
func CloseOnExecFrom(first int) error {
	if _, _, errno := syscall.Syscall(SysCloseRange, uintptr(first), uintptr(^uint32(0)), closeRangeCloexec); errno != 0 {
		return fmt.Errorf("close_range: %w", errno)
	}
	return nil
}

// SetNoNewPrivs makes the calling thread, and every program it executes,
// unable to gain privileges (setuid binaries, file capabilities).
// Landlock and unprivileged seccomp filters both require it.
func SetNoNewPrivs() error {
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}
	return nil
}

// GetFD duplicates file descriptor targetFD out of process pid into the
// calling process (pidfd_open + pidfd_getfd, Linux 5.6+). The new
// descriptor is close-on-exec.
func GetFD(pid, targetFD int) (int, error) {
	pidfd, _, errno := syscall.Syscall(SysPidfdOpen, uintptr(pid), 0, 0)
	if errno != 0 {
		return -1, fmt.Errorf("pidfd_open(%d): %w", pid, errno)
	}
	defer syscall.Close(int(pidfd))

	fd, _, errno := syscall.Syscall(SysPidfdGetfd, pidfd, uintptr(targetFD), 0)
	if errno != 0 {
		return -1, fmt.Errorf("pidfd_getfd(%d, %d): %w", pid, targetFD, errno)
	}
	return int(fd), nil
}
