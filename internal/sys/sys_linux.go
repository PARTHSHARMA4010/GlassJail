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

const (
	SysCloseRange = 436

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
