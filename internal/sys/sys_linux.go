//go:build linux

// Package sys holds the raw Linux system-call plumbing GlassJail needs
// beyond the standard library's syscall package.
package sys

import (
	"fmt"
	"syscall"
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

const prSetNoNewPrivs = 38 // PR_SET_NO_NEW_PRIVS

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
