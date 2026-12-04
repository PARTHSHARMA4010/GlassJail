//go:build linux

// Package landlock confines a thread, and every program it later executes,
// using the kernel's Landlock LSM: filesystem access, TCP ports, and
// scoping of signals and abstract UNIX sockets.
package landlock

import (
	"fmt"
	"io/fs"
	"syscall"
	"unsafe"

	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// Filesystem access rights (linux/landlock.h).
const (
	AccessFSExecute    uint64 = 1 << 0
	AccessFSWriteFile  uint64 = 1 << 1
	AccessFSReadFile   uint64 = 1 << 2
	AccessFSReadDir    uint64 = 1 << 3
	AccessFSRemoveDir  uint64 = 1 << 4
	AccessFSRemoveFile uint64 = 1 << 5
	AccessFSMakeChar   uint64 = 1 << 6
	AccessFSMakeDir    uint64 = 1 << 7
	AccessFSMakeReg    uint64 = 1 << 8
	AccessFSMakeSock   uint64 = 1 << 9
	AccessFSMakeFifo   uint64 = 1 << 10
	AccessFSMakeBlock  uint64 = 1 << 11
	AccessFSMakeSym    uint64 = 1 << 12
	AccessFSRefer      uint64 = 1 << 13 // ABI 2
	AccessFSTruncate   uint64 = 1 << 14 // ABI 3
	AccessFSIoctlDev   uint64 = 1 << 15 // ABI 5
)

// FileRights are the filesystem rights that apply to non-directories.
const FileRights = AccessFSExecute | AccessFSWriteFile | AccessFSReadFile | AccessFSTruncate | AccessFSIoctlDev

// Network access rights (ABI 4).
const (
	AccessNetBindTCP    uint64 = 1 << 0
	AccessNetConnectTCP uint64 = 1 << 1
)

// Scopes (ABI 6): block IPC from the sandbox to processes outside it.
const (
	ScopeAbstractUnixSocket uint64 = 1 << 0
	ScopeSignal             uint64 = 1 << 1
)

const (
	rulePathBeneath      = 1        // LANDLOCK_RULE_PATH_BENEATH
	ruleNetPort          = 2        // LANDLOCK_RULE_NET_PORT
	createRulesetVersion = 1 << 0   // LANDLOCK_CREATE_RULESET_VERSION
	oPath                = 0x200000 // O_PATH (same value on amd64 and arm64)
)

// ABI returns the highest Landlock ABI version the kernel supports, or 0.
func ABI() int {
	v, _, errno := syscall.Syscall(sys.SysLandlockCreateRuleset, 0, 0, createRulesetVersion)
	if errno != 0 {
		return 0
	}
	return int(v)
}

// KnownABI is the highest Landlock version whose rights this package knows
// about. A kernel reporting more has gained restrictions GlassJail does not
// request — nothing breaks, but something it could enforce in the kernel is
// being decided in the supervisor instead, or not at all. A test fails when
// that happens, so the gap is noticed rather than silently inherited;
// guessing at the numbers of rights that cannot be tested here would be
// worse than not asking for them.
const KnownABI = 8

// FSRights returns every filesystem right known to ABI version abi.
func FSRights(abi int) uint64 {
	if abi < 1 {
		return 0
	}
	r := AccessFSMakeSym<<1 - 1 // ABI 1: execute through make-symlink
	if abi >= 2 {
		r |= AccessFSRefer
	}
	if abi >= 3 {
		r |= AccessFSTruncate
	}
	if abi >= 5 {
		r |= AccessFSIoctlDev
	}
	return r
}

// Attr selects what a ruleset restricts (struct landlock_ruleset_attr).
// Unhandled rights stay unrestricted; handled rights are denied unless a
// rule grants them. Kernels that know fewer fields accept the struct as
// long as the fields they don't know are zero.
type Attr struct {
	HandledFS  uint64
	HandledNet uint64 // ABI 4
	Scoped     uint64 // ABI 6
}

// pathBeneathAttr mirrors the packed struct landlock_path_beneath_attr; the
// kernel reads only its first 12 bytes, so Go's trailing padding is harmless.
type pathBeneathAttr struct {
	AllowedAccess uint64
	ParentFD      int32
}

// netPortAttr mirrors struct landlock_net_port_attr.
type netPortAttr struct {
	AllowedAccess uint64
	Port          uint64
}

// Ruleset is a set of allow rules under construction.
type Ruleset struct {
	fd        int
	handledFS uint64
}

// New creates a ruleset restricting what a selects.
func New(a Attr) (*Ruleset, error) {
	fd, _, errno := syscall.Syscall(sys.SysLandlockCreateRuleset, uintptr(unsafe.Pointer(&a)), unsafe.Sizeof(a), 0)
	if errno != 0 {
		return nil, fmt.Errorf("landlock: create ruleset: %w", errno)
	}
	return &Ruleset{fd: int(fd), handledFS: a.HandledFS}, nil
}

// AllowPath grants access to path and everything beneath it. Rights the
// ruleset doesn't handle, and directory-only rights when path is not a
// directory, are dropped. A missing path yields an error wrapping
// fs.ErrNotExist.
func (r *Ruleset) AllowPath(path string, access uint64) error {
	pfd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &fs.PathError{Op: "landlock: open", Path: path, Err: err}
	}
	defer syscall.Close(pfd)

	var st syscall.Stat_t
	if err := syscall.Fstat(pfd, &st); err != nil {
		return &fs.PathError{Op: "landlock: stat", Path: path, Err: err}
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		access &= FileRights
	}
	access &= r.handledFS
	if access == 0 {
		return nil
	}

	attr := pathBeneathAttr{AllowedAccess: access, ParentFD: int32(pfd)}
	if _, _, errno := syscall.Syscall6(sys.SysLandlockAddRule, uintptr(r.fd), rulePathBeneath, uintptr(unsafe.Pointer(&attr)), 0, 0, 0); errno != 0 {
		return fmt.Errorf("landlock: allow %s: %w", path, errno)
	}
	return nil
}

// AllowPort grants TCP access (AccessNet*) to port. The ruleset must handle
// those network rights (ABI 4).
func (r *Ruleset) AllowPort(port uint16, access uint64) error {
	attr := netPortAttr{AllowedAccess: access, Port: uint64(port)}
	if _, _, errno := syscall.Syscall6(sys.SysLandlockAddRule, uintptr(r.fd), ruleNetPort, uintptr(unsafe.Pointer(&attr)), 0, 0, 0); errno != 0 {
		return fmt.Errorf("landlock: allow port %d: %w", port, errno)
	}
	return nil
}

// RestrictSelf confines the calling thread, and every program it executes
// afterwards, to the ruleset. It cannot be undone. The thread must already
// have no_new_privs, and the caller should hold runtime.LockOSThread.
func (r *Ruleset) RestrictSelf() error {
	if _, _, errno := syscall.Syscall(sys.SysLandlockRestrictSelf, uintptr(r.fd), 0, 0); errno != 0 {
		return fmt.Errorf("landlock: restrict self: %w", errno)
	}
	return nil
}

// Close releases the ruleset descriptor. Restrictions already applied stay.
func (r *Ruleset) Close() error { return syscall.Close(r.fd) }
