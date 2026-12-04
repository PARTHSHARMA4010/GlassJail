//go:build linux

// Package landlock confines a thread, and every program it later executes,
// to an allowlist of filesystem paths using the kernel's Landlock LSM.
package landlock

import (
	"fmt"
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
	AccessFSRefer      uint64 = 1 << 13
	AccessFSTruncate   uint64 = 1 << 14
	AccessFSIoctlDev   uint64 = 1 << 15
)

const (
	rulePathBeneath = 1        // LANDLOCK_RULE_PATH_BENEATH
	oPath           = 0x200000 // O_PATH (same value on amd64 and arm64)
)

// rulesetAttr mirrors struct landlock_ruleset_attr. Kernels that know fewer
// fields accept it as long as the unknown trailing fields are zero.
type rulesetAttr struct {
	HandledAccessFS  uint64
	HandledAccessNet uint64
	Scoped           uint64
}

// pathBeneathAttr mirrors the packed struct landlock_path_beneath_attr; the
// kernel reads only its first 12 bytes, so Go's trailing padding is harmless.
type pathBeneathAttr struct {
	AllowedAccess uint64
	ParentFD      int32
}

// Ruleset is a set of allow rules under construction.
type Ruleset struct {
	fd int
}

// New creates a ruleset that restricts the given access rights. Rights not in
// handledFS stay unrestricted; rights in it are denied unless a rule grants them.
func New(handledFS uint64) (*Ruleset, error) {
	attr := rulesetAttr{HandledAccessFS: handledFS}
	fd, _, errno := syscall.Syscall(sys.SysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return nil, fmt.Errorf("landlock: create ruleset: %w", errno)
	}
	return &Ruleset{fd: int(fd)}, nil
}

// AllowPath grants access to path and everything beneath it. For a regular
// file, access must not include directory-only rights (ReadDir, Make*, Remove*).
func (r *Ruleset) AllowPath(path string, access uint64) error {
	pfd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("landlock: open %s: %w", path, err)
	}
	defer syscall.Close(pfd)

	attr := pathBeneathAttr{AllowedAccess: access, ParentFD: int32(pfd)}
	if _, _, errno := syscall.Syscall6(sys.SysLandlockAddRule, uintptr(r.fd), rulePathBeneath, uintptr(unsafe.Pointer(&attr)), 0, 0, 0); errno != 0 {
		return fmt.Errorf("landlock: allow %s: %w", path, errno)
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
