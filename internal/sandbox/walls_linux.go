//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/PARTHSHARMA4010/GlassJail/internal/landlock"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// StandardDevices are the device files every confined command may use,
// whatever the policy says. Deciding file operations needs the same list,
// so it comes from here rather than being written twice.
func StandardDevices() []PathRule { return slices.Clone(deviceRules) }

// deviceRules are granted to every confined command: devices nearly every
// program opens. Missing ones are skipped.
var deviceRules = []PathRule{
	{"/dev/null", AccessDevice},
	{"/dev/zero", AccessDevice},
	{"/dev/full", AccessDevice},
	{"/dev/random", AccessDevice},
	{"/dev/urandom", AccessDevice},
	{"/dev/tty", AccessDevice},
	{"/dev/ptmx", AccessDevice},
	{"/dev/pts", AccessDevice},
}

// applyWalls confines the calling thread, and everything it executes, to w.
// Every filesystem right the kernel knows is restricted, so anything not
// granted is denied. On kernels with Landlock ABI 6+, signals and abstract
// UNIX sockets cannot reach processes outside the sandbox.
func applyWalls(w *Walls) error {
	abi := landlock.ABI()
	if abi < 1 {
		return errors.New("Landlock is not available on this kernel (see `glassjail doctor`)")
	}
	attr := landlock.Attr{HandledFS: landlock.FSRights(abi)}
	if w.RestrictNetwork {
		if abi < 4 {
			return fmt.Errorf("the policy restricts TCP ports, which needs Landlock ABI 4 (this kernel has %d)", abi)
		}
		attr.HandledNet = landlock.AccessNetBindTCP | landlock.AccessNetConnectTCP
	}
	if abi >= 6 {
		attr.Scoped = landlock.ScopeAbstractUnixSocket | landlock.ScopeSignal
	}

	rs, err := landlock.New(attr)
	if err != nil {
		return err
	}
	defer rs.Close()

	for _, rule := range append(append([]PathRule(nil), deviceRules...), w.Paths...) {
		if err := rs.AllowPath(rule.Path, fsAccess(rule.Access)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if w.RestrictNetwork {
		for _, port := range w.Connect {
			if err := rs.AllowPort(port, landlock.AccessNetConnectTCP); err != nil {
				return err
			}
		}
		for _, port := range w.Bind {
			if err := rs.AllowPort(port, landlock.AccessNetBindTCP); err != nil {
				return err
			}
		}
	}
	if err := sys.SetNoNewPrivs(); err != nil {
		return err
	}
	return rs.RestrictSelf()
}

// fsAccess maps Access to Landlock filesystem rights. Rights the kernel
// doesn't know are dropped by Ruleset.AllowPath.
func fsAccess(a Access) uint64 {
	const read = landlock.AccessFSReadFile | landlock.AccessFSReadDir
	var r uint64
	if a&AccessRead != 0 {
		r |= read
	}
	if a&AccessExecute != 0 {
		r |= read | landlock.AccessFSExecute
	}
	if a&AccessWrite != 0 {
		r |= read | landlock.AccessFSWriteFile | landlock.AccessFSTruncate |
			landlock.AccessFSMakeReg | landlock.AccessFSMakeDir | landlock.AccessFSMakeSym |
			landlock.AccessFSMakeSock | landlock.AccessFSMakeFifo |
			landlock.AccessFSRemoveFile | landlock.AccessFSRemoveDir | landlock.AccessFSRefer
	}
	if a&AccessDevice != 0 {
		r |= read | landlock.AccessFSWriteFile | landlock.AccessFSIoctlDev
	}
	return r
}
