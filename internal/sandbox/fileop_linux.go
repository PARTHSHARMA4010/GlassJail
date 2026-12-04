//go:build linux

package sandbox

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/PARTHSHARMA4010/GlassJail/internal/seccomp"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// Open flags that mean a call intends to change a file. A read-only open
// has none of them, which is how the kernel filter skips the great many
// opens a build does to read files (see seccomp.Trap).
const (
	oWronly = 0o1
	oRdwr   = 0o2
	oCreat  = 0o100
	oTrunc  = 0o1000
	oAppend = 0o2000

	writeIntent = oWronly | oRdwr | oCreat | oTrunc | oAppend
)

const maxFilePath = 4096

// fileSyscall describes where a call keeps the path it acts on.
type fileSyscall struct {
	nr   int
	kind string
	// dirfdArg holds a directory descriptor the path is relative to, or -1
	// when the call has none.
	dirfdArg int
	pathArg  int
	// secondDirfdArg and secondPathArg locate the other path of a rename
	// or link; secondPathArg is -1 when the call has only one.
	secondDirfdArg int
	secondPathArg  int
	// flagsArg holds open flags, or -1. When set, the kernel filter is
	// told to intercept the call only when those flags mean a change.
	flagsArg int
}

// fileSyscalls lists every call that can change what a path holds. Numbers
// of -1 mark calls this architecture does not have; TestFileSyscallNumbers
// checks the rest against the running kernel.
var fileSyscalls = []fileSyscall{
	{sys.SysOpenat, FileWrite, 0, 1, -1, -1, 2},
	// openat2 keeps its flags in a struct, so every call is intercepted
	// and the flags are read from the process's memory.
	{sys.SysOpenat2, FileWrite, 0, 1, -1, -1, -1},
	{sys.SysOpen, FileWrite, -1, 0, -1, -1, 1},
	{sys.SysCreat, FileWrite, -1, 0, -1, -1, -1},
	{sys.SysTruncate, FileTruncate, -1, 0, -1, -1, -1},
	{sys.SysUnlinkat, FileDelete, 0, 1, -1, -1, -1},
	{sys.SysUnlink, FileDelete, -1, 0, -1, -1, -1},
	{sys.SysRenameat, FileRename, 2, 3, 0, 1, -1},
	{sys.SysRenameat2, FileRename, 2, 3, 0, 1, -1},
	{sys.SysRename, FileRename, -1, 1, -1, 0, -1},
	{sys.SysLinkat, FileLink, 2, 3, 0, 1, -1},
	{sys.SysLink, FileLink, -1, 1, -1, 0, -1},
	// symlinkat's target is just text, so only the link's own path matters.
	{sys.SysSymlinkat, FileLink, 1, 2, -1, -1, -1},
	{sys.SysSymlink, FileLink, -1, 1, -1, -1, -1},
	{sys.SysMkdirat, FileCreateDir, 0, 1, -1, -1, -1},
	{sys.SysMkdir, FileCreateDir, -1, 0, -1, -1, -1},
}

// fileTraps returns the traps the kernel filter needs to see every file
// change, and the table to interpret them.
func fileTraps() ([]seccomp.Trap, map[int32]fileSyscall) {
	var traps []seccomp.Trap
	byNr := map[int32]fileSyscall{}
	for _, c := range fileSyscalls {
		if c.nr < 0 {
			continue // not on this architecture
		}
		trap := seccomp.Trap{Nr: uint32(c.nr)}
		if c.flagsArg >= 0 {
			trap.Test, trap.ArgIndex, trap.Mask = seccomp.TestAnyBits, c.flagsArg, writeIntent
		}
		traps = append(traps, trap)
		byNr[int32(c.nr)] = c
	}
	return traps, byNr
}

// openHowFlags is the size and layout of the first field of struct
// open_how, which carries openat2's flags.
const openHowFlagsSize = 8

// describeFileOp reads what a paused file call is trying to do.
func describeFileOp(l *seccomp.Listener, n *seccomp.Notification, call fileSyscall) (FileOp, error) {
	op := FileOp{Pid: int(n.Pid), Kind: call.kind}

	mem, err := l.OpenMemory(n)
	if err != nil {
		return op, err
	}
	defer mem.Close()

	op.Path, err = mem.ReadString(n.Data.Args[call.pathArg], maxFilePath)
	if err != nil {
		return op, err
	}
	if call.secondPathArg >= 0 {
		if op.OtherPath, err = mem.ReadString(n.Data.Args[call.secondPathArg], maxFilePath); err != nil {
			return op, err
		}
	}
	switch {
	case call.flagsArg >= 0:
		op.Flags = uint32(n.Data.Args[call.flagsArg])
		// The kernel filter should not have sent a read-only open, but
		// deciding it here too means a mistake in the filter costs speed
		// rather than breaking every program that loads a library.
		op.ReadOnly = op.Flags&writeIntent == 0
	case call.nr == sys.SysOpenat2:
		raw, err := mem.Read(n.Data.Args[2], openHowFlagsSize)
		if err != nil {
			return op, err
		}
		op.Flags = uint32(binary.LittleEndian.Uint64(raw))
		op.ReadOnly = op.Flags&writeIntent == 0
	case call.kind == FileWrite:
		op.Flags = oCreat | oTrunc | oWronly // creat always writes
	}

	proc := fmt.Sprintf("/proc/%d", n.Pid)
	cwd, _ := os.Readlink(proc + "/cwd")
	op.Resolved = resolveAt(proc, dirfdOf(n, call.dirfdArg), op.Path, cwd)
	if call.secondPathArg >= 0 {
		op.OtherResolved = resolveAt(proc, dirfdOf(n, call.secondDirfdArg), op.OtherPath, cwd)
	}
	if !l.Valid(n) {
		return op, seccomp.ErrGone
	}
	return op, nil
}

// dirfdOf returns the directory descriptor an argument holds, or AT_FDCWD
// when the call has none.
func dirfdOf(n *seccomp.Notification, arg int) int {
	if arg < 0 {
		return atFDCWD
	}
	return int(int32(n.Data.Args[arg]))
}

// resolveAt makes path absolute, interpreting a relative one against a
// directory descriptor or the process's working directory, and following
// symbolic links as the kernel will. The final component is resolved only
// when it exists, since a call may be creating it.
func resolveAt(proc string, dirfd int, path, cwd string) string {
	abs := resolvePath(proc, dirfd, path, cwd)
	if abs == "" {
		return ""
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	// The path itself does not exist yet; resolve its directory instead, so
	// a link in the way of the parent is still followed.
	dir, base := filepath.Split(abs)
	if real, err := filepath.EvalSymlinks(strings.TrimSuffix(dir, "/")); err == nil {
		return filepath.Join(real, base)
	}
	return abs
}
