//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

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

// fileAct is what a call does, when its number is not enough to say: an
// architecture may not have a call at all, and two calls can share a kind.
type fileAct int

const (
	actOpen fileAct = iota // returns a descriptor for the path
	actUnlink
	actRename
	actLink
	actSymlink
	actMkdir
	actTruncate
)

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
	// act is what the call does, which is how the supervisor knows how to
	// perform it itself rather than letting the kernel resolve the path a
	// second time.
	act fileAct
	// modeArg holds the mode for a file this call may create, or -1.
	modeArg int
}

// fileSyscalls lists every call that can change what a path holds. Numbers
// of -1 mark calls this architecture does not have; TestFileSyscallNumbers
// checks the rest against the running kernel.
var fileSyscalls = []fileSyscall{
	{nr: sys.SysOpenat, kind: FileWrite, act: actOpen, dirfdArg: 0, pathArg: 1, secondDirfdArg: -1, secondPathArg: -1, flagsArg: 2, modeArg: 3},
	// openat2 is not here on purpose. Its flags and its own resolution
	// rules live in memory the calling process can change, so neither the
	// decision nor a faithful re-run of the call can be based on them; it
	// is refused outright while files are watched (sys.FileBypassSyscalls).
	{nr: sys.SysOpen, kind: FileWrite, act: actOpen, dirfdArg: -1, pathArg: 0, secondDirfdArg: -1, secondPathArg: -1, flagsArg: 1, modeArg: 2},
	{nr: sys.SysCreat, kind: FileWrite, act: actOpen, dirfdArg: -1, pathArg: 0, secondDirfdArg: -1, secondPathArg: -1, flagsArg: -1, modeArg: 1},
	{nr: sys.SysTruncate, kind: FileTruncate, act: actTruncate, dirfdArg: -1, pathArg: 0, secondDirfdArg: -1, secondPathArg: -1, flagsArg: -1, modeArg: -1},
	{nr: sys.SysUnlinkat, kind: FileDelete, act: actUnlink, dirfdArg: 0, pathArg: 1, secondDirfdArg: -1, secondPathArg: -1, flagsArg: -1, modeArg: -1},
	{nr: sys.SysUnlink, kind: FileDelete, act: actUnlink, dirfdArg: -1, pathArg: 0, secondDirfdArg: -1, secondPathArg: -1, flagsArg: -1, modeArg: -1},
	// rmdir is the one legacy call that removes a directory outright; on
	// architectures without it, unlinkat carries AT_REMOVEDIR instead.
	{nr: sys.SysRmdir, kind: FileDelete, act: actUnlink, dirfdArg: -1, pathArg: 0, secondDirfdArg: -1, secondPathArg: -1, flagsArg: -1, modeArg: -1},
	{nr: sys.SysRenameat, kind: FileRename, act: actRename, dirfdArg: 2, pathArg: 3, secondDirfdArg: 0, secondPathArg: 1, flagsArg: -1, modeArg: -1},
	{nr: sys.SysRenameat2, kind: FileRename, act: actRename, dirfdArg: 2, pathArg: 3, secondDirfdArg: 0, secondPathArg: 1, flagsArg: -1, modeArg: -1},
	{nr: sys.SysRename, kind: FileRename, act: actRename, dirfdArg: -1, pathArg: 1, secondDirfdArg: -1, secondPathArg: 0, flagsArg: -1, modeArg: -1},
	{nr: sys.SysLinkat, kind: FileLink, act: actLink, dirfdArg: 2, pathArg: 3, secondDirfdArg: 0, secondPathArg: 1, flagsArg: -1, modeArg: -1},
	{nr: sys.SysLink, kind: FileLink, act: actLink, dirfdArg: -1, pathArg: 1, secondDirfdArg: -1, secondPathArg: 0, flagsArg: -1, modeArg: -1},
	// symlinkat's target is just text, so only the link's own path matters.
	{nr: sys.SysSymlinkat, kind: FileLink, act: actSymlink, dirfdArg: 1, pathArg: 2, secondDirfdArg: -1, secondPathArg: -1, flagsArg: -1, modeArg: -1},
	{nr: sys.SysSymlink, kind: FileLink, act: actSymlink, dirfdArg: -1, pathArg: 1, secondDirfdArg: -1, secondPathArg: -1, flagsArg: -1, modeArg: -1},
	{nr: sys.SysMkdirat, kind: FileCreateDir, act: actMkdir, dirfdArg: 0, pathArg: 1, secondDirfdArg: -1, secondPathArg: -1, flagsArg: -1, modeArg: 2},
	{nr: sys.SysMkdir, kind: FileCreateDir, act: actMkdir, dirfdArg: -1, pathArg: 0, secondDirfdArg: -1, secondPathArg: -1, flagsArg: -1, modeArg: 1},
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
	if call.modeArg >= 0 {
		op.Mode = uint32(n.Data.Args[call.modeArg])
	}
	switch {
	case call.flagsArg >= 0:
		op.Flags = uint32(n.Data.Args[call.flagsArg])
		// The kernel filter should not have sent a read-only open, but
		// deciding it here too means a mistake in the filter costs speed
		// rather than breaking every program that loads a library. The
		// flags come from a register, which nothing can change between the
		// filter's test, this read, and the call continuing.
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

// Flags and resolve bits the supervisor needs when it performs an open
// itself. openat2's struct is the only interface that takes RESOLVE_*.
//
// The flags that differ between architectures (O_DIRECTORY and O_NOFOLLOW
// are not the same number on arm64 as on x86-64) come from the standard
// library, which has the right ones for the build. Only the bits that are
// the same everywhere are written out here.
const (
	// oTmpfile is __O_TMPFILE, the bit that marks an unnamed temporary
	// file. O_TMPFILE itself includes O_DIRECTORY and so differs by
	// architecture; this bit does not.
	oTmpfile = 0o20000000
	oPathFd  = 0o10000000 // O_PATH

	// resolveNoSymlinks refuses every symbolic link in the path. The
	// supervisor opens a path it has already resolved, so there should be
	// none left: one appearing means a component changed since the policy
	// saw it, and that is exactly what must not be followed.
	resolveNoSymlinks = 0x04
)

// openHow mirrors struct open_how, openat2's argument.
type openHow struct {
	Flags   uint64
	Mode    uint64
	Resolve uint64
}

// openFor performs an open the policy allowed, in the supervisor, and hands
// the descriptor to the paused process.
//
// This is what turns an approval into a boundary. Letting the kernel run
// the call means the kernel resolves the path a second time, from memory
// the process can rewrite and through symbolic links it can replace, so
// the file that ends up open need not be the file that was judged. Here
// the path is the one the supervisor resolved and checked, symbolic links
// are refused outright, and the process receives a descriptor rather than a
// second chance.
func openFor(l *seccomp.Listener, n *seccomp.Notification, op FileOp) (seccomp.Verdict, error) {
	if op.Resolved == "" {
		return seccomp.Verdict{}, errors.New("the path could not be resolved")
	}
	// openat2 refuses a mode on an open that cannot create a file, where
	// open would have ignored it, so pass one only where it means
	// something — and apply the caller's umask, since open would have
	// applied theirs and the supervisor's is its own.
	var mode uint32
	if op.Flags&oCreat != 0 || op.Flags&oTmpfile != 0 {
		mode = op.Mode
		if umask, err := umaskOf(op.Pid); err == nil {
			mode &^= umask
		}
	}
	// Our copy is close-on-exec; what the process receives takes its flags
	// from what it asked for.
	fd, err := openResolved(op.Resolved, int(op.Flags)|syscall.O_CLOEXEC, mode)
	if err != nil {
		// No such file, no permission, a directory where a file was
		// wanted: the process gets the answer it would have got itself. A
		// symbolic link where the resolved path had none means a component
		// changed after the policy saw it, and failed() refuses that.
		return failed(err)
	}
	defer syscall.Close(fd)
	if err := l.GiveFd(n, fd, op.Flags&syscall.O_CLOEXEC != 0); err != nil {
		return seccomp.Verdict{}, err
	}
	return seccomp.Verdict{Answered: true}, nil
}

// umaskOf reads a process's file-creation mask, which only it knows and
// which open would otherwise apply on its behalf.
func umaskOf(pid int) (uint32, error) {
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		if rest, ok := strings.CutPrefix(line, "Umask:"); ok {
			v, err := strconv.ParseUint(strings.TrimSpace(rest), 8, 32)
			if err != nil {
				return 0, err
			}
			return uint32(v), nil
		}
	}
	return 0, errors.New("no Umask line in /proc status")
}
