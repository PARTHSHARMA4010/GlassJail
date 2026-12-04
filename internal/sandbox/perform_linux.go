//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/PARTHSHARMA4010/GlassJail/internal/seccomp"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// Flags of the *at calls, from the kernel headers.
const (
	atRemoveDir = 0x200
	atEmptyPath = 0x1000
)

// performFileOp carries out a file operation the policy allowed, in the
// supervisor, on the paths it checked.
//
// Everything here exists for one reason: a path the kernel resolves a
// second time need not be the path that was judged. Each operation is
// performed against a descriptor for the directory the policy saw, by the
// name within it, with symbolic links refused — so there is no second
// resolution to subvert. The process gets the same result it would have
// got, including the error when there is one.
func performFileOp(l *seccomp.Listener, n *seccomp.Notification, op FileOp, call fileSyscall) (seccomp.Verdict, error) {
	if op.Resolved == "" {
		return seccomp.Verdict{}, errors.New("the path could not be resolved")
	}
	if call.act == actOpen {
		return openFor(l, n, op)
	}
	// Everything else names a file within a directory. Opening that
	// directory first, with symbolic links refused, is what pins the
	// operation to the place the policy saw.
	dir, base, err := openDirOf(op.Resolved)
	if err != nil {
		return failed(err)
	}
	defer syscall.Close(dir)

	switch call.act {
	case actUnlink:
		flags := 0
		switch call.nr {
		case sys.SysUnlinkat:
			flags = int(int32(n.Data.Args[2]))
		case sys.SysRmdir:
			flags = atRemoveDir
		}
		return done(unlinkat(dir, base, flags))

	case actRename:
		from, fromBase, err := openDirOf(op.OtherResolved)
		if err != nil {
			return failed(err)
		}
		defer syscall.Close(from)
		flags := 0
		if call.nr == sys.SysRenameat2 {
			flags = int(int32(n.Data.Args[4]))
		}
		return done(renameat2(from, fromBase, dir, base, flags))

	case actLink:
		flags := 0
		if call.nr == sys.SysLinkat {
			flags = int(int32(n.Data.Args[4]))
		}
		if flags&atEmptyPath != 0 {
			// The source is a descriptor, not a path: the usual way to
			// give an O_TMPFILE a name. Borrowing it links the very file
			// the process meant, with no path to resolve at all.
			src, err := l.BorrowFd(n, int(int32(n.Data.Args[0])))
			if err != nil {
				return seccomp.Verdict{}, err
			}
			defer syscall.Close(src)
			return done(linkat(src, "", dir, base, atEmptyPath))
		}
		from, fromBase, err := openDirOf(op.OtherResolved)
		if err != nil {
			return failed(err)
		}
		defer syscall.Close(from)
		// The source path was resolved before it was judged, so the link
		// is made to what the policy saw. For a source that is itself a
		// symbolic link that means its target, which is the stricter of
		// the two readings.
		return done(linkat(from, fromBase, dir, base, 0))

	case actSymlink:
		target, err := symlinkTarget(l, n)
		if err != nil {
			return seccomp.Verdict{}, err
		}
		return done(symlinkat(target, dir, base))

	case actMkdir:
		mode := op.Mode
		if umask, err := umaskOf(op.Pid); err == nil {
			mode &^= umask
		}
		return done(mkdirat(dir, base, mode))

	case actTruncate:
		fd, err := openResolved(op.Resolved, syscall.O_WRONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return failed(err)
		}
		defer syscall.Close(fd)
		return done(syscall.Ftruncate(fd, int64(n.Data.Args[1])))
	}
	// Unreachable while every row of the table names an action, which a
	// test checks. Letting the kernel run the call would mean an approval
	// that is only a statement about what was asked for.
	return seccomp.Verdict{}, fmt.Errorf("no supervisor-side form for syscall %d", call.nr)
}

// done turns the result of a performed operation into the answer the
// process receives: zero, or the error the call itself would have given.
func done(err error) (seccomp.Verdict, error) {
	if err == nil {
		return seccomp.Verdict{Done: true}, nil
	}
	return failed(err)
}

// failed reports an operation the supervisor could not carry out. A symbolic
// link where the resolved path had none means a component changed after the
// policy saw it, which is refused rather than followed.
func failed(err error) (seccomp.Verdict, error) {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return seccomp.Verdict{}, err
	}
	if errno == syscall.ELOOP {
		errno = syscall.EACCES
	}
	return seccomp.Verdict{Allow: false, Errno: errno}, nil
}

// openDirOf opens the directory holding path, refusing symbolic links, and
// returns it with the final name. Operations then name a file within a
// directory that cannot be swapped underneath them.
func openDirOf(path string) (fd int, base string, err error) {
	if path == "" {
		return -1, "", syscall.ENOENT
	}
	dir, base := filepath.Split(path)
	fd, err = openResolved(filepath.Clean(dir), oPathFd|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", err
	}
	return fd, base, nil
}

// openResolved opens a path the supervisor has already resolved, refusing
// every symbolic link: there should be none left in it, and one appearing
// means a component changed since the policy saw the path.
func openResolved(path string, flags int, mode uint32) (int, error) {
	how := openHow{Flags: uint64(flags), Mode: uint64(mode), Resolve: resolveNoSymlinks}
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return -1, err
	}
	dirfd := atFDCWD
	fd, _, errno := syscall.Syscall6(uintptr(sys.SysOpenat2), uintptr(dirfd),
		uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&how)), unsafe.Sizeof(how), 0, 0)
	runtime.KeepAlive(p)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

// symlinkTarget reads the text a symlink is to contain. It is only text:
// nothing resolves it, so there is nothing in it to check.
func symlinkTarget(l *seccomp.Listener, n *seccomp.Notification) (string, error) {
	mem, err := l.OpenMemory(n)
	if err != nil {
		return "", err
	}
	defer mem.Close()
	return mem.ReadString(n.Data.Args[0], maxFilePath)
}

func unlinkat(dirfd int, name string, flags int) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(syscall.SYS_UNLINKAT, uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(flags))
	runtime.KeepAlive(p)
	return nilOr(errno)
}

func renameat2(fromDir int, from string, toDir int, to string, flags int) error {
	fromP, err := syscall.BytePtrFromString(from)
	if err != nil {
		return err
	}
	toP, err := syscall.BytePtrFromString(to)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(uintptr(sys.SysRenameat2), uintptr(fromDir), uintptr(unsafe.Pointer(fromP)),
		uintptr(toDir), uintptr(unsafe.Pointer(toP)), uintptr(flags), 0)
	runtime.KeepAlive(fromP)
	runtime.KeepAlive(toP)
	return nilOr(errno)
}

func linkat(fromDir int, from string, toDir int, to string, flags int) error {
	fromP, err := syscall.BytePtrFromString(from)
	if err != nil {
		return err
	}
	toP, err := syscall.BytePtrFromString(to)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(uintptr(sys.SysLinkat), uintptr(fromDir), uintptr(unsafe.Pointer(fromP)),
		uintptr(toDir), uintptr(unsafe.Pointer(toP)), uintptr(flags), 0)
	runtime.KeepAlive(fromP)
	runtime.KeepAlive(toP)
	return nilOr(errno)
}

func symlinkat(target string, dirfd int, name string) error {
	targetP, err := syscall.BytePtrFromString(target)
	if err != nil {
		return err
	}
	nameP, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(uintptr(sys.SysSymlinkat), uintptr(unsafe.Pointer(targetP)),
		uintptr(dirfd), uintptr(unsafe.Pointer(nameP)))
	runtime.KeepAlive(targetP)
	runtime.KeepAlive(nameP)
	return nilOr(errno)
}

func mkdirat(dirfd int, name string, mode uint32) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(uintptr(sys.SysMkdirat), uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(mode))
	runtime.KeepAlive(p)
	return nilOr(errno)
}

func nilOr(errno syscall.Errno) error {
	if errno == 0 {
		return nil
	}
	return errno
}
