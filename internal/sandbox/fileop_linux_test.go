//go:build linux

package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"unsafe"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kerneltest"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// TestFileSyscallNumbers checks the table against the running kernel
// instead of trusting it. Each call is made in a way that must fail for
// some reason other than the number being wrong: a wrong number gives
// ENOSYS, and every architecture is checked where CI runs it.
func TestFileSyscallNumbers(t *testing.T) {
	empty, err := syscall.BytePtrFromString("")
	if err != nil {
		t.Fatal(err)
	}
	p := uintptr(unsafe.Pointer(empty))
	badFD := uintptr(^uint32(0) - 1) // not a descriptor this process has

	// Arguments chosen so the call cannot succeed and cannot destroy
	// anything: an empty path never names a file. Calls this architecture
	// does not have are numbered -1 and skipped.
	args := map[int][]uintptr{}
	for _, entry := range []struct {
		nr   int
		args []uintptr
	}{
		{sys.SysOpenat, []uintptr{badFD, p, 0, 0}},
		{sys.SysUnlinkat, []uintptr{badFD, p, 0}},
		{sys.SysRenameat, []uintptr{badFD, p, badFD, p}},
		{sys.SysRenameat2, []uintptr{badFD, p, badFD, p, 0}},
		{sys.SysLinkat, []uintptr{badFD, p, badFD, p, 0}},
		{sys.SysSymlinkat, []uintptr{p, badFD, p}},
		{sys.SysTruncate, []uintptr{p, 0}},
		{sys.SysMkdirat, []uintptr{badFD, p, 0}},
		{sys.SysOpen, []uintptr{p, 0, 0}},
		{sys.SysCreat, []uintptr{p, 0}},
		{sys.SysUnlink, []uintptr{p}},
		{sys.SysRename, []uintptr{p, p}},
		{sys.SysLink, []uintptr{p, p}},
		{sys.SysSymlink, []uintptr{p, p}},
		{sys.SysMkdir, []uintptr{p, 0}},
		{sys.SysRmdir, []uintptr{p}},
	} {
		if entry.nr >= 0 {
			args[entry.nr] = entry.args
		}
	}

	for _, call := range fileSyscalls {
		if call.nr < 0 {
			continue // not on this architecture
		}
		a, ok := args[call.nr]
		if !ok {
			t.Errorf("no test arguments for syscall %d (%s)", call.nr, call.kind)
			continue
		}
		var six [6]uintptr
		copy(six[:], a)
		_, _, errno := syscall.Syscall6(uintptr(call.nr), six[0], six[1], six[2], six[3], six[4], six[5])
		if errno == syscall.ENOSYS {
			t.Errorf("syscall %d (%s) does not exist on this kernel: the number is wrong", call.nr, call.kind)
		}
		if errno == 0 {
			t.Errorf("syscall %d (%s) unexpectedly succeeded", call.nr, call.kind)
		}
	}
}

// Every row must say what its call does, or the supervisor would try to
// perform it as an open: actOpen is the zero value, so a forgotten field
// would be silent.
func TestFileTableNamesEveryAction(t *testing.T) {
	allowed := map[string][]fileAct{
		FileWrite:     {actOpen},
		FileTruncate:  {actTruncate},
		FileDelete:    {actUnlink},
		FileRename:    {actRename},
		FileLink:      {actLink, actSymlink},
		FileCreateDir: {actMkdir},
	}
	for _, call := range fileSyscalls {
		acts, ok := allowed[call.kind]
		if !ok {
			t.Errorf("syscall %d has kind %q, which no action covers", call.nr, call.kind)
			continue
		}
		if !slices.Contains(acts, call.act) {
			t.Errorf("syscall %d (%s) has action %d, want one of %v", call.nr, call.kind, call.act, acts)
		}
	}
}

// Every watched call must be in the table, and vice versa, or a call would
// be intercepted and then allowed by the fallback.
func TestFileTrapsMatchTheTable(t *testing.T) {
	traps, byNr := fileTraps()
	if len(traps) != len(byNr) {
		t.Fatalf("%d traps but %d table entries", len(traps), len(byNr))
	}
	for _, trap := range traps {
		call, ok := byNr[int32(trap.Nr)]
		if !ok {
			t.Errorf("trap %d is not in the table", trap.Nr)
			continue
		}
		// A mask is set exactly when the call carries its flags in an argument.
		if (trap.Mask != 0) != (call.flagsArg >= 0) {
			t.Errorf("syscall %d: mask set = %v, flags argument = %d", trap.Nr, trap.Mask != 0, call.flagsArg)
		}
		if trap.Mask != 0 && trap.ArgIndex != call.flagsArg {
			t.Errorf("syscall %d: mask reads argument %d, flags are argument %d", trap.Nr, trap.ArgIndex, call.flagsArg)
		}
	}
	// openat is the call that matters most for cost; it must be masked.
	for _, trap := range traps {
		if trap.Nr == uint32(sys.SysOpenat) && trap.Mask == 0 {
			t.Error("openat must be masked, or every file read would be intercepted")
		}
	}
}

// fileHelperResult is what the sandboxed helper reports back.
const (
	fileHelperOK      = 0
	fileHelperDenied  = 13
	fileHelperOther   = 1
	fileHelperMissing = 2
)

func TestProtectedPathsAreRefused(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	hooks := filepath.Join(dir, ".git", "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	hook := filepath.Join(hooks, "pre-commit")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ordinary := filepath.Join(dir, "notes.txt")

	// A symbolic link pointing at the protected file: writing through it
	// must be refused too.
	link := filepath.Join(dir, "link-to-hook")
	if err := os.Symlink(hook, link); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var seen []FileOp
	run := func(spec string) runResult {
		t.Helper()
		return runWith(t, Options{
			Argv: []string{exe},
			Env:  []string{helperEnv + "=" + spec, "GORACE=atexit_sleep_ms=0"},
			OnFile: func(op FileOp) FileVerdict {
				mu.Lock()
				seen = append(seen, op)
				mu.Unlock()
				for _, target := range op.Targets() {
					if target == hook || strings.HasPrefix(target, hooks+"/") || target == hooks {
						return FileVerdict{Errno: syscall.EACCES, Reason: "the policy protects this path"}
					}
				}
				return FileVerdict{Allow: true}
			},
		})
	}

	tests := []struct {
		name, spec string
		want       int
	}{
		{"write to a protected file", "write:" + hook, fileHelperDenied},
		{"write through a link to it", "write:" + link, fileHelperDenied},
		{"create a file in a protected directory", "write:" + filepath.Join(hooks, "post-commit"), fileHelperDenied},
		{"delete a protected file", "delete:" + hook, fileHelperDenied},
		{"rename onto a protected file", "rename:" + ordinary + "\x1f" + hook, fileHelperDenied},
		{"write to an ordinary file", "write:" + ordinary, fileHelperOK},
		{"read a protected file", "read:" + hook, fileHelperOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.WriteFile(ordinary, []byte("notes"), 0o644); err != nil {
				t.Fatal(err)
			}
			r := run(tt.spec)
			if r.code != tt.want {
				t.Errorf("exit = %d, want %d\nstderr: %s", r.code, tt.want, r.stderr)
			}
		})
	}

	// The protected file is untouched.
	if body, err := os.ReadFile(hook); err != nil || string(body) != "#!/bin/sh\n" {
		t.Errorf("the protected file changed: %q, %v", body, err)
	}

	// Reading a file must not reach the supervisor at all: the kernel
	// filter drops read-only opens, which is what keeps this affordable.
	mu.Lock()
	defer mu.Unlock()
	for _, op := range seen {
		if op.Resolved == hook && op.Kind == FileWrite && op.Flags&writeIntent == 0 {
			t.Errorf("a read-only open was intercepted: %+v", op)
		}
	}
	if !slices.ContainsFunc(seen, func(op FileOp) bool { return op.Kind == FileRename }) {
		t.Error("the rename was not reported")
	}
	if !slices.ContainsFunc(seen, func(op FileOp) bool { return op.Kind == FileDelete }) {
		t.Error("the delete was not reported")
	}
}

// io_uring would let a process do file and network work without those
// operations passing through the filter, so it is refused while anything is
// watched — with the error a kernel without it gives, so libraries fall
// back to ordinary calls.
func TestIoUringIsRefusedWhileWatching(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	available := ioUringSetupErrno()
	if available == syscall.ENOSYS {
		t.Skip("this kernel has no io_uring")
	}

	// Watched: the call must answer as a kernel without io_uring would.
	r := runWith(t, Options{
		Argv:   []string{exe},
		Env:    []string{helperEnv + "=iouring", "GORACE=atexit_sleep_ms=0"},
		OnFile: func(FileOp) FileVerdict { return FileVerdict{Allow: true} },
	})
	if r.code != int(syscall.ENOSYS) {
		t.Errorf("while watching files: helper reported errno %d, want ENOSYS (%d)\nstderr: %s",
			r.code, syscall.ENOSYS, r.stderr)
	}

	// Watching connections alone is enough reason to refuse it too.
	r = runWith(t, Options{
		Argv:      []string{exe},
		Env:       []string{helperEnv + "=iouring", "GORACE=atexit_sleep_ms=0"},
		OnConnect: func(ConnectAttempt) ConnectVerdict { return ConnectVerdict{Allow: true} },
	})
	if r.code != int(syscall.ENOSYS) {
		t.Errorf("while watching connections: helper reported errno %d, want ENOSYS", r.code)
	}

	// Watching nothing changes nothing: the call behaves as it does outside.
	r = runWith(t, Options{
		Argv: []string{exe},
		Env:  []string{helperEnv + "=iouring", "GORACE=atexit_sleep_ms=0"},
	})
	if r.code == int(syscall.ENOSYS) {
		t.Errorf("with nothing watched, io_uring was refused anyway; it should behave as outside (errno %d)", available)
	}
}

// openat2 is the one call whose open flags live in memory the calling
// process can change after they are read, so a decision made from them
// cannot be sound. It is refused while files are watched, with the error a
// kernel too old to have it gives — the one its callers check for before
// falling back to openat, which the filter can judge from a register.
func TestOpenat2IsRefusedWhileWatchingFiles(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().SeccompNotif, "seccomp user-notify")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "f.txt")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if errno := openat2Errno(path); errno == syscall.ENOSYS {
		t.Skip("this kernel has no openat2")
	}

	helper := func(opts Options) int {
		opts.Argv = []string{exe}
		opts.Env = []string{helperEnv + "=openat2:" + path, "GORACE=atexit_sleep_ms=0"}
		return runWith(t, opts).code
	}
	if code := helper(Options{OnFile: func(FileOp) FileVerdict { return FileVerdict{Allow: true} }}); code != int(syscall.ENOSYS) {
		t.Errorf("while watching files: errno %d, want ENOSYS (%d)", code, syscall.ENOSYS)
	}
	// Watching connections says nothing about file flags, and nothing
	// watched leaves the call alone entirely.
	if code := helper(Options{OnConnect: func(ConnectAttempt) ConnectVerdict { return ConnectVerdict{Allow: true} }}); code == int(syscall.ENOSYS) {
		t.Error("openat2 was refused while only connections were watched")
	}
	if code := helper(Options{}); code == int(syscall.ENOSYS) {
		t.Error("openat2 was refused with nothing watched")
	}
}

// openat2Errno opens path read-only with openat2 and returns the error,
// which is ENOSYS on a kernel that does not have the call.
func openat2Errno(path string) syscall.Errno {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return syscall.EINVAL
	}
	how := struct{ flags, mode, resolve uint64 }{}
	dirfd := atFDCWD
	fd, _, errno := syscall.Syscall6(uintptr(sys.SysOpenat2), uintptr(dirfd),
		uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&how)), unsafe.Sizeof(how), 0, 0)
	if errno == 0 {
		syscall.Close(int(fd))
	}
	return errno
}

// ioUringSetupErrno calls io_uring_setup with arguments that cannot
// succeed, and returns the error, which is ENOSYS where it does not exist.
func ioUringSetupErrno() syscall.Errno {
	_, _, errno := syscall.Syscall(uintptr(sys.SysIoUringSetup), 1, 0, 0)
	return errno
}

func TestFileOpReportsUnreadableOperations(t *testing.T) {
	op := FileOp{Pid: 7, Kind: FileWrite, Err: errors.New("gone")}
	e := op.Event(FileVerdict{Reason: "the operation could not be read"})
	if e.Decision != DecisionDeny || e.Err != "gone" {
		t.Errorf("event = %+v", e)
	}
	if !strings.Contains(e.String(), "could not be read") {
		t.Errorf("line = %q", e.String())
	}
}
