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
		{sys.SysOpenat2, []uintptr{badFD, p, 0, 0}},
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
