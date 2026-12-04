//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"syscall"

	"github.com/PARTHSHARMA4010/GlassJail/internal/seccomp"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// launcherArg in argv[1] marks a process as the launcher (decision D2).
const launcherArg = "__glassjail-launch"

// Descriptors the launcher inherits from the supervisor.
const (
	fdReport = 3 // the launcher writes its listener descriptor number here
	fdStart  = 4 // the supervisor writes one byte here once it is serving
)

// MaybeLaunch must be the first call in main, and in TestMain of packages
// that call Run. In a launcher process it applies the sandbox and executes
// the target command, never returning; otherwise it returns immediately.
func MaybeLaunch() {
	if len(os.Args) < 2 || os.Args[1] != launcherArg {
		return
	}
	os.Exit(launch(os.Args[2:]))
}

func launch(argv []string) int {
	// Restrictions apply per thread, so stay on one thread until exec.
	runtime.LockOSThread()

	fail := func(code int, format string, args ...any) int {
		fmt.Fprintf(os.Stderr, "glassjail: "+format+"\n", args...)
		return code
	}
	if len(argv) == 0 {
		return fail(ExitInternal, "launcher: no command")
	}

	path, err := exec.LookPath(argv[0])
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			return fail(ExitNotFound, "%s: command not found", argv[0])
		}
		return fail(ExitNotExecutable, "%v", err)
	}

	prog, err := seccomp.Build(execFilter())
	if err != nil {
		return fail(ExitInternal, "%v", err)
	}
	listener, err := seccomp.Install(prog)
	if err != nil {
		return fail(ExitInternal, "%v", err)
	}

	report, start := os.NewFile(fdReport, "report"), os.NewFile(fdStart, "start")
	if _, err := fmt.Fprintf(report, "%d\n", listener); err != nil {
		return fail(ExitInternal, "report listener: %v", err)
	}
	report.Close()
	if _, err := start.Read(make([]byte, 1)); err != nil {
		return fail(ExitInternal, "supervisor did not start: %v", err)
	}
	start.Close()

	// The listener is close-on-exec, so the command never holds it.
	err = syscall.Exec(path, argv, os.Environ())
	if errors.Is(err, syscall.ENOENT) {
		return fail(ExitNotFound, "%s: %v", argv[0], err)
	}
	return fail(ExitNotExecutable, "%s: %v", argv[0], err)
}

func execFilter() seccomp.FilterSpec {
	return seccomp.FilterSpec{
		Arch:      sys.AuditArch,
		RejectX32: sys.RejectX32,
		Notify:    []uint32{sys.SysExecve, sys.SysExecveat},
	}
}
