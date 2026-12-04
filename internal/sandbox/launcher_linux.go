//go:build linux

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strings"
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
	fdPlan   = 5 // the supervisor writes the launch plan here, then closes it
)

// plan is everything the launcher needs, sent by the supervisor as JSON.
type plan struct {
	Argv  []string `json:"argv"`
	Env   []string `json:"env"`
	Walls *Walls   `json:"walls,omitempty"`
	// WatchConnections adds connect(2) to the intercepted calls, so
	// connections a process opens itself are recorded and decided.
	WatchConnections bool `json:"watch_connections,omitempty"`
	// WatchFiles adds the calls that change a file. Read-only opens are
	// filtered out in the kernel, so a build's many reads cost nothing.
	WatchFiles bool `json:"watch_files,omitempty"`
}

// MaybeLaunch must be the first call in main, and in TestMain of packages
// that call Run. In a launcher process it applies the sandbox and executes
// the target command, never returning; otherwise it returns immediately.
func MaybeLaunch() {
	if len(os.Args) < 2 || os.Args[1] != launcherArg {
		return
	}
	os.Exit(launch())
}

func launch() int {
	// Restrictions apply per thread, so stay on one thread until exec.
	runtime.LockOSThread()

	fail := func(code int, format string, args ...any) int {
		fmt.Fprintf(os.Stderr, "glassjail: "+format+"\n", args...)
		return code
	}

	var p plan
	planFile := os.NewFile(fdPlan, "plan")
	data, err := io.ReadAll(planFile)
	planFile.Close()
	if err == nil {
		err = json.Unmarshal(data, &p)
	}
	if err != nil {
		return fail(ExitInternal, "launcher: read plan: %v", err)
	}
	if len(p.Argv) == 0 {
		return fail(ExitInternal, "launcher: no command")
	}

	// Find the command the way it will see the world: with its own PATH.
	os.Setenv("PATH", envValue(p.Env, "PATH"))
	path, err := exec.LookPath(p.Argv[0])
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			return fail(ExitNotFound, "%s: command not found", p.Argv[0])
		}
		return fail(ExitNotExecutable, "%v", err)
	}

	if p.Walls != nil {
		if err := applyWalls(p.Walls); err != nil {
			return fail(ExitInternal, "walls: %v", err)
		}
	}

	prog, err := seccomp.Build(filterSpec(p.WatchConnections, p.WatchFiles))
	if err != nil {
		return fail(ExitInternal, "%v", err)
	}
	listener, err := seccomp.Install(prog)
	if errors.Is(err, syscall.EBUSY) {
		return fail(ExitInternal, "this process is already supervised by GlassJail or another seccomp-notify sandbox; "+
			"the kernel allows only one per process tree")
	}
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

	// Only stdin, stdout, and stderr may reach the command.
	if err := sys.CloseOnExecFrom(3); err != nil {
		return fail(ExitInternal, "%v", err)
	}
	err = syscall.Exec(path, p.Argv, p.Env)
	switch {
	case errors.Is(err, syscall.ENOENT):
		return fail(ExitNotFound, "%s: %v", p.Argv[0], err)
	case errors.Is(err, syscall.EACCES) && p.Walls != nil:
		return fail(ExitNotExecutable, "%s: permission denied (is it in the policy's execute list?)", p.Argv[0])
	default:
		return fail(ExitNotExecutable, "%s: %v", p.Argv[0], err)
	}
}

// envValue returns the value of name in env (KEY=VALUE entries), or "".
func envValue(env []string, name string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, name+"="); ok {
			return v
		}
	}
	return ""
}

func filterSpec(watchConnections, watchFiles bool) seccomp.FilterSpec {
	notify := []seccomp.Trap{{Nr: sys.SysExecve}, {Nr: sys.SysExecveat}}
	if watchConnections {
		notify = append(notify, seccomp.Trap{Nr: sys.SysConnect})
		// A datagram can carry its own destination, so watching connect
		// alone would leave a way round it.
		sends, _ := sendTraps()
		notify = append(notify, sends...)
	}
	if watchFiles {
		traps, _ := fileTraps()
		notify = append(notify, traps...)
	}
	spec := seccomp.FilterSpec{
		Arch:      sys.AuditArch,
		RejectX32: sys.RejectX32,
		Notify:    notify,
	}
	// Watching calls is pointless if a process can do the same work
	// through a channel that bypasses them.
	if watchConnections || watchFiles {
		spec.Block = append(spec.Block, sys.BypassSyscalls...)
	}
	if watchFiles {
		spec.Block = append(spec.Block, sys.FileBypassSyscalls...)
	}
	return spec
}
