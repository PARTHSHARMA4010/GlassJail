//go:build linux

package sandbox

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/seccomp"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// Limits on what is copied out of a paused process per exec.
const (
	maxPathLen = 4096
	maxArgs    = 256
	maxArgLen  = 4096
)

const atFDCWD = -100 // AT_FDCWD

// leftoverGrace is how long processes still running after the command's
// main process exits get to handle SIGTERM before SIGKILL.
const leftoverGrace = 2 * time.Second

// Run executes opts.Argv under the supervisor and returns its exit status:
// the command's own, 128+N if it was killed by signal N, or one of the
// Exit* codes. Every program executed by the command or its descendants is
// reported to OnEvent. When the main process exits, descendants still
// running are terminated, and Run returns.
func Run(opts Options) (int, error) {
	if len(opts.Argv) == 0 {
		return ExitInternal, errors.New("sandbox: no command")
	}
	onEvent := opts.OnEvent
	if onEvent == nil {
		onEvent = func(Event) {}
	}
	env := opts.Env
	if env == nil {
		env = os.Environ()
	}
	planJSON, err := json.Marshal(plan{
		Argv: opts.Argv, Env: env, Walls: opts.Walls,
		WatchConnections: opts.OnConnect != nil,
		WatchFiles:       opts.OnFile != nil,
	})
	if err != nil {
		return ExitInternal, fmt.Errorf("sandbox: %w", err)
	}
	// Orphaned descendants become our children, so none can outlive the session.
	if err := sys.SetChildSubreaper(); err != nil {
		return ExitInternal, fmt.Errorf("sandbox: %w", err)
	}

	pipes, err := newPipes(3)
	if err != nil {
		return ExitInternal, fmt.Errorf("sandbox: %w", err)
	}
	defer pipes.closeAll()
	reportR, reportW := pipes[0][0], pipes[0][1]
	startR, startW := pipes[1][0], pipes[1][1]
	planR, planW := pipes[2][0], pipes[2][1]

	cmd := exec.Command("/proc/self/exe")
	cmd.Args = []string{"glassjail", launcherArg}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if opts.Stdin != nil {
		cmd.Stdin = opts.Stdin
	}
	if opts.Stdout != nil {
		cmd.Stdout = opts.Stdout
	}
	if opts.Stderr != nil {
		cmd.Stderr = opts.Stderr
	}
	cmd.ExtraFiles = []*os.File{reportW, startR, planR} // fdReport, fdStart, fdPlan
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}

	started, exited := make(chan error, 1), make(chan error, 1)
	go func() {
		// The parent-death signal fires when the thread that started the
		// child exits, so this goroutine keeps its thread until the child is gone.
		runtime.LockOSThread()
		if err := cmd.Start(); err != nil {
			started <- err
			return
		}
		started <- nil
		exited <- cmd.Wait()
	}()
	err = <-started
	reportW.Close()
	startR.Close()
	planR.Close()
	if err != nil {
		return ExitInternal, fmt.Errorf("sandbox: start launcher: %w", err)
	}
	defer forwardSignals(cmd.Process)()

	// cmd.Wait also waits for output pipes to close, which leftovers can
	// hold open, so detect the main process's exit separately.
	mainExited := make(chan struct{})
	go func() {
		sys.WaitExited(cmd.Process.Pid)
		close(mainExited)
	}()

	abort := func(err error) (int, error) {
		cmd.Process.Kill()
		<-exited
		return ExitInternal, fmt.Errorf("sandbox: %w", err)
	}

	_, err = planW.Write(planJSON)
	planW.Close()
	if err != nil {
		return abort(fmt.Errorf("send plan: %w", err))
	}

	line, err := bufio.NewReader(reportR).ReadString('\n')
	if err != nil {
		// The launcher exited before installing the filter and said why.
		return exitStatus(<-exited)
	}
	childFD, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		return abort(fmt.Errorf("bad launcher report %q", line))
	}
	fd, err := sys.GetFD(cmd.Process.Pid, childFD)
	if err != nil {
		return abort(err)
	}
	l, err := seccomp.NewListener(fd)
	if err != nil {
		syscall.Close(fd)
		return abort(err)
	}
	defer l.Close()

	_, fileCalls := fileTraps()
	_, sendCalls := sendTraps()
	served := make(chan error, 1)
	go func() {
		served <- l.Serve(func(n *seccomp.Notification) seccomp.Verdict {
			switch {
			case n.Data.Nr == int32(sys.SysExecve) || n.Data.Nr == int32(sys.SysExecveat):
				onEvent(execEvent(l, n))
				return seccomp.Verdict{Allow: true}
			case opts.OnConnect != nil && n.Data.Nr == int32(sys.SysConnect):
				return decideConnect(l, n, opts.OnConnect)
			case opts.OnConnect != nil && sendCalls[n.Data.Nr]:
				return decideSend(l, n, opts.OnConnect)
			default:
				if call, ok := fileCalls[n.Data.Nr]; ok && opts.OnFile != nil {
					return decideFile(l, n, call, opts.OnFile)
				}
				// A call the filter sent but nothing here handles must not
				// be blocked by accident.
				return seccomp.Verdict{Allow: true}
			}
		})
	}()

	if _, err := startW.Write([]byte{1}); err != nil {
		l.Stop()
		<-served
		return abort(fmt.Errorf("release launcher: %w", err))
	}
	startW.Close()

	<-mainExited
	endLeftovers(leftoverGrace, cmd.Process.Pid) // still serving: leftovers may exec while exiting
	waitErr := <-exited
	l.Stop()
	if err := <-served; err != nil {
		code, _ := exitStatus(waitErr)
		return code, fmt.Errorf("sandbox: %w", err)
	}
	return exitStatus(waitErr)
}

// decideConnect asks the policy about a paused connection and records what
// happened.
//
// A refusal is exact: the call never runs. An approval is carried out by
// the supervisor, on the process's own socket, to the address that was
// checked (see connectFor) — so it is a decision about where the
// connection ends up, not merely about what was asked for. Where that
// cannot be done, the call is left to the kernel and its walls.
func decideConnect(l *seccomp.Listener, n *seccomp.Notification,
	decide func(ConnectAttempt) ConnectVerdict) seccomp.Verdict {

	attempt, err := describeConnect(l, n)
	switch {
	case err != nil:
		// The destination could not be read. The policy still decides, and
		// records it, but with nothing to judge it will refuse.
		attempt.Err = err
	case !attempt.Known:
		return seccomp.Verdict{Allow: true} // a kernel interface, with no destination
	}

	v := decide(attempt)
	if !v.Allow {
		errno := v.Errno
		if errno == 0 {
			errno = syscall.EACCES
		}
		return seccomp.Verdict{Allow: false, Errno: errno}
	}
	if !v.Pin {
		// The policy restricts nothing here, so there is no decision to
		// enforce: the kernel runs the call as it would without GlassJail.
		return seccomp.Verdict{Allow: true}
	}
	done, err := connectFor(l, n, attempt)
	if err != nil {
		// The socket or the process is gone, or the kernel is too old for
		// pidfd_getfd. Refusing is the safe answer: the walls would still
		// hold, but an approval that cannot be pinned is not one this
		// decides to make.
		if errors.Is(err, seccomp.ErrGone) {
			return seccomp.Verdict{Allow: false, Errno: syscall.EINTR}
		}
		return seccomp.Verdict{Allow: false, Errno: syscall.EACCES}
	}
	return done
}

// decideSend asks the policy about the destinations a paused datagram
// carries. A call with none is a plain write to a connected socket, which
// the connect itself was already judged on. One refused destination
// refuses the whole call, since the call sends them together.
//
// Where the policy chose the destination, the supervisor sends the datagram
// itself (see sendFor), for the reason given on ConnectVerdict.Pin: a
// destination the kernel reads a second time is not the one that was
// judged, and a datagram is how a program would otherwise smuggle data out
// inside a name lookup.
func decideSend(l *seccomp.Listener, n *seccomp.Notification,
	decide func(ConnectAttempt) ConnectVerdict) seccomp.Verdict {

	attempts, err := describeSends(l, n)
	if err != nil {
		a := ConnectAttempt{Pid: int(n.Pid), Datagram: true, Err: err}
		if v := decide(a); v.Allow {
			return seccomp.Verdict{Allow: true}
		}
		return seccomp.Verdict{Allow: false, Errno: syscall.EACCES}
	}

	pin := false
	var judged []ConnectAttempt
	for _, a := range attempts {
		if !a.Known {
			continue // a kernel interface, with no destination to judge
		}
		a.Datagram = true
		v := decide(a)
		if !v.Allow {
			errno := v.Errno
			if errno == 0 {
				errno = syscall.EACCES
			}
			return seccomp.Verdict{Allow: false, Errno: errno}
		}
		pin = pin || v.Pin
		judged = append(judged, a)
	}
	if !pin {
		return seccomp.Verdict{Allow: true}
	}
	done, err := sendFor(l, n, judged)
	if err != nil {
		if errors.Is(err, seccomp.ErrGone) {
			return seccomp.Verdict{Allow: false, Errno: syscall.EINTR}
		}
		return seccomp.Verdict{Allow: false, Errno: syscall.EACCES}
	}
	return done
}

// decideFile asks the policy about a paused file operation.
//
// A refusal is exact: the call never runs. An approval of an open is
// carried out by the supervisor, which hands back a descriptor for the path
// it checked (see openFor), so the file that ends up open is the file that
// was judged. Operations that only name a path and return nothing are
// still left to the kernel, and for those an approval remains a statement
// about what was asked for.
func decideFile(l *seccomp.Listener, n *seccomp.Notification, call fileSyscall,
	decide func(FileOp) FileVerdict) seccomp.Verdict {

	op, err := describeFileOp(l, n, call)
	if err != nil {
		op.Err = err
	} else if op.ReadOnly {
		// The filter tests the flags in the kernel, so a read-only open
		// should not arrive here at all; allowing it is the safe answer if
		// one does. The flags come from a register, which the calling
		// process cannot change while the call is paused.
		return seccomp.Verdict{Allow: true}
	}

	v := decide(op)
	if !v.Allow {
		errno := v.Errno
		if errno == 0 {
			errno = syscall.EACCES
		}
		return seccomp.Verdict{Allow: false, Errno: errno}
	}
	done, err := performFileOp(l, n, op, call)
	if err != nil {
		// The process is gone, or the open could not be performed at all.
		// Refusing is the safe answer: an approval that cannot be pinned
		// to the path it was given for is not one worth making.
		if errors.Is(err, seccomp.ErrGone) {
			return seccomp.Verdict{Allow: false, Errno: syscall.EINTR}
		}
		return seccomp.Verdict{Allow: false, Errno: syscall.EACCES}
	}
	return done
}

// exitStatus converts a Wait error into a shell-style exit status.
func exitStatus(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return ee.ExitCode(), nil
	}
	return ExitInternal, fmt.Errorf("sandbox: wait: %w", err)
}

// forwardSignals relays SIGTERM and SIGHUP to p and returns a function that
// stops relaying. SIGINT and SIGQUIT are caught but not relayed: the terminal
// already delivers them to the whole foreground process group.
func forwardSignals(p *os.Process) (stop func()) {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-ch:
				if s == syscall.SIGTERM || s == syscall.SIGHUP {
					p.Signal(s)
				}
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

// execEvent describes the paused execve/execveat call in n.
func execEvent(l *seccomp.Listener, n *seccomp.Notification) Event {
	ev := Event{Time: time.Now().UTC(), Kind: KindExec, Pid: int(n.Pid)}
	dirfd := atFDCWD
	pathArg, argvArg := n.Data.Args[0], n.Data.Args[1]
	if n.Data.Nr == sys.SysExecveat {
		dirfd = int(int32(n.Data.Args[0]))
		pathArg, argvArg = n.Data.Args[1], n.Data.Args[2]
	}

	mem, err := l.OpenMemory(n)
	if err != nil {
		ev.Err = err.Error()
		return ev
	}
	defer mem.Close()
	if ev.Path, err = mem.ReadString(pathArg, maxPathLen); err != nil {
		ev.Err = err.Error()
		return ev
	}
	if ev.Argv, ev.ArgvTruncated, err = mem.ReadStrings(argvArg, maxArgs, maxArgLen); err != nil {
		ev.Err = err.Error()
	}

	proc := fmt.Sprintf("/proc/%d", n.Pid)
	ev.Cwd, _ = os.Readlink(proc + "/cwd")
	if b, err := os.ReadFile(proc + "/stat"); err == nil {
		ev.PPid, _ = parsePPid(string(b))
	}
	ev.Resolved = resolvePath(proc, dirfd, ev.Path, ev.Cwd)
	if !l.Valid(n) {
		// The /proc details may belong to a different process by now.
		ev.Cwd, ev.PPid, ev.Resolved = "", 0, ""
		ev.Err = seccomp.ErrGone.Error()
		return ev
	}
	if ev.Resolved != "" {
		if _, err := os.Stat(ev.Resolved); errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			ev.Missing = true
		}
	}
	return ev
}

// resolvePath makes path absolute, interpreting a relative path against the
// target's working directory or, for execveat, its directory descriptor.
func resolvePath(proc string, dirfd int, path, cwd string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	base := cwd
	if dirfd != atFDCWD {
		var err error
		if base, err = os.Readlink(fmt.Sprintf("%s/fd/%d", proc, dirfd)); err != nil {
			return ""
		}
	}
	if base == "" {
		return ""
	}
	if path == "" {
		return base // AT_EMPTY_PATH: the descriptor itself is executed
	}
	return filepath.Join(base, path)
}
