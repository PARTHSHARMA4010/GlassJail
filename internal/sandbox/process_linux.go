//go:build linux

package sandbox

import (
	"os"
	"slices"
	"strconv"
	"syscall"
	"time"
)

// pipeSet holds read/write pairs; closeAll is safe after individual closes.
type pipeSet [][2]*os.File

func newPipes(n int) (pipeSet, error) {
	var ps pipeSet
	for range n {
		r, w, err := os.Pipe()
		if err != nil {
			ps.closeAll()
			return nil, err
		}
		ps = append(ps, [2]*os.File{r, w})
	}
	return ps, nil
}

func (ps pipeSet) closeAll() {
	for _, p := range ps {
		p[0].Close()
		p[1].Close()
	}
}

// endLeftovers terminates processes the command left running. Because the
// supervisor is a child subreaper, every orphaned descendant has become its
// direct child. Each gets SIGTERM, then SIGKILL once grace has passed, and
// all are reaped, except main (the command's own process, which its
// exec.Cmd reaps). Unreaped children keep their PIDs, so signalling them by
// PID can't hit an unrelated process.
func endLeftovers(grace time.Duration, main int) {
	self := os.Getpid()
	deadline := time.Now().Add(grace)
	giveUp := deadline.Add(2 * time.Second)
	termed := map[int]bool{}
	for {
		kids := slices.DeleteFunc(childrenOf(self), func(pid int) bool { return pid == main })
		if len(kids) == 0 || time.Now().After(giveUp) {
			return
		}
		late := time.Now().After(deadline)
		for _, pid := range kids {
			var ws syscall.WaitStatus
			if got, _ := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); got == pid {
				continue // it had already exited; now reaped
			}
			switch {
			case late:
				syscall.Kill(pid, syscall.SIGKILL)
			case !termed[pid]:
				syscall.Kill(pid, syscall.SIGTERM)
				termed[pid] = true
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// childrenOf lists the PIDs whose parent is ppid, by scanning /proc.
func childrenOf(ppid int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var kids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		if parent, err := parsePPid(string(stat)); err == nil && parent == ppid {
			kids = append(kids, pid)
		}
	}
	return kids
}
