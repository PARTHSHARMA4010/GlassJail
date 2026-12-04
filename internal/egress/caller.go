package egress

import "github.com/PARTHSHARMA4010/GlassJail/internal/approve"

// Caller is the process behind a connection to the proxy.
//
// The proxy is reachable on loopback without a password, because requiring
// one breaks common toolchains: npm, for one, does not send proxy
// credentials. Instead the proxy identifies the caller and serves only
// processes inside the sandbox, so a password would protect little that
// this does not.
type Caller struct {
	Pid int
	Cmd string
	// Known is false when the owning process could not be determined. Such
	// a caller is refused, with the refusal recorded: the check means
	// nothing if not being able to answer it counts as a yes.
	Known bool
	// InSandbox is true when the process descends from the supervisor.
	InSandbox bool
}

// Process describes the caller for an approval prompt, or nil when unknown.
func (c Caller) Process() *approve.Process {
	if !c.Known {
		return nil
	}
	return &approve.Process{Pid: c.Pid, Cmd: c.Cmd}
}
