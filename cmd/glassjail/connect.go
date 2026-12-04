package main

import (
	"fmt"
	"net/netip"
	"slices"
	"syscall"

	"github.com/PARTHSHARMA4010/GlassJail/internal/hostrule"
	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

// connectWatcher decides what to do when a process in the sandbox opens a
// connection itself, rather than through the egress proxy, and records
// every attempt.
//
// The walls remain the boundary: the kernel's own port rules apply to any
// connection this allows. What this adds is a record — without it, a
// connection the kernel refuses simply fails inside the command with no
// explanation of why.
type connectWatcher struct {
	network *policy.Network // nil when the policy does not restrict the network
	rules   *hostrule.Rules // destination rules, when the policy has a proxy
	proxy   netip.AddrPort  // GlassJail's own proxy; its own traffic is not recorded
	// announce is the socket the command announces its tool calls on.
	// GlassJail's own channels are left out of the record, or every
	// announcement would appear as a connection the command made.
	announce string
	emit     func(any)
}

// decide answers one attempt and records it.
func (w *connectWatcher) decide(a sandbox.ConnectAttempt) sandbox.ConnectVerdict {
	v := w.verdict(a)
	if !w.silent(a) {
		w.emit(a.Event(v))
	}
	return v
}

// silent reports attempts that are not worth recording: GlassJail's own
// channels, which would otherwise appear for every request the command
// makes through the proxy and every tool call it announces.
func (w *connectWatcher) silent(a sandbox.ConnectAttempt) bool {
	switch {
	case w.proxy.IsValid() && a.Addr == w.proxy:
		return true
	case w.announce != "" && a.UnixPath == w.announce:
		return true
	default:
		return false
	}
}

func (w *connectWatcher) verdict(a sandbox.ConnectAttempt) sandbox.ConnectVerdict {
	switch {
	case a.Err != nil:
		return sandbox.ConnectVerdict{Reason: "the destination could not be read"}

	// GlassJail's own channels are allowed without being recorded. The
	// proxy's port still has to be pinned where the policy restricts the
	// network: the kernel's rules are by port only, so an unpinned
	// approval could be raced into a connection to that port on another
	// host.
	case w.silent(a):
		return sandbox.ConnectVerdict{Allow: true, Pin: w.network != nil && a.Addr.IsValid(), Reason: "GlassJail's own channel"}

	// Local sockets are governed by the filesystem walls on kernels that
	// support it, and by scoping for named ones. Record them either way:
	// a connection to something like a container daemon's socket matters.
	case a.UnixPath != "" || a.Abstract:
		return sandbox.ConnectVerdict{Allow: true, Reason: "local socket"}

	case !a.Addr.IsValid():
		return sandbox.ConnectVerdict{Reason: "the destination is not an address"}

	// With a proxy, the policy's intent is that network traffic goes
	// through it. Ports the policy opens directly are still judged by the
	// destination rules.
	case w.rules != nil:
		port := int(a.Addr.Port())
		if !w.portAllowed(port) {
			return sandbox.ConnectVerdict{
				Errno:  syscall.EACCES,
				Reason: "the policy sends network traffic through GlassJail's proxy",
			}
		}
		if action, rule := w.rules.Decide(a.Addr.Addr().String(), port); action == hostrule.Allow {
			// The policy chose this destination over others, so the
			// supervisor connects to it itself: see sandbox.ConnectVerdict.
			return sandbox.ConnectVerdict{Allow: true, Pin: true, Reason: "rule: " + rule}
		}
		// A prompt naming a bare address is not something a person can
		// judge, so unlisted direct destinations are refused rather than asked about.
		return sandbox.ConnectVerdict{
			Errno:  syscall.EACCES,
			Reason: fmt.Sprintf("no rule allows a direct connection to %s", a.Addr),
		}

	// The policy limits ports but has no proxy: the walls decide, and this
	// is here to record what was attempted.
	case w.network != nil:
		if !w.portAllowed(int(a.Addr.Port())) {
			return sandbox.ConnectVerdict{
				Errno:  syscall.EACCES,
				Reason: fmt.Sprintf("the policy does not allow connections to port %d", a.Addr.Port()),
			}
		}
		return sandbox.ConnectVerdict{Allow: true, Pin: true, Reason: "allowed port"}

	default:
		return sandbox.ConnectVerdict{Allow: true, Reason: "the policy does not restrict the network"}
	}
}

func (w *connectWatcher) portAllowed(port int) bool {
	if w.network == nil {
		return true
	}
	if w.proxy.IsValid() && port == int(w.proxy.Port()) {
		return true
	}
	return slices.Contains(w.network.Connect, uint16(port))
}
