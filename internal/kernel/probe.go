// Package kernel detects which sandboxing features the running kernel supports.
package kernel

// Features describes the sandboxing capabilities of the running kernel.
type Features struct {
	OS           string
	Release      string   // kernel release, e.g. "7.0.0-12-generic"
	LandlockABI  int      // 0 when Landlock is unavailable
	LandlockErr  string   // reason Landlock is unavailable, if it is
	SeccompNotif bool     // seccomp user-notify (SECCOMP_RET_USER_NOTIF)
	LSMs         []string // active Linux security modules, if readable
	PtraceScope  int      // Yama ptrace_scope, -1 when unknown
}

// Protection is one sandbox capability and whether this kernel provides it.
type Protection struct {
	Name      string
	Available bool
	Requires  string
}

// Protections maps raw kernel features to the protections GlassJail asks the
// kernel for. Every entry here is a rule GlassJail installs when the feature
// is present: nothing is listed that the code does not request, so a ✓ always
// means a kernel-enforced boundary.
func Protections(f Features) []Protection {
	abi := f.LandlockABI
	return []Protection{
		{"Filesystem walls (read/write/execute)", abi >= 1, "Landlock ABI 1"},
		{"Cross-directory rename/link control", abi >= 2, "Landlock ABI 2"},
		{"TCP connect/bind port rules", abi >= 4, "Landlock ABI 4"},
		{"Device ioctl restrictions", abi >= 5, "Landlock ABI 5"},
		{"Signal and abstract-socket scoping", abi >= 6, "Landlock ABI 6"},
		{"Interactive approvals (doorman)", f.SeccompNotif, "seccomp user-notify"},
	}
}

// Supervision is a decision no kernel rule can express, which GlassJail
// therefore makes itself, with a note on why.
type Supervision struct {
	Name string
	Note string
}

// Supervised lists what GlassJail decides by intercepting a system call and
// then carrying it out itself, rather than letting the kernel run the call
// it has just read the arguments of.
//
// Performing it is what makes the decision hold: a path or an address the
// kernel resolves a second time, from memory the process can rewrite, need
// not be the one that was judged. So a refusal is exact and so is an
// approval. Where the call cannot be performed faithfully — io_uring,
// openat2, a message carrying a descriptor — it is refused instead.
func Supervised(f Features) []Supervision {
	udp := "Landlock ABI 10 could enforce it, which GlassJail does not request"
	if f.LandlockABI < 10 {
		udp = "no kernel rule below Landlock ABI 10"
	}
	return []Supervision{
		{"Protected paths inside the project", "no Landlock rule can express it"},
		{"Per-destination network rules", "the kernel's rules are by port only"},
		{"UDP destinations", udp},
	}
}
