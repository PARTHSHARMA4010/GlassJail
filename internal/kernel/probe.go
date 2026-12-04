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

// Watch is a channel GlassJail decides by intercepting system calls rather
// than by a kernel rule, with a note on why.
type Watch struct {
	Name string
	Note string
}

// Watched lists what GlassJail decides by watching calls on any kernel. A
// refusal is exact, because the call never runs; an approval is a statement
// about what was asked for, because the arguments live in the calling
// process's memory. The last two name newer Landlock rights that could
// enforce them instead, which GlassJail does not request yet — so doctor
// reports them here rather than as kernel-enforced protections, even on a
// kernel that has them.
func Watched(f Features) []Watch {
	udp, unix := "Landlock ABI 10 could enforce it", "Landlock ABI 9 could enforce it"
	if f.LandlockABI < 10 {
		udp = "no kernel rule below Landlock ABI 10"
	}
	if f.LandlockABI < 9 {
		unix = "no kernel rule below Landlock ABI 9"
	}
	return []Watch{
		{"Protected paths inside the project", "no Landlock rule can express it"},
		{"Per-destination network rules", "the kernel's rules are by port only"},
		{"UDP destinations", udp},
		{"Pathname UNIX socket destinations", unix},
	}
}
