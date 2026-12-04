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

// Protections maps raw kernel features to the protections GlassJail relies on.
func Protections(f Features) []Protection {
	abi := f.LandlockABI
	return []Protection{
		{"Filesystem walls (read/write/execute)", abi >= 1, "Landlock ABI 1"},
		{"Cross-directory rename/link control", abi >= 2, "Landlock ABI 2"},
		{"TCP connect/bind port rules", abi >= 4, "Landlock ABI 4"},
		{"Device ioctl restrictions", abi >= 5, "Landlock ABI 5"},
		{"Signal and abstract-socket scoping", abi >= 6, "Landlock ABI 6"},
		{"Pathname UNIX socket rules", abi >= 9, "Landlock ABI 9"},
		{"UDP port rules", abi >= 10, "Landlock ABI 10"},
		{"Interactive approvals (doorman)", f.SeccompNotif, "seccomp user-notify"},
	}
}
