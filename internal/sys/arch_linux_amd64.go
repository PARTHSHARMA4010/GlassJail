package sys

// Architecture-specific values for linux/amd64.
const (
	SysSeccomp  = 317
	SysExecve   = 59
	SysExecveat = 322
	SysWaitid   = 247
	SysConnect  = 42

	AuditArch = 0xC000003E // AUDIT_ARCH_X86_64
	RejectX32 = true       // x32-ABI calls reuse numbers and would bypass the filter
)
