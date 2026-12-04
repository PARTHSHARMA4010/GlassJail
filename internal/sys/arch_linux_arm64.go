package sys

// Architecture-specific values for linux/arm64.
const (
	SysSeccomp  = 277
	SysExecve   = 221
	SysExecveat = 281
	SysWaitid   = 95
	SysConnect  = 203

	AuditArch = 0xC00000B7 // AUDIT_ARCH_AARCH64
	RejectX32 = false
)
