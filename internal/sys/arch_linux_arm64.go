package sys

// Architecture-specific values for linux/arm64.
const (
	SysSeccomp  = 277
	SysExecve   = 221
	SysExecveat = 281
	SysWaitid   = 95
	SysConnect  = 203

	// Datagram sends, which can carry a destination without a connect.
	SysSendto   = 206
	SysSendmsg  = 211
	SysSendmmsg = 269

	// File operations that can change what a path holds. This
	// architecture has no legacy calls without a directory descriptor.
	SysOpenat    = 56
	SysOpenat2   = 437
	SysUnlinkat  = 35
	SysRenameat  = 38
	SysRenameat2 = 276
	SysLinkat    = 37
	SysSymlinkat = 36
	SysTruncate  = 45
	SysMkdirat   = 34
	SysOpen      = -1
	SysCreat     = -1
	SysUnlink    = -1
	SysRename    = -1
	SysLink      = -1
	SysSymlink   = -1
	SysMkdir     = -1
	SysRmdir     = -1

	AuditArch = 0xC00000B7 // AUDIT_ARCH_AARCH64
	RejectX32 = false
)
