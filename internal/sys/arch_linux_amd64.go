package sys

// Architecture-specific values for linux/amd64.
const (
	SysSeccomp  = 317
	SysExecve   = 59
	SysExecveat = 322
	SysWaitid   = 247
	SysConnect  = 42

	// Datagram sends, which can carry a destination without a connect.
	SysSendto   = 44
	SysSendmsg  = 46
	SysSendmmsg = 307

	// File operations that can change what a path holds, including this
	// architecture's older calls that take no directory descriptor.
	SysOpenat    = 257
	SysOpenat2   = 437
	SysUnlinkat  = 263
	SysRenameat  = 264
	SysRenameat2 = 316
	SysLinkat    = 265
	SysSymlinkat = 266
	SysTruncate  = 76
	SysMkdirat   = 258
	SysOpen      = 2
	SysCreat     = 85
	SysUnlink    = 87
	SysRename    = 82
	SysLink      = 86
	SysSymlink   = 88
	SysMkdir     = 83
	SysRmdir     = 84

	AuditArch = 0xC000003E // AUDIT_ARCH_X86_64
	RejectX32 = true       // x32-ABI calls reuse numbers and would bypass the filter
)
