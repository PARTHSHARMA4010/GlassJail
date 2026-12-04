//go:build linux

package kernel

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// LANDLOCK_CREATE_RULESET_VERSION: return the highest supported ABI.
const landlockCreateRulesetVersion = 1 << 0

// Probe inspects the running kernel. It never fails; unknown values stay zero.
func Probe() Features {
	f := Features{OS: "linux", PtraceScope: -1}

	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err == nil {
		f.Release = cString(uts.Release[:])
	}

	abi, _, errno := syscall.Syscall(sys.SysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	switch {
	case errno == 0:
		f.LandlockABI = int(abi)
	case errors.Is(errno, syscall.ENOSYS):
		f.LandlockErr = "not built into this kernel"
	case errors.Is(errno, syscall.EOPNOTSUPP):
		f.LandlockErr = "built in but disabled at boot (add landlock to the lsm= kernel parameter)"
	default:
		f.LandlockErr = errno.Error()
	}

	if b, err := os.ReadFile("/proc/sys/kernel/seccomp/actions_avail"); err == nil {
		for _, action := range strings.Fields(string(b)) {
			if action == "user_notif" {
				f.SeccompNotif = true
			}
		}
	}

	if b, err := os.ReadFile("/sys/kernel/security/lsm"); err == nil {
		f.LSMs = strings.Split(strings.TrimSpace(string(b)), ",")
	}

	if b, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			f.PtraceScope = n
		}
	}
	return f
}

func cString[T int8 | uint8](b []T) string {
	var sb strings.Builder
	for _, c := range b {
		if c == 0 {
			break
		}
		sb.WriteByte(byte(c))
	}
	return sb.String()
}
