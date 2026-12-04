// Package seccomp builds GlassJail's seccomp BPF filter and talks to the
// kernel's user-notification interface ("the doorman").
package seccomp

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Classic BPF opcodes used by the filter (linux/bpf_common.h).
const (
	opLdAbsW = 0x20 // BPF_LD | BPF_W | BPF_ABS
	opJeqK   = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	opJgeK   = 0x35 // BPF_JMP | BPF_JGE | BPF_K
	opRetK   = 0x06 // BPF_RET | BPF_K
)

// Filter return actions (linux/seccomp.h).
const (
	RetKillProcess uint32 = 0x80000000
	RetUserNotif   uint32 = 0x7fc00000
	RetAllow       uint32 = 0x7fff0000
)

// Field offsets in struct seccomp_data.
const (
	offNr   = 0
	offArch = 4
)

const x32SyscallBit = 0x40000000

// maxNotify keeps every jump offset within BPF's 8-bit range.
const maxNotify = 200

// Instruction is one classic BPF instruction; its layout matches struct sock_filter.
type Instruction struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// FilterSpec describes which system calls are handed to the supervisor.
type FilterSpec struct {
	Arch      uint32   // AUDIT_ARCH_* value of the native architecture
	RejectX32 bool     // x86-64 only: kill x32-ABI system calls
	Notify    []uint32 // system call numbers sent to the supervisor
}

// Build compiles spec into a seccomp program:
//   - a foreign architecture kills the process, so syscall numbers can't be confused;
//   - listed system calls pause and go to the supervisor (SECCOMP_RET_USER_NOTIF);
//   - everything else is allowed.
func Build(spec FilterSpec) ([]Instruction, error) {
	n := len(spec.Notify)
	if n == 0 || n > maxNotify {
		return nil, fmt.Errorf("seccomp: notify list must contain 1-%d system calls, got %d", maxNotify, n)
	}

	prog := []Instruction{
		{Code: opLdAbsW, K: offArch},
		{Code: opJeqK, K: spec.Arch}, // false branch patched to "kill" below
		{Code: opLdAbsW, K: offNr},
	}
	x32Check := -1
	if spec.RejectX32 {
		x32Check = len(prog)
		prog = append(prog, Instruction{Code: opJgeK, K: x32SyscallBit})
	}
	firstNr := len(prog)
	for _, nr := range spec.Notify {
		prog = append(prog, Instruction{Code: opJeqK, K: nr})
	}
	allow := len(prog)
	notify, kill := allow+1, allow+2
	prog = append(prog,
		Instruction{Code: opRetK, K: RetAllow},
		Instruction{Code: opRetK, K: RetUserNotif},
		Instruction{Code: opRetK, K: RetKillProcess},
	)

	// Jump offsets count instructions to skip after the jump itself.
	prog[1].Jf = uint8(kill - 2)
	if x32Check >= 0 {
		prog[x32Check].Jt = uint8(kill - (x32Check + 1))
	}
	for i := firstNr; i < allow; i++ {
		prog[i].Jt = uint8(notify - (i + 1))
	}
	return prog, nil
}

// Run executes prog against a serialized struct seccomp_data and returns the
// filter's action. It understands only the instructions Build emits and
// exists so filters can be unit-tested without a Linux kernel.
func Run(prog []Instruction, data []byte) (uint32, error) {
	var a uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case opLdAbsW:
			if int(in.K)+4 > len(data) {
				return 0, fmt.Errorf("bpf: load out of range at pc=%d", pc)
			}
			a = binary.NativeEndian.Uint32(data[in.K:])
		case opJeqK:
			if a == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case opJgeK:
			if a >= in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case opRetK:
			return in.K, nil
		default:
			return 0, fmt.Errorf("bpf: unsupported opcode %#x at pc=%d", in.Code, pc)
		}
	}
	return 0, errors.New("bpf: program ended without returning")
}
