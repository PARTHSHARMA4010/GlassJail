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
	opAndK   = 0x54 // BPF_ALU | BPF_AND | BPF_K
	opJmpA   = 0x05 // BPF_JMP | BPF_JA
	opJeqK   = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	opJgeK   = 0x35 // BPF_JMP | BPF_JGE | BPF_K
	opRetK   = 0x06 // BPF_RET | BPF_K
)

// Filter return actions (linux/seccomp.h).
const (
	RetKillProcess uint32 = 0x80000000
	RetErrno       uint32 = 0x00050000 // the low 16 bits carry the error number
	RetUserNotif   uint32 = 0x7fc00000
	RetAllow       uint32 = 0x7fff0000
)

// errnoENOSYS is what a blocked call returns: the same answer a kernel
// without that call would give, so a library detects it and falls back to
// doing the work with calls that are watched.
const errnoENOSYS = 38

// RetBlock is the action for calls in FilterSpec.Block.
const RetBlock = RetErrno | errnoENOSYS

// Field offsets in struct seccomp_data: nr, arch, instruction pointer,
// then six 64-bit arguments.
const (
	offNr   = 0
	offArch = 4
	offArgs = 16
)

// argOffset is where the low 32 bits of an argument sit. Both supported
// architectures are little-endian, which checkArch enforces.
func argOffset(i int) uint32 { return uint32(offArgs + 8*i) }

const x32SyscallBit = 0x40000000

// maxJump is the furthest a classic BPF conditional jump can reach: its
// offsets are single bytes. Build reports an error rather than emitting a
// filter whose jumps would wrap around.
const maxJump = 255

// Instruction is one classic BPF instruction; its layout matches struct sock_filter.
type Instruction struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// ArgTest narrows a trap to the calls worth looking at, so the rest are
// allowed without reaching the supervisor. That is what makes intercepting
// file opens affordable: a build opens thousands of files to read them, and
// only the writes matter.
type ArgTest uint8

const (
	TestAlways  ArgTest = iota // intercept every call
	TestAnyBits                // intercept when the argument has any of Mask's bits set
	TestNonZero                // intercept when the argument is not zero, such as a pointer that is set
)

// Trap names a system call to intercept.
type Trap struct {
	Nr       uint32
	Test     ArgTest
	ArgIndex int    // 0-5; used by every test but TestAlways
	Mask     uint32 // tested against the low 32 bits of the argument, for TestAnyBits
}

// instructions is how many a trap's check block needs.
func (t Trap) instructions() int {
	switch t.Test {
	case TestAnyBits:
		return 3
	case TestNonZero:
		return 4 // both halves of the argument have to be looked at
	default:
		return 0
	}
}

// FilterSpec describes which system calls are handed to the supervisor.
type FilterSpec struct {
	Arch      uint32 // AUDIT_ARCH_* value of the native architecture
	RejectX32 bool   // x86-64 only: kill x32-ABI system calls
	Notify    []Trap
	// Block names calls that are refused outright, with the error a kernel
	// that lacked them would give. It is for calls that would otherwise
	// let a process do watched work unwatched; see sys.BypassSyscalls.
	Block []uint32
}

// Build compiles spec into a seccomp program:
//   - a foreign architecture kills the process, so syscall numbers can't be confused;
//   - listed system calls pause and go to the supervisor (SECCOMP_RET_USER_NOTIF),
//     subject to any argument mask;
//   - everything else is allowed.
func Build(spec FilterSpec) ([]Instruction, error) {
	if len(spec.Notify) == 0 {
		return nil, errors.New("seccomp: the notify list is empty")
	}
	for _, nr := range spec.Block {
		for _, t := range spec.Notify {
			if t.Nr == nr {
				return nil, fmt.Errorf("seccomp: syscall %d is both watched and blocked", nr)
			}
		}
	}
	for _, t := range spec.Notify {
		if t.Test != TestAlways && (t.ArgIndex < 0 || t.ArgIndex > 5) {
			return nil, fmt.Errorf("seccomp: argument index %d is out of range", t.ArgIndex)
		}
		if t.Test == TestAnyBits && t.Mask == 0 {
			return nil, fmt.Errorf("seccomp: syscall %d tests for bits but names none", t.Nr)
		}
		// A mask without the test that reads it would be quietly ignored,
		// and every call would be intercepted instead of the few meant.
		if t.Mask != 0 && t.Test != TestAnyBits {
			return nil, fmt.Errorf("seccomp: syscall %d names bits to test but its test is %d, not TestAnyBits", t.Nr, t.Test)
		}
	}

	// The program is laid out so that every jump goes forward, which is all
	// classic BPF allows: prologue, one dispatch entry per trap, the
	// argument checks, then the three verdicts.
	checkSize := 0
	for _, t := range spec.Notify {
		checkSize += t.instructions()
	}
	prologue := 3
	if spec.RejectX32 {
		prologue++
	}
	dispatch := prologue
	// +1 for the jump past the checks, which only forward jumps allow.
	checks := dispatch + len(spec.Notify) + len(spec.Block) + 1
	allow := checks + checkSize
	notify, blocked, kill := allow+1, allow+2, allow+3

	prog := make([]Instruction, 0, kill+1)
	var tooFar error
	jumpTo := func(target, from int) uint8 {
		offset := target - (from + 1)
		if offset < 0 || offset > maxJump {
			tooFar = fmt.Errorf("seccomp: the filter is too large: a jump of %d instructions exceeds the %d a BPF jump can reach; use fewer traps", offset, maxJump)
		}
		return uint8(offset)
	}

	prog = append(prog,
		Instruction{Code: opLdAbsW, K: offArch},
		Instruction{Code: opJeqK, K: spec.Arch, Jf: jumpTo(kill, 1)},
		Instruction{Code: opLdAbsW, K: offNr},
	)
	if spec.RejectX32 {
		prog = append(prog, Instruction{Code: opJgeK, K: x32SyscallBit, Jt: jumpTo(kill, 3)})
	}

	// Dispatch: each entry jumps to this call's check block, or straight to
	// the verdict when it has no mask, and otherwise falls through.
	check := checks
	for i, t := range spec.Notify {
		at := dispatch + i
		target := notify
		if size := t.instructions(); size > 0 {
			target = check
			check += size
		}
		prog = append(prog, Instruction{Code: opJeqK, K: t.Nr, Jt: jumpTo(target, at)})
	}
	for i, nr := range spec.Block {
		at := dispatch + len(spec.Notify) + i
		prog = append(prog, Instruction{Code: opJeqK, K: nr, Jt: jumpTo(blocked, at)})
	}
	prog = append(prog, Instruction{Code: opJmpA, K: uint32(allow - (checks - 1 + 1))})

	// One check block per narrowed call, in the same order the dispatch
	// entries point at them.
	for _, t := range spec.Notify {
		at := len(prog)
		switch t.Test {
		case TestAnyBits:
			prog = append(prog,
				Instruction{Code: opLdAbsW, K: argOffset(t.ArgIndex)},
				Instruction{Code: opAndK, K: t.Mask},
				Instruction{Code: opJeqK, K: 0, Jt: jumpTo(allow, at+2), Jf: jumpTo(notify, at+2)},
			)
		case TestNonZero:
			// Both halves matter: a pointer can have only its high bits set.
			prog = append(prog,
				Instruction{Code: opLdAbsW, K: argOffset(t.ArgIndex)},
				Instruction{Code: opJeqK, K: 0, Jf: jumpTo(notify, at+1)},
				Instruction{Code: opLdAbsW, K: argOffset(t.ArgIndex) + 4},
				Instruction{Code: opJeqK, K: 0, Jt: jumpTo(allow, at+3), Jf: jumpTo(notify, at+3)},
			)
		}
	}

	prog = append(prog,
		Instruction{Code: opRetK, K: RetAllow},
		Instruction{Code: opRetK, K: RetUserNotif},
		Instruction{Code: opRetK, K: RetBlock},
		Instruction{Code: opRetK, K: RetKillProcess},
	)
	if tooFar != nil {
		return nil, tooFar
	}
	if len(prog) != kill+1 {
		return nil, fmt.Errorf("seccomp: built %d instructions, expected %d", len(prog), kill+1)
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
			a = binary.LittleEndian.Uint32(data[in.K:])
		case opAndK:
			a &= in.K
		case opJmpA:
			pc += int(in.K)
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
