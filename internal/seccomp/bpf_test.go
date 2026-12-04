package seccomp

import (
	"encoding/binary"
	"testing"
)

const (
	testArch    = 0xC00000B7 // AUDIT_ARCH_AARCH64
	otherArch   = 0x40000003 // AUDIT_ARCH_I386
	testExecve  = 221
	testOpenat  = 56
	testExecvat = 281
	testUnlink  = 35
)

// write-intent flags, as the file traps use them
const (
	oWronly = 0o1
	oRdwr   = 0o2
	oCreat  = 0o100
	oTrunc  = 0o1000

	writeIntent = oWronly | oRdwr | oCreat | oTrunc
)

// seccompData serializes the fields of struct seccomp_data the filter reads.
func seccompData(nr, arch uint32, args ...uint64) []byte {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint32(b[offNr:], nr)
	binary.LittleEndian.PutUint32(b[offArch:], arch)
	for i, v := range args {
		binary.LittleEndian.PutUint64(b[offArgs+8*i:], v)
	}
	return b
}

func traps(nrs ...uint32) []Trap {
	out := make([]Trap, len(nrs))
	for i, nr := range nrs {
		out[i] = Trap{Nr: nr}
	}
	return out
}

func TestBuildDecisions(t *testing.T) {
	tests := []struct {
		name      string
		rejectX32 bool
		nr, arch  uint32
		want      uint32
	}{
		{"notified syscall", false, testExecve, testArch, RetUserNotif},
		{"second notified syscall", false, testExecvat, testArch, RetUserNotif},
		{"other syscall allowed", false, testOpenat, testArch, RetAllow},
		{"foreign architecture killed", false, testExecve, otherArch, RetKillProcess},
		{"x32 call killed", true, testExecve | x32SyscallBit, testArch, RetKillProcess},
		{"x32 check keeps native calls", true, testExecve, testArch, RetUserNotif},
		{"x32 check allows others", true, testOpenat, testArch, RetAllow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prog, err := Build(FilterSpec{
				Arch:      testArch,
				RejectX32: tt.rejectX32,
				Notify:    traps(testExecve, testExecvat),
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := Run(prog, seccompData(tt.nr, tt.arch))
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("action = %#x, want %#x", got, tt.want)
			}
		})
	}
}

// A mask makes the filter intercept only the calls worth looking at: file
// opens that intend to write, and not the far more numerous reads.
func TestBuildArgumentMasks(t *testing.T) {
	spec := FilterSpec{
		Arch:   testArch,
		Notify: []Trap{{Nr: testExecve}, {Nr: testOpenat, Test: TestAnyBits, ArgIndex: 2, Mask: writeIntent}, {Nr: testUnlink}},
	}
	prog, err := Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		nr    uint32
		flags uint64
		want  uint32
	}{
		{"read-only open allowed", testOpenat, 0, RetAllow},
		{"open for writing", testOpenat, oWronly, RetUserNotif},
		{"open for both", testOpenat, oRdwr, RetUserNotif},
		{"create", testOpenat, oCreat, RetUserNotif},
		{"truncate", testOpenat, oTrunc, RetUserNotif},
		{"read-only with other flags allowed", testOpenat, 0o200000 /* O_PATH */, RetAllow},
		{"create with other flags", testOpenat, oCreat | 0o2000000, RetUserNotif},
		{"unmasked call before the masked one", testExecve, 0, RetUserNotif},
		{"unmasked call after the masked one", testUnlink, 0, RetUserNotif},
		{"unlisted call", 999, 0, RetAllow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Run(prog, seccompData(tt.nr, testArch, 0, 0, tt.flags))
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("action = %#x, want %#x", got, tt.want)
			}
		})
	}
}

// Only the low 32 bits of an argument are tested; the flags of every call
// that carries them fit there.
func TestBuildMaskIgnoresHighBits(t *testing.T) {
	prog, err := Build(FilterSpec{Arch: testArch, Notify: []Trap{{Nr: testOpenat, Test: TestAnyBits, ArgIndex: 2, Mask: oWronly}}})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := Run(prog, seccompData(testOpenat, testArch, 0, 0, 1<<40)); got != RetAllow {
		t.Errorf("high bits only: action = %#x, want allow", got)
	}
	if got, _ := Run(prog, seccompData(testOpenat, testArch, 0, 0, 1<<40|oWronly)); got != RetUserNotif {
		t.Errorf("high bits plus a matching flag: action = %#x, want notify", got)
	}
}

func TestBuildMasksOnSeveralArguments(t *testing.T) {
	prog, err := Build(FilterSpec{Arch: testArch, Notify: []Trap{
		{Nr: 10, Test: TestAnyBits, ArgIndex: 0, Mask: 0x1},
		{Nr: 11, Test: TestAnyBits, ArgIndex: 5, Mask: 0x2},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := Run(prog, seccompData(10, testArch, 1)); got != RetUserNotif {
		t.Errorf("first argument: action = %#x", got)
	}
	if got, _ := Run(prog, seccompData(11, testArch, 0, 0, 0, 0, 0, 2)); got != RetUserNotif {
		t.Errorf("sixth argument: action = %#x", got)
	}
	if got, _ := Run(prog, seccompData(11, testArch, 2, 0, 0, 0, 0, 0)); got != RetAllow {
		t.Errorf("the mask must look at the named argument only: action = %#x", got)
	}
}

// Blocked calls answer as a kernel without them would, so a library falls
// back to doing the work with calls that are watched.
func TestBuildBlockedCalls(t *testing.T) {
	const ioUringSetup, ioUringEnter = 425, 426
	prog, err := Build(FilterSpec{
		Arch:      testArch,
		RejectX32: true,
		Notify:    []Trap{{Nr: testExecve}, {Nr: testOpenat, Test: TestAnyBits, ArgIndex: 2, Mask: writeIntent}},
		Block:     []uint32{ioUringSetup, ioUringEnter},
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		nr   uint32
		args []uint64
		want uint32
	}{
		{"blocked call", ioUringSetup, nil, RetBlock},
		{"second blocked call", ioUringEnter, nil, RetBlock},
		{"watched call still watched", testExecve, nil, RetUserNotif},
		{"masked call still masked", testOpenat, []uint64{0, 0, oWronly}, RetUserNotif},
		{"masked call still allowed when reading", testOpenat, []uint64{0, 0, 0}, RetAllow},
		{"other calls allowed", 777, nil, RetAllow},
		{"foreign architecture still killed", testExecve, nil, RetKillProcess},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			arch := uint32(testArch)
			if tt.name == "foreign architecture still killed" {
				arch = otherArch
			}
			got, err := Run(prog, seccompData(tt.nr, arch, tt.args...))
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("action = %#x, want %#x", got, tt.want)
			}
		})
	}
	// The error must be the one a kernel lacking the call would give.
	if RetBlock&0xffff != 38 {
		t.Errorf("blocked calls return error %d, want ENOSYS (38)", RetBlock&0xffff)
	}
}

// A non-zero test is for a pointer argument that may or may not be set,
// such as the destination of a datagram: a send on a connected socket
// passes none and is not worth looking at.
func TestBuildNonZeroTest(t *testing.T) {
	const sendto = 206
	prog, err := Build(FilterSpec{
		Arch: testArch,
		Notify: []Trap{
			{Nr: testExecve},
			{Nr: sendto, Test: TestNonZero, ArgIndex: 4},
			{Nr: testOpenat, Test: TestAnyBits, ArgIndex: 2, Mask: writeIntent},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		nr   uint32
		args []uint64
		want uint32
	}{
		{"no destination", sendto, []uint64{3, 0, 0, 0, 0, 0}, RetAllow},
		{"destination set", sendto, []uint64{3, 0, 0, 0, 0x7fff1234, 16}, RetUserNotif},
		{"destination above four gigabytes", sendto, []uint64{3, 0, 0, 0, 1 << 36, 16}, RetUserNotif},
		{"low word zero, high word set", sendto, []uint64{3, 0, 0, 0, 1 << 32, 16}, RetUserNotif},
		{"the other traps still work", testExecve, nil, RetUserNotif},
		{"and the masked one", testOpenat, []uint64{0, 0, oWronly}, RetUserNotif},
		{"and its allow path", testOpenat, []uint64{0, 0, 0}, RetAllow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Run(prog, seccompData(tt.nr, testArch, tt.args...))
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("action = %#x, want %#x", got, tt.want)
			}
		})
	}
}

func TestBuildRejectsBadSpecs(t *testing.T) {
	if _, err := Build(FilterSpec{Arch: testArch}); err == nil {
		t.Error("empty notify list: want error")
	}
	if _, err := Build(FilterSpec{Arch: testArch, Notify: []Trap{{Nr: 1, Test: TestAnyBits, ArgIndex: 9, Mask: 1}}}); err == nil {
		t.Error("argument index out of range: want error")
	}
	if _, err := Build(FilterSpec{Arch: testArch, Notify: traps(5), Block: []uint32{5}}); err == nil {
		t.Error("a call both watched and blocked: want error")
	}
	if _, err := Build(FilterSpec{Arch: testArch, Notify: []Trap{{Nr: 1, Test: TestAnyBits, ArgIndex: 0}}}); err == nil {
		t.Error("a bit test naming no bits: want error")
	}
	// A filter so large that its jumps could not reach the verdicts.
	tooMany := make([]Trap, 300)
	for i := range tooMany {
		tooMany[i] = Trap{Nr: uint32(i)}
	}
	if _, err := Build(FilterSpec{Arch: testArch, Notify: tooMany}); err == nil {
		t.Error("oversized filter: want error")
	}
}

func TestBuildLargestListJumpsCorrectly(t *testing.T) {
	// Fill the program, half of the traps carrying a mask.
	var list []Trap
	for i := range 40 {
		list = append(list, Trap{Nr: uint32(1000 + i)})
		list = append(list, Trap{Nr: uint32(2000 + i), Test: TestAnyBits, ArgIndex: 2, Mask: oWronly})
	}
	prog, err := Build(FilterSpec{Arch: testArch, RejectX32: true, Notify: list})
	if err != nil {
		t.Fatal(err)
	}
	for _, nr := range []uint32{1000, 1039} {
		if got, _ := Run(prog, seccompData(nr, testArch)); got != RetUserNotif {
			t.Errorf("unmasked nr %d: action = %#x, want notify", nr, got)
		}
	}
	for _, nr := range []uint32{2000, 2039} {
		if got, _ := Run(prog, seccompData(nr, testArch, 0, 0, oWronly)); got != RetUserNotif {
			t.Errorf("masked nr %d with the flag: action = %#x, want notify", nr, got)
		}
		if got, _ := Run(prog, seccompData(nr, testArch, 0, 0, 0)); got != RetAllow {
			t.Errorf("masked nr %d without the flag: action = %#x, want allow", nr, got)
		}
	}
	if got, _ := Run(prog, seccompData(5, otherArch)); got != RetKillProcess {
		t.Errorf("foreign arch: action = %#x, want kill", got)
	}
	if got, _ := Run(prog, seccompData(99, testArch)); got != RetAllow {
		t.Errorf("unlisted call: action = %#x, want allow", got)
	}
}
