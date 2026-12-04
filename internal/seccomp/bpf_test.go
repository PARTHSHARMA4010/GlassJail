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
)

// seccompData serializes the fields of struct seccomp_data the filter reads.
func seccompData(nr, arch uint32) []byte {
	b := make([]byte, 64)
	binary.NativeEndian.PutUint32(b[offNr:], nr)
	binary.NativeEndian.PutUint32(b[offArch:], arch)
	return b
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
				Notify:    []uint32{testExecve, testExecvat},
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

func TestBuildRejectsBadLists(t *testing.T) {
	if _, err := Build(FilterSpec{Arch: testArch}); err == nil {
		t.Error("empty notify list: want error")
	}
	if _, err := Build(FilterSpec{Arch: testArch, Notify: make([]uint32, maxNotify+1)}); err == nil {
		t.Error("oversized notify list: want error")
	}
}

func TestBuildLargestListJumpsCorrectly(t *testing.T) {
	nrs := make([]uint32, maxNotify)
	for i := range nrs {
		nrs[i] = uint32(1000 + i)
	}
	prog, err := Build(FilterSpec{Arch: testArch, RejectX32: true, Notify: nrs})
	if err != nil {
		t.Fatal(err)
	}
	for _, nr := range []uint32{nrs[0], nrs[maxNotify-1]} {
		if got, _ := Run(prog, seccompData(nr, testArch)); got != RetUserNotif {
			t.Errorf("nr %d: action = %#x, want notify", nr, got)
		}
	}
	if got, _ := Run(prog, seccompData(5, otherArch)); got != RetKillProcess {
		t.Errorf("foreign arch: action = %#x, want kill", got)
	}
}
