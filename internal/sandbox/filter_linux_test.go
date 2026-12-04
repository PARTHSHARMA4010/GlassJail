//go:build linux

package sandbox

import (
	"encoding/binary"
	"testing"

	"github.com/PARTHSHARMA4010/GlassJail/internal/seccomp"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

// seccompData serializes the fields of struct seccomp_data a filter reads.
func seccompData(nr uint32, args ...uint64) []byte {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint32(b[0:], nr)
	binary.LittleEndian.PutUint32(b[4:], sys.AuditArch)
	for i, v := range args {
		binary.LittleEndian.PutUint64(b[16+8*i:], v)
	}
	return b
}

// TestRealFilterDecisions runs the filter GlassJail actually installs, in
// every combination it uses. Small hand-written filters behave; the one
// that matters is the full one, with sixteen file traps and three kinds of
// argument test in it.
func TestRealFilterDecisions(t *testing.T) {
	const (
		readOnly   = 0o2000000 // O_CLOEXEC, which a library load uses
		forWriting = 0o1       // O_WRONLY
	)

	for _, mode := range []struct {
		name               string
		connections, files bool
	}{
		{"nothing watched", false, false},
		{"connections watched", true, false},
		{"files watched", false, true},
		{"both watched", true, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			prog, err := seccomp.Build(filterSpec(mode.connections, mode.files))
			if err != nil {
				t.Fatal(err)
			}
			check := func(what string, want uint32, nr int, args ...uint64) {
				t.Helper()
				got, err := seccomp.Run(prog, seccompData(uint32(nr), args...))
				if err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Errorf("%s: action = %#x, want %#x", what, got, want)
				}
			}

			// Programs are always reported.
			check("execve", seccomp.RetUserNotif, sys.SysExecve)
			check("execveat", seccomp.RetUserNotif, sys.SysExecveat)
			// Reads and ordinary work are never touched.
			check("read", seccomp.RetAllow, 63 /* read */)
			check("mmap", seccomp.RetAllow, 222 /* mmap */)

			// The one that broke a library load: an open with no write
			// intent must never reach the supervisor.
			wantOpenRead := seccomp.RetAllow
			check("open for reading", wantOpenRead, sys.SysOpenat, 0, 0, readOnly)

			wantFileWrite := seccomp.RetAllow
			if mode.files {
				wantFileWrite = seccomp.RetUserNotif
			}
			check("open for writing", wantFileWrite, sys.SysOpenat, 0, 0, forWriting)
			check("unlinkat", wantFileWrite, sys.SysUnlinkat, 0, 0)

			wantNet := seccomp.RetAllow
			if mode.connections {
				wantNet = seccomp.RetUserNotif
			}
			check("connect", wantNet, sys.SysConnect)
			check("sendto with a destination", wantNet, sys.SysSendto, 0, 0, 0, 0, 0x7fff0000, 16)
			check("sendmsg", wantNet, sys.SysSendmsg)
			// A send on a connected socket carries no destination.
			check("sendto without a destination", seccomp.RetAllow, sys.SysSendto, 0, 0, 0, 0, 0, 0)

			wantBypass := seccomp.RetAllow
			if mode.connections || mode.files {
				wantBypass = seccomp.RetBlock
			}
			check("io_uring_setup", wantBypass, sys.SysIoUringSetup)

			// openat2's flags are in memory, not a register, so it is
			// refused rather than judged — but only where files matter.
			wantOpenat2 := seccomp.RetAllow
			if mode.files {
				wantOpenat2 = seccomp.RetBlock
			}
			check("openat2", wantOpenat2, sys.SysOpenat2)
		})
	}
}
