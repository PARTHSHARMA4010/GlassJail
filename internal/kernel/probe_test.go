package kernel

import (
	"strings"
	"testing"
)

func TestProtections(t *testing.T) {
	tests := []struct {
		name      string
		features  Features
		wantAvail int
	}{
		{"no support", Features{}, 0},
		{"notify only", Features{SeccompNotif: true}, 1},
		{"ABI 4 with notify", Features{LandlockABI: 4, SeccompNotif: true}, 4},
		{"ABI 6", Features{LandlockABI: 6}, 5},
		{"ABI 10 with notify", Features{LandlockABI: 10, SeccompNotif: true}, 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := 0
			for _, p := range Protections(tt.features) {
				if p.Available {
					got++
				}
			}
			if got != tt.wantAvail {
				t.Errorf("available protections = %d, want %d", got, tt.wantAvail)
			}
		})
	}
}

// Nothing in Protections may be a channel GlassJail only watches: a ✓ from
// doctor has to mean the kernel enforces it. These two names moved to
// Watched when it turned out no code requested the newer Landlock rights.
func TestProtectionsOmitsWatchedChannels(t *testing.T) {
	for _, f := range []Features{{}, {LandlockABI: 12, SeccompNotif: true}} {
		for _, p := range Protections(f) {
			for _, bad := range []string{"UDP", "UNIX"} {
				if strings.Contains(p.Name, bad) {
					t.Errorf("Protections lists %q, which GlassJail decides by watching calls", p.Name)
				}
			}
		}
		if len(Watched(f)) == 0 {
			t.Error("Watched is empty")
		}
	}
}

// On a kernel old enough to lack the right, the note says so rather than
// suggesting a rule GlassJail could have used.
func TestWatchedNotesTheKernel(t *testing.T) {
	old, recent := Watched(Features{LandlockABI: 8}), Watched(Features{LandlockABI: 12})
	for i := range old {
		if old[i].Name != recent[i].Name {
			t.Fatalf("Watched reordered between kernels: %q vs %q", old[i].Name, recent[i].Name)
		}
		if old[i].Name == "UDP destinations" && old[i].Note == recent[i].Note {
			t.Errorf("UDP note is %q on both ABI 8 and ABI 12", old[i].Note)
		}
	}
}

func TestProbeDoesNotPanic(t *testing.T) {
	f := Probe()
	if f.OS == "" {
		t.Fatal("Probe returned empty OS")
	}
	t.Logf("%+v", f)
}
