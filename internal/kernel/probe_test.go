package kernel

import "testing"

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
		{"ABI 10 with notify", Features{LandlockABI: 10, SeccompNotif: true}, 8},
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

func TestProbeDoesNotPanic(t *testing.T) {
	f := Probe()
	if f.OS == "" {
		t.Fatal("Probe returned empty OS")
	}
	t.Logf("%+v", f)
}
