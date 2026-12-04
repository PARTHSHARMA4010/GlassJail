//go:build !linux

package kernel

import "runtime"

// Probe reports no sandbox support: GlassJail relies on Linux-only kernel features.
func Probe() Features {
	return Features{
		OS:          runtime.GOOS,
		LandlockErr: "Landlock is Linux-only",
		PtraceScope: -1,
	}
}
