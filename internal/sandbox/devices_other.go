//go:build !linux

package sandbox

// StandardDevices is empty outside Linux, where nothing is confined.
func StandardDevices() []PathRule { return nil }
