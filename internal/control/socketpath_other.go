//go:build !linux

package control

import "fmt"

const maxSocketPath = 100

// socketPath rejects paths too long for the kernel; only Linux can work
// around the limit.
func socketPath(path string) (string, func(), error) {
	if len(path) > maxSocketPath {
		return "", nil, fmt.Errorf("control: socket path is too long (%d bytes)", len(path))
	}
	return path, func() {}, nil
}
