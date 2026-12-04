//go:build linux

package control

import (
	"fmt"
	"os"
	"path/filepath"
)

// maxSocketPath is below the kernel's limit for UNIX socket paths (107
// bytes) with some margin.
const maxSocketPath = 100

// socketPath returns a path for bind or connect that is short enough for the
// kernel. A long path is reached through the descriptor of its directory
// (/proc/self/fd/N/name), which stays valid until release is called.
func socketPath(path string) (short string, release func(), err error) {
	if len(path) <= maxSocketPath {
		return path, func() {}, nil
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return "", nil, fmt.Errorf("control: %w", err)
	}
	short = fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), filepath.Base(path))
	if len(short) > maxSocketPath {
		dir.Close()
		return "", nil, fmt.Errorf("control: socket name %q is too long", filepath.Base(path))
	}
	return short, func() { dir.Close() }, nil
}
