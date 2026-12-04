package intent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// maxSocketPath is below the kernel's limit for socket paths, with margin.
const maxSocketPath = 100

// socketPath returns a path short enough for the kernel to bind or dial.
// A long one is reached through the descriptor of its directory, which
// stays valid until release is called.
func socketPath(path string) (short string, release func(), err error) {
	if len(path) <= maxSocketPath {
		return path, func() {}, nil
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return "", nil, fmt.Errorf("intent: %w", err)
	}
	short = fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), filepath.Base(path))
	if len(short) > maxSocketPath {
		dir.Close()
		return "", nil, fmt.Errorf("intent: socket name %q is too long", filepath.Base(path))
	}
	return short, func() { dir.Close() }, nil
}

func marshal(a Announcement) ([]byte, error) {
	body, err := json.Marshal(a)
	if err != nil {
		return nil, fmt.Errorf("intent: %w", err)
	}
	if len(body) > MaxAnnouncement {
		return nil, fmt.Errorf("intent: the announcement is %d bytes, more than the %d allowed", len(body), MaxAnnouncement)
	}
	return body, nil
}
