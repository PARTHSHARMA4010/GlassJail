package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

// maxRecordedWrites bounds how many allowed file changes one session
// records. A large build can write tens of thousands of files, and past
// this point the list stops being worth its size. Refusals are always
// recorded.
const maxRecordedWrites = 20000

// fileWatcher decides what to do when a process changes a file.
//
// It exists for two things the kernel's walls cannot do on their own:
// protecting a path inside a directory the command may otherwise write
// (Landlock rules only grant access, so they cannot carve out an
// exception), and explaining a refusal instead of letting the command fail
// with a bare permission error.
type fileWatcher struct {
	protect  []string // paths that may not change
	writable []string // paths the walls allow writing, including the standard devices
	devices  []string // the standard devices, whose use says nothing worth recording
	// announce is the directory holding the socket the command announces
	// its tool calls on. GlassJail's own machinery is left out of the
	// record, and allowed whatever the policy says about the directory it
	// happens to live in: a tool call announcing itself is not a file the
	// agent changed, and refusing it would silence the announcement.
	announce string
	emit     func(any)

	recorded atomic.Int64
	noticed  atomic.Bool
}

func newFileWatcher(r *policy.Resolved, announce string, emit func(any)) *fileWatcher {
	var devices []string
	for _, d := range sandbox.StandardDevices() {
		devices = append(devices, d.Path)
	}
	if announce != "" {
		announce = policy.Canonicalize(announce)
	}
	return &fileWatcher{
		protect:  r.Protect,
		writable: append(append([]string(nil), r.Write...), devices...),
		devices:  devices,
		announce: announce,
		emit:     emit,
	}
}

// watching reports whether there is anything to watch for.
func (w *fileWatcher) watching() bool { return len(w.protect) > 0 }

func (w *fileWatcher) decide(op sandbox.FileOp) sandbox.FileVerdict {
	v := w.verdict(op)
	// Writing to /dev/null or a terminal is not a change worth recording;
	// a shell redirect would otherwise show up as a file the agent edited.
	// Nor is GlassJail's own announcement channel: a tool call saying what
	// it is about to do would otherwise appear as a file the agent wrote.
	if v.Allow && (w.onlyDevices(op) || w.ownChannel(op)) {
		return v
	}
	if w.shouldRecord(v) {
		w.emit(op.Event(v))
	}
	return v
}

// onlyDevices reports whether every path the operation touches is one of
// the standard devices.
func (w *fileWatcher) onlyDevices(op sandbox.FileOp) bool {
	for _, target := range op.Targets() {
		if _, ok := covers(w.devices, target); !ok {
			return false
		}
	}
	return true
}

// ownChannel reports whether the operation only touches the directory the
// command announces its tool calls in.
func (w *fileWatcher) ownChannel(op sandbox.FileOp) bool {
	if w.announce == "" {
		return false
	}
	for _, target := range op.Targets() {
		if _, ok := covers([]string{w.announce}, target); !ok {
			return false
		}
	}
	return true
}

// shouldRecord keeps every refusal, and allowed changes up to a limit.
func (w *fileWatcher) shouldRecord(v sandbox.FileVerdict) bool {
	if !v.Allow {
		return true
	}
	if w.recorded.Add(1) <= maxRecordedWrites {
		return true
	}
	if w.noticed.CompareAndSwap(false, true) {
		w.emit(sandbox.FileOp{Kind: sandbox.FileWrite}.Event(sandbox.FileVerdict{
			Allow:  true,
			Reason: fmt.Sprintf("after %d changes, further allowed ones are not recorded", maxRecordedWrites),
		}))
	}
	return false
}

func (w *fileWatcher) verdict(op sandbox.FileOp) sandbox.FileVerdict {
	if op.Err != nil {
		return sandbox.FileVerdict{Reason: "the operation could not be read"}
	}
	if w.ownChannel(op) {
		return sandbox.FileVerdict{Allow: true, Reason: "GlassJail's own channel"}
	}
	for _, target := range op.Targets() {
		if target == "" {
			return sandbox.FileVerdict{Reason: "the path could not be resolved"}
		}
		if p, ok := covers(w.protect, target); ok {
			return sandbox.FileVerdict{
				Errno:  syscall.EACCES,
				Reason: fmt.Sprintf("the policy protects %s", p),
			}
		}
		// The walls would refuse this anyway, with nothing to say why.
		if _, ok := covers(w.writable, target); !ok {
			return sandbox.FileVerdict{
				Errno:  syscall.EACCES,
				Reason: "the policy does not allow changing anything here",
			}
		}
	}
	return sandbox.FileVerdict{Allow: true}
}

// covers returns the first path in list that is dir itself or an ancestor of it.
func covers(list []string, path string) (string, bool) {
	for _, p := range list {
		if p == "/" || path == p || strings.HasPrefix(path, p+string(filepath.Separator)) {
			return p, true
		}
	}
	return "", false
}
