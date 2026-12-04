//go:build linux

package landlock

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kerneltest"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sys"
)

const (
	childEnv         = "GLASSJAIL_LANDLOCK_TEST_CHILD"
	allowedFileEnv   = "GLASSJAIL_ALLOWED_FILE"
	forbiddenFileEnv = "GLASSJAIL_FORBIDDEN_FILE"

	exitAllowedFailed   = 10
	exitForbiddenRead   = 11
	exitUnexpectedError = 12
	exitSetupError      = 3
)

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "read" {
		readChild()
		return
	}
	os.Exit(m.Run())
}

// readChild confines itself to the allowed file's directory, then checks that
// the allowed file is readable and the forbidden one is not.
func readChild() {
	runtime.LockOSThread()
	allowed, forbidden := os.Getenv(allowedFileEnv), os.Getenv(forbiddenFileEnv)
	fail := func(code int, err error) {
		fmt.Fprintln(os.Stderr, "child:", err)
		os.Exit(code)
	}

	rs, err := New(Attr{HandledFS: AccessFSReadFile | AccessFSReadDir})
	if err != nil {
		fail(exitSetupError, err)
	}
	if err := rs.AllowPath(filepath.Dir(allowed), AccessFSReadFile|AccessFSReadDir); err != nil {
		fail(exitSetupError, err)
	}
	if err := sys.SetNoNewPrivs(); err != nil {
		fail(exitSetupError, err)
	}
	if err := rs.RestrictSelf(); err != nil {
		fail(exitSetupError, err)
	}
	rs.Close()

	if _, err := os.ReadFile(allowed); err != nil {
		fail(exitAllowedFailed, err)
	}
	_, err = os.ReadFile(forbidden)
	switch {
	case err == nil:
		fail(exitForbiddenRead, errors.New("read outside the allowed directory succeeded"))
	case !errors.Is(err, syscall.EACCES):
		fail(exitUnexpectedError, err)
	}
	os.Exit(0)
}

func TestRestrictReads(t *testing.T) {
	kerneltest.Require(t, kernel.Probe().LandlockABI >= 1, "Landlock")
	allowed := filepath.Join(t.TempDir(), "allowed.txt")
	forbidden := filepath.Join(t.TempDir(), "forbidden.txt")
	for _, p := range []string{allowed, forbidden} {
		if err := os.WriteFile(p, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(),
		childEnv+"=read", allowedFileEnv+"="+allowed, forbiddenFileEnv+"="+forbidden)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child failed: %v\n%s", err, out)
	}

	// The restriction applied only to the child: this process can still read both.
	if _, err := os.ReadFile(forbidden); err != nil {
		t.Errorf("parent lost access to %s: %v", forbidden, err)
	}
}

// A kernel newer than this package knows about is worth hearing about: it
// may be able to enforce something GlassJail currently decides by watching
// system calls, such as UDP ports or UNIX socket paths. The fix is to read
// what the new version added and request it, not to guess.
func TestKernelIsNotNewerThanThisPackageKnows(t *testing.T) {
	abi := ABI()
	if abi == 0 {
		t.Skip("Landlock is unavailable")
	}
	if abi > KnownABI {
		t.Errorf("this kernel supports Landlock ABI %d, but this package knows up to %d: "+
			"check what the newer versions added (see docs/IMPLEMENTATION.md, I3)", abi, KnownABI)
	}
}
