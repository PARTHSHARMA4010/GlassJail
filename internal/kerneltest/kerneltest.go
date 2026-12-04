// Package kerneltest gates tests that need specific kernel features. They
// skip on unsupported machines, but fail when GLASSJAIL_REQUIRE_KERNEL=1
// (set in CI and the dev VM) so missing coverage can never pass silently.
package kerneltest

import (
	"os"
	"testing"
)

// RequireEnv is the variable that turns missing kernel features into failures.
const RequireEnv = "GLASSJAIL_REQUIRE_KERNEL"

// Require skips or fails t when ok is false.
func Require(t testing.TB, ok bool, feature string) {
	t.Helper()
	if ok {
		return
	}
	if os.Getenv(RequireEnv) == "1" {
		t.Fatalf("kernel lacks %s, and %s=1 requires it", feature, RequireEnv)
	}
	t.Skipf("kernel lacks %s", feature)
}
