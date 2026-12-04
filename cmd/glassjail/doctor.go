package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
)

// doctor prints the kernel report and returns a non-zero exit code when
// the core protections (filesystem walls and the doorman) are missing.
func doctor(w io.Writer, f kernel.Features) int {
	fmt.Fprintln(w, "GlassJail doctor")
	fmt.Fprintf(w, "  OS / kernel        %s %s\n", f.OS, f.Release)
	if f.LandlockABI > 0 {
		fmt.Fprintf(w, "  Landlock           ABI %d\n", f.LandlockABI)
	} else {
		fmt.Fprintf(w, "  Landlock           unavailable: %s\n", f.LandlockErr)
	}
	fmt.Fprintf(w, "  seccomp notify     %s\n", yesNo(f.SeccompNotif))
	if len(f.LSMs) > 0 {
		fmt.Fprintf(w, "  Security modules   %s\n", strings.Join(f.LSMs, ", "))
	}
	if f.PtraceScope >= 0 {
		fmt.Fprintf(w, "  Yama ptrace_scope  %d\n", f.PtraceScope)
	}

	fmt.Fprintln(w, "\nEnforced by the kernel")
	printProtections(w, f, "  ")

	fmt.Fprintln(w, "\nEnforced by GlassJail, which performs the call itself")
	for _, s := range kernel.Supervised(f) {
		fmt.Fprintf(w, "  · %-40s (%s)\n", s.Name, s.Note)
	}
	fmt.Fprintln(w, "  The kernel never runs these calls, so a refusal and an approval are both exact.")
	fmt.Fprintln(w, "  Calls that cannot be performed this way are refused: io_uring, openat2.")

	if f.LandlockABI < 1 || !f.SeccompNotif {
		fmt.Fprintln(w, "\nCore protections are missing; GlassJail cannot sandbox agents on this system.")
		return 1
	}
	return 0
}

func printProtections(w io.Writer, f kernel.Features, indent string) {
	for _, p := range kernel.Protections(f) {
		mark := "✓"
		if !p.Available {
			mark = "✗"
		}
		fmt.Fprintf(w, "%s%s %-40s (%s)\n", indent, mark, p.Name, p.Requires)
	}
}

func yesNo(ok bool) string {
	if ok {
		return "supported"
	}
	return "unsupported"
}
