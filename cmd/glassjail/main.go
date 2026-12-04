// Command glassjail runs AI coding agents inside a kernel-enforced sandbox.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
)

var version = "dev"

const usage = `glassjail: see and control everything your AI coding agent does

Usage:
  glassjail doctor     report which sandbox protections this kernel supports
  glassjail version    print the version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "doctor":
		os.Exit(doctor(os.Stdout, kernel.Probe()))
	case "version", "--version":
		fmt.Println("glassjail", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "glassjail: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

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

	fmt.Fprintln(w, "\nProtections")
	for _, p := range kernel.Protections(f) {
		mark := "✓"
		if !p.Available {
			mark = "✗"
		}
		fmt.Fprintf(w, "  %s %-40s (%s)\n", mark, p.Name, p.Requires)
	}

	if f.LandlockABI < 1 || !f.SeccompNotif {
		fmt.Fprintln(w, "\nCore protections are missing; GlassJail cannot sandbox agents on this system.")
		return 1
	}
	return 0
}

func yesNo(ok bool) string {
	if ok {
		return "supported"
	}
	return "unsupported"
}
