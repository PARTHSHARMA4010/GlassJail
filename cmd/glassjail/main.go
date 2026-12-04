// Command glassjail runs AI coding agents inside a kernel-enforced sandbox.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

var version = "dev"

const usage = `glassjail: see and control everything your AI coding agent does

Usage:
  glassjail run [-o file] [-q] -- command [args...]
                       run a command and report every program it executes
  glassjail doctor     report which sandbox protections this kernel supports
  glassjail version    print the version
`

func main() {
	sandbox.MaybeLaunch() // must run first: may turn this process into the launcher

	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		os.Exit(run(os.Args[2:]))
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

func run(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	out := fs.String("o", "", "also write events as JSON Lines to `file`")
	quiet := fs.Bool("q", false, "do not print events to stderr")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: glassjail run [-o file] [-q] -- command [args...]\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	argv := fs.Args()
	if len(argv) == 0 {
		fs.Usage()
		return 2
	}

	var enc *json.Encoder
	if *out != "" {
		// Events can include command lines with secrets: keep the file private.
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "glassjail: %v\n", err)
			return sandbox.ExitInternal
		}
		defer f.Close()
		enc = json.NewEncoder(f)
		enc.SetEscapeHTML(false) // keep shell syntax such as '>' readable
	}

	code, err := sandbox.Run(sandbox.Options{
		Argv: argv,
		OnEvent: func(e sandbox.Event) {
			if enc != nil {
				if err := enc.Encode(e); err != nil {
					fmt.Fprintf(os.Stderr, "glassjail: write event: %v\n", err)
				}
			}
			if !*quiet && !e.Missing {
				fmt.Fprintf(os.Stderr, "glassjail: %s\n", e)
			}
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "glassjail: %v\n", err)
	}
	return code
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
