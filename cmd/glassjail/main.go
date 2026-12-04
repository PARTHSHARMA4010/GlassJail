// Command glassjail runs AI coding agents inside a kernel-enforced sandbox.
package main

import (
	"fmt"
	"os"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

var version = "dev"

const usage = `glassjail: see and control everything your AI coding agent does

Usage:
  glassjail run [flags] -- command [args...]
                       run a command inside the walls
  glassjail watch      answer approval prompts for a running session
  glassjail ui [session]
                       open a dashboard for a session in your browser
  glassjail tool-call start|end
                       announce what an agent is doing, from inside a session
  glassjail sessions   list recorded sessions
  glassjail report [session]
                       summarize what a session did (default: the last one)
                       -html file writes a shareable single-file report
  glassjail policy init|trust|forget|show
                       create, approve, or inspect a project's policy
  glassjail doctor     report which sandbox protections this kernel supports
  glassjail version    print the version

Run 'glassjail run -h' or 'glassjail policy -h' for details.
`

func main() {
	sandbox.MaybeLaunch() // must run first: may turn this process into the launcher

	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		os.Exit(runCmd(os.Args[2:]))
	case "watch":
		os.Exit(watchCmd(os.Stdin, os.Stdout, os.Args[2:]))
	case "tool-call":
		os.Exit(toolCallCmd(os.Stdout, os.Args[2:]))
	case "ui":
		os.Exit(uiCmd(os.Stdout, os.Args[2:]))
	case "sessions":
		os.Exit(sessionsCmd(os.Stdout, os.Args[2:]))
	case "report":
		os.Exit(reportCmd(os.Stdout, os.Args[2:]))
	case "policy":
		os.Exit(policyCmd(os.Args[2:]))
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

func errorf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "glassjail: "+format+"\n", args...)
}
