package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

func runCmd(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	policyFile := fs.String("policy", "", "policy `file` (default: the project's "+policy.FileName+", else the built-in policy)")
	project := fs.String("project", ".", "project `directory`; relative policy paths are resolved here")
	noWalls := fs.Bool("no-walls", false, "observe only: report activity without confining the command")
	out := fs.String("o", "", "also write events as JSON Lines to `file`")
	quiet := fs.Bool("q", false, "do not print GlassJail's own messages and events")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: glassjail run [flags] -- command [args...]\n\n")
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
	say := func(format string, args ...any) {
		if !*quiet {
			errorf(format, args...)
		}
	}

	opts := sandbox.Options{Argv: argv}
	if *noWalls {
		if *policyFile != "" {
			errorf("-policy and -no-walls cannot be combined")
			return 2
		}
		say("walls off: observing only")
	} else {
		proj, err := filepath.Abs(*project)
		if err != nil {
			errorf("%v", err)
			return sandbox.ExitInternal
		}
		store, err := policy.DefaultTrustStore()
		if err != nil {
			errorf("%v", err)
			return sandbox.ExitInternal
		}
		s, err := loadSetup(*policyFile, proj, store)
		if err != nil {
			errorf("%v", err)
			explainPolicyError(err)
			return sandbox.ExitInternal
		}
		opts.Walls, opts.Env = s.walls, s.env
		network := "unrestricted"
		if s.walls.RestrictNetwork {
			network = fmt.Sprintf("TCP connect %v, bind %v", s.walls.Connect, s.walls.Bind)
		}
		say("walls on: %s policy · Landlock ABI %d · network %s", s.source, kernel.Probe().LandlockABI, network)
	}

	var enc *json.Encoder
	if *out != "" {
		// Events can include command lines with secrets: keep the file private.
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			errorf("%v", err)
			return sandbox.ExitInternal
		}
		defer f.Close()
		enc = json.NewEncoder(f)
		enc.SetEscapeHTML(false) // keep shell syntax such as '>' readable
	}

	opts.OnEvent = func(e sandbox.Event) {
		if enc != nil {
			if err := enc.Encode(e); err != nil {
				errorf("write event: %v", err)
			}
		}
		if !e.Missing {
			say("%s", e)
		}
	}
	code, err := sandbox.Run(opts)
	if err != nil {
		errorf("%v", err)
	}
	return code
}
