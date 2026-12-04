package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/report"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

func sessionsCmd(w io.Writer, args []string) int {
	fs := flag.NewFlagSet("sessions", flag.ContinueOnError)
	limit := fs.Int("n", 20, "show at most `n` sessions (0: all)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	store, err := record.DefaultStore()
	if err != nil {
		errorf("%v", err)
		return 1
	}
	all, err := store.List()
	if err != nil {
		errorf("%v", err)
		return 1
	}
	if len(all) == 0 {
		fmt.Fprintln(w, "No sessions recorded yet. Run a command with 'glassjail run -- <command>'.")
		return 0
	}
	if *limit > 0 && len(all) > *limit {
		all = all[:*limit]
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SESSION\tSTARTED\tTOOK\tEXIT\tEVENTS\tWALLS\tCOMMAND")
	for _, s := range all {
		took, exit := "-", "incomplete"
		if s.Finished() {
			took, exit = report.Round(s.Duration()).String(), fmt.Sprint(*s.ExitCode)
		}
		walls := "off"
		if s.Walls {
			walls = "on"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", s.ID, s.Started.Local().Format("2006-01-02 15:04"),
			took, exit, s.Events, walls, truncateCommand(sandbox.FormatArgv(s.Argv), 60))
	}
	tw.Flush()
	return 0
}

func reportCmd(w io.Writer, args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the summary as JSON")
	all := fs.Bool("all", false, "do not truncate the program list, process tree, or timeline")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: glassjail report [flags] [session]\n\n"+
			"session is a session ID, a unique prefix of one, or \"last\" (the default).\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return 2
	}
	store, err := record.DefaultStore()
	if err != nil {
		errorf("%v", err)
		return 1
	}
	sess, err := store.Find(fs.Arg(0))
	if err != nil {
		errorf("%v", err)
		return 1
	}
	summary, err := report.Load(store, sess)
	if err != nil {
		errorf("%v", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(summary); err != nil {
			errorf("%v", err)
			return 1
		}
		return 0
	}
	report.WriteText(w, summary, *all)
	return 0
}

func truncateCommand(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}
