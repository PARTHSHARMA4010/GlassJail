package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/PARTHSHARMA4010/GlassJail/internal/control"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/ui"
)

func uiCmd(out io.Writer, args []string) int {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	port := fs.Int("port", 0, "listen on this `port` of 127.0.0.1 (0: pick a free one)")
	open := fs.Bool("open", false, "also open the dashboard in your browser")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: glassjail ui [flags] [session]\n\n"+
			"Opens a dashboard for a session: what ran, where it connected, and any\n"+
			"approval prompts waiting. With no argument it picks the running session,\n"+
			"else the most recent one. The dashboard is reachable only from this\n"+
			"machine, and only with the link printed below.\n\n")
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
	sess, err := pickSession(store, fs.Arg(0))
	if err != nil {
		errorf("%v", err)
		return 1
	}

	// A running session with the egress proxy can show live updates and
	// take answers; anything else is a read-only view.
	var live *ui.Live
	if sess.Network && !sess.Finished() {
		if client, err := dialSession(store, sess.ID); err != nil {
			fmt.Fprintf(out, "Live updates are unavailable: %v\n", err)
		} else {
			live = ui.NewLive(client)
			go live.Run()
		}
	}

	token, err := ui.NewToken()
	if err != nil {
		errorf("%v", err)
		return 1
	}
	ln, err := ui.Listen(*port)
	if err != nil {
		errorf("%v", err)
		return 1
	}
	defer ln.Close()
	server := ui.New(ui.Config{Store: store, Session: sess.ID, Token: token, Live: live, Assets: ui.Assets()})

	url := ui.URL(ln, token)
	fmt.Fprintf(out, "Dashboard for session %s\n  %s\n", sess.ID, url)
	if live != nil {
		fmt.Fprintln(out, "  Live: approval prompts can be answered here.")
	}
	fmt.Fprintln(out, "  The link contains a one-time key for this run. Press Ctrl-C to stop.")
	if *open {
		openBrowser(out, url)
	}

	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	stop := make(chan os.Signal, 2)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-done:
		if err != nil {
			errorf("%v", err)
			return 1
		}
	case <-stop:
		fmt.Fprintln(out, "Stopped.")
	}
	return 0
}

// pickSession resolves the session to show: the one named, else the
// running one, else the most recent.
func pickSession(store *record.Store, ref string) (*record.Session, error) {
	if ref != "" {
		return store.Find(ref)
	}
	all, err := store.List()
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, errors.New("no sessions recorded yet. Run a command with 'glassjail run -- <command>'")
	}
	for i := range all {
		if !all[i].Finished() {
			return &all[i], nil
		}
	}
	return &all[0], nil
}

// dialSession connects to a running session's control channel.
func dialSession(store *record.Store, id string) (*control.Client, error) {
	token, err := os.ReadFile(store.TokenPath(id))
	if err != nil {
		return nil, fmt.Errorf("this session is not accepting watchers: %w", err)
	}
	return control.Dial(store.ControlPath(id), strings.TrimSpace(string(token)))
}

// openBrowser asks the desktop to open url. A failure is not fatal: the
// link is already printed.
func openBrowser(out io.Writer, url string) {
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		cmd = "open"
	case "windows":
		cmd, args = "rundll32", []string{"url.dll,FileProtocolHandler"}
	default:
		cmd = "xdg-open"
	}
	if err := exec.Command(cmd, append(args, url)...).Start(); err != nil {
		fmt.Fprintf(out, "  (could not open a browser: %v)\n", err)
	}
}
