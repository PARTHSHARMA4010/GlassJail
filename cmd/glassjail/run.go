package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
	"github.com/PARTHSHARMA4010/GlassJail/internal/egress"
	"github.com/PARTHSHARMA4010/GlassJail/internal/intent"
	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

// minProxyABI is the Landlock ABI that can restrict TCP connections.
const minProxyABI = 4

func runCmd(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	policyFile := fs.String("policy", "", "policy `file` (default: the project's "+policy.FileName+", else the built-in policy)")
	project := fs.String("project", ".", "project `directory`; relative policy paths are resolved here")
	noWalls := fs.Bool("no-walls", false, "observe only: report activity without confining the command")
	noRecord := fs.Bool("no-record", false, "do not record the session")
	noIntent := fs.Bool("no-tool-calls", false, "do not accept tool-call announcements from the command")
	out := fs.String("o", "", "also write events as JSON Lines to `file`")
	verbose := fs.Bool("v", false, "print every program the command runs and every connection it makes")
	quiet := fs.Bool("q", false, "do not print GlassJail's own messages")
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

	g, trust, sessions, err := defaultGuarded()
	if err != nil {
		errorf("%v", err)
		return sandbox.ExitInternal
	}
	features := kernel.Probe()
	cwd, _ := os.Getwd()
	now := time.Now().UTC()
	sess := record.Session{ID: record.NewID(now), Started: now, Version: versionLine(), Argv: argv, Dir: cwd, Kernel: features.Release}

	opts := sandbox.Options{Argv: argv}
	var setup *setup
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
		if setup, err = loadSetup(*policyFile, proj, trust, g); err != nil {
			errorf("%v", err)
			explainPolicyError(err)
			return sandbox.ExitInternal
		}
		for _, w := range setup.warnings {
			errorf("warning: %s", w) // shown even with -q
		}
		opts.Walls, opts.Env = setup.walls, setup.env
		sess.Walls, sess.Policy, sess.PolicyDigest = true, setup.source.String(), policy.Digest(setup.source.Data)
		sess.LandlockABI = features.LandlockABI
	}

	var netPolicy *policy.Proxy
	if setup != nil && setup.resolved.Network != nil {
		netPolicy = setup.resolved.Network.Proxy
	}
	if netPolicy != nil && features.LandlockABI < minProxyABI {
		errorf("this policy routes network traffic through the egress proxy, which needs Landlock ABI %d; this kernel has ABI %d (see 'glassjail doctor')",
			minProxyABI, features.LandlockABI)
		return sandbox.ExitInternal
	}

	// Open the -o file before anything is recorded, so a failure here
	// leaves no unfinished session behind.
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

	sess.Network = netPolicy != nil
	var rec *record.Recorder
	if !*noRecord {
		if rec, err = sessions.Start(sess); err != nil {
			errorf("warning: this session will not be recorded: %v", err)
			rec = nil
		}
	}

	// The agent announces its tool calls here, so the record can say which
	// call each action happened during, and show what was never announced.
	var tracker *intent.Tracker
	var announcements *intent.Listener
	if !*noIntent {
		if announcements, err = intent.Listen(os.TempDir(), sess.ID); err != nil {
			errorf("warning: tool calls cannot be announced: %v", err)
		} else {
			defer announcements.Close()
			tracker = intent.NewTracker()
			if opts.Walls != nil {
				opts.Walls.Paths = append(opts.Walls.Paths,
					sandbox.PathRule{Path: announcements.Dir(), Access: sandbox.AccessWrite})
			}
			opts.Env = withEnv(opts.Env, []string{intent.EnvSocket + "=" + announcements.Path()})
		}
	}

	// sayOnce reports whether a line has not been shown before.
	var saidMu sync.Mutex
	said := map[string]bool{}
	sayOnce := func(key string) bool {
		saidMu.Lock()
		defer saidMu.Unlock()
		if said[key] {
			return false
		}
		said[key] = true
		return true
	}

	var ns *netSession
	var emitMu sync.Mutex // serializes the -o file and terminal output
	// GlassJail's own helper, which an agent runs to announce a tool call,
	// is left out of the record: it is not something the agent did.
	self, _ := os.Executable()
	// Recording stops when the session is finished. Everything that emits
	// events is shut down before that happens, so this is a safety net
	// rather than the mechanism: an event that still arrives is counted and
	// reported instead of failing against a closed file.
	var recMu sync.Mutex
	recDone := false
	recLate := 0
	storeEvent := func(ev any) {
		recMu.Lock()
		defer recMu.Unlock()
		switch {
		case rec == nil:
		case recDone:
			recLate++
		default:
			if err := rec.Record(ev); err != nil {
				errorf("record event: %v", err)
			}
		}
	}
	emit := func(ev any) {
		if e, ok := ev.(sandbox.Event); ok && self != "" && e.Resolved == self {
			return
		}
		ev = attribute(ev, tracker)
		storeEvent(ev)
		ns.publish(ev)
		emitMu.Lock()
		defer emitMu.Unlock()
		if enc != nil {
			if err := enc.Encode(ev); err != nil {
				errorf("write event: %v", err)
			}
		}
		switch e := ev.(type) {
		case intent.Event:
			if *verbose {
				say("%s", e)
			}
		case sandbox.Event:
			if *verbose && !e.Missing {
				say("%s", e)
			}
		case egress.Event:
			// Blocked connections are always worth showing; the rest on request.
			if *verbose || (e.Kind == egress.KindNet && e.Decision == egress.DecisionDeny) {
				say("%s", e)
			}
		case sandbox.FileEvent:
			if *verbose || e.Decision == sandbox.DecisionDeny {
				if sayOnce(e.Decision + "\x00" + e.Path + "\x00" + e.Reason) {
					say("%s", e)
				}
			}
		case sandbox.ConnectEvent:
			// A single request can try every address a name resolves to, so
			// show each destination and decision once. All of them are
			// recorded, and the report groups them with counts.
			if *verbose || e.Decision == sandbox.DecisionDeny {
				if sayOnce(e.Decision + "\x00" + e.Target() + "\x00" + e.Reason) {
					say("%s", e)
				}
			}
		}
	}

	// finish closes the session's record. Everything that emits events has
	// to be stopped first: the proxy reports the bytes a tunnel moved when
	// it ends, and an announcement can still be sitting in the socket.
	// Watchers are told the session is over only after that, once the
	// record says how it ended.
	finish := func(code int) int {
		if announcements != nil {
			announcements.Close()
		}
		if ns != nil {
			ns.stop()
			defer ns.close()
		}
		if rec == nil {
			return code
		}
		recMu.Lock()
		recDone = true
		final, err := rec.Finish(code)
		late := recLate
		recMu.Unlock()
		if err != nil {
			errorf("finish recording: %v", err)
			return code
		}
		if late > 0 {
			errorf("warning: %d events arrived after the record was closed and were not saved", late)
		}
		say("session %s recorded (%d events): glassjail report %s", final.ID, final.Events, final.ID)
		return code
	}

	if netPolicy != nil {
		var store *record.Store
		if rec != nil {
			store = sessions
		}
		ns, err = startNet(netParams{
			proxy: netPolicy, session: sess, store: store, emit: emit,
			persist: policySaver(setup.source, trust),
		})
		if err != nil {
			errorf("%v", err)
			return finish(sandbox.ExitInternal)
		}
		defer ns.close()
		opts.Walls.Connect = append(opts.Walls.Connect, uint16(ns.port))
		opts.Env = withEnv(opts.Env, ns.env)
		ns.serve()
	}

	if setup != nil {
		network := "unrestricted"
		switch {
		case ns != nil:
			network = "through the egress proxy"
		case setup.walls.RestrictNetwork:
			network = fmt.Sprintf("TCP connect %v, bind %v", setup.walls.Connect, setup.walls.Bind)
		}
		say("walls on: %s policy · Landlock ABI %d · network %s", setup.source, features.LandlockABI, network)
	}
	if ns != nil && ns.approver {
		say("unknown destinations wait for your approval: run 'glassjail watch' in another terminal")
	}

	// Watch the connections processes open themselves, so one the kernel
	// refuses is recorded instead of just failing inside the command.
	if setup != nil {
		watcher := &connectWatcher{emit: emit}
		if announcements != nil {
			watcher.announce = announcements.Path()
		}
		if n := setup.resolved.Network; n != nil {
			watcher.network = n
			if n.Proxy != nil {
				if watcher.rules, err = n.Proxy.Rules(); err != nil {
					errorf("%v", err)
					return finish(sandbox.ExitInternal)
				}
			}
		}
		if ns != nil {
			watcher.proxy = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(ns.port))
		}
		opts.OnConnect = watcher.decide

		// Watch the calls that change a file, but only when the policy
		// protects something: otherwise there is nothing to add, and
		// intercepting them would cost for no reason.
		announceDir := ""
		if announcements != nil {
			announceDir = announcements.Dir()
		}
		if files := newFileWatcher(setup.resolved, announceDir, emit); files.watching() {
			opts.OnFile = files.decide
		}
	}

	if announcements != nil {
		go announcements.Serve(tracker, func(e intent.Event) { emit(e) })
	}

	opts.OnEvent = func(e sandbox.Event) { emit(e) }
	code, err := sandbox.Run(opts)
	if err != nil {
		errorf("%v", err)
	}
	return finish(code) // stops the proxy and the announcement socket first
}

// attribute marks an event with the tool call the agent said was running
// when it happened. An event with no tool call is activity the agent did
// not announce, which is the comparison worth making.
func attribute(ev any, tracker *intent.Tracker) any {
	if tracker == nil {
		return ev
	}
	call := tracker.Current()
	if call == nil {
		return ev
	}
	switch e := ev.(type) {
	case sandbox.Event:
		e.Tool, e.Call = call.Label(), call.Seq
		return e
	case sandbox.ConnectEvent:
		e.Tool, e.Call = call.Label(), call.Seq
		return e
	case sandbox.FileEvent:
		e.Tool, e.Call = call.Label(), call.Seq
		return e
	case egress.Event:
		if e.Kind == egress.KindNet {
			e.Tool, e.Call = call.Label(), call.Seq
		}
		return e
	default:
		return ev
	}
}

// policySaver returns the function that saves "always" decisions to the
// policy file the session was started with. It refuses if the file changed
// since the session began, so edits made by the confined command are never
// approved on the user's behalf.
func policySaver(src policy.Source, trust *policy.TrustStore) func(approve.Key, bool) error {
	var mu sync.Mutex
	digest := policy.Digest(src.Data)
	return func(k approve.Key, allow bool) error {
		if src.Path == "" {
			return errors.New("the built-in policy has no file; create one with 'glassjail policy init -strict'")
		}
		mu.Lock()
		defer mu.Unlock()
		next, err := trust.AmendProxy(src.Path, digest, k.String(), allow)
		if err == nil {
			digest = next
		}
		return err
	}
}

// withEnv returns env with the entries of add appended, dropping earlier
// entries for the same variable names.
//
// A nil env means the command inherits this process's environment, so that
// is where the additions start from. Treating nil as empty would hand the
// command nothing but the additions, leaving it without even a PATH.
func withEnv(env, add []string) []string {
	if env == nil {
		env = os.Environ()
	}
	return appendEnv(env, add)
}

func appendEnv(env, add []string) []string {
	names := map[string]bool{}
	for _, kv := range add {
		name, _, _ := strings.Cut(kv, "=")
		names[name] = true
	}
	out := make([]string, 0, len(env)+len(add))
	for _, kv := range env {
		if name, _, _ := strings.Cut(kv, "="); !names[name] {
			out = append(out, kv)
		}
	}
	return append(out, add...)
}
