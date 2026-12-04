package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/record"
	"github.com/PARTHSHARMA4010/GlassJail/internal/report"
)

// policySuggest reads what a recorded session was refused and offers those
// destinations as policy rules. Running a tool once under a policy that
// allows nothing, then asking for a suggestion, is how to find out what the
// tool genuinely needs instead of guessing.
func policySuggest(w io.Writer, args []string) int {
	fs := flag.NewFlagSet("policy suggest", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "add the destinations to the session's policy file and approve the result")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: glassjail policy suggest [-apply] [session]\n\n"+
			"Lists the destinations a session was refused, as rules you can add.\n"+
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

	var proxied, direct []string
	ports := map[uint16]bool{}
	for _, d := range summary.Destinations {
		if d.Denied == 0 {
			continue
		}
		if d.Direct {
			// A refused direct connection is a port the tool wants to
			// reach without the proxy, such as a database.
			if dest := withPort(d.Host, d.Port); !slices.Contains(direct, dest) {
				direct = append(direct, dest)
			}
			ports[uint16(d.Port)] = true
			continue
		}
		pattern := d.Host
		if d.Port != 80 && d.Port != 443 {
			pattern = withPort(d.Host, d.Port)
		}
		if !slices.Contains(proxied, pattern) {
			proxied = append(proxied, pattern)
		}
	}
	slices.Sort(proxied)
	slices.Sort(direct)

	if len(proxied) == 0 && len(direct) == 0 {
		fmt.Fprintf(w, "Session %s was not refused any connection, so there is nothing to add.\n", sess.ID)
		return 0
	}

	fmt.Fprintf(w, "Session %s was refused these destinations:\n\n", sess.ID)
	for _, p := range proxied {
		fmt.Fprintf(w, "  %s\n", p)
	}
	for _, d := range direct {
		fmt.Fprintf(w, "  %s   (opened directly, not through the proxy)\n", d)
	}

	if len(proxied) > 0 {
		fmt.Fprintln(w, "\nTo allow them, add to network.proxy.allow in the policy:")
		for _, p := range proxied {
			fmt.Fprintf(w, "    %q,\n", p)
		}
	}
	if len(direct) > 0 {
		var list []string
		for port := range ports {
			list = append(list, strconv.Itoa(int(port)))
		}
		slices.Sort(list)
		fmt.Fprintf(w, "\nThe direct connections need their ports in network.connect: %v\n", list)
		fmt.Fprintln(w, "Those ports are then reachable on any host, so add them only if the tool")
		fmt.Fprintln(w, "cannot use the proxy (database clients and ssh cannot).")
	}
	fmt.Fprintln(w, "\nReview each one before allowing it: this is a list of what the command")
	fmt.Fprintln(w, "tried to reach, not a list of what it ought to reach.")

	if !*apply {
		if len(proxied) > 0 {
			fmt.Fprintln(w, "\nRun again with -apply to add the proxy destinations to the policy file.")
		}
		return 0
	}
	return applySuggestions(w, sess, proxied)
}

// applySuggestions adds the destinations to the policy the session ran
// with, and approves the result.
func applySuggestions(w io.Writer, sess *record.Session, proxied []string) int {
	if sess.Policy == "" || sess.PolicyDigest == "" || sess.Policy == "built-in default" {
		errorf("this session used the built-in policy, which has no file. Create one with 'glassjail policy init -strict' and run again")
		return 1
	}
	store, err := policy.DefaultTrustStore()
	if err != nil {
		errorf("%v", err)
		return 1
	}
	digest := sess.PolicyDigest
	for _, pattern := range proxied {
		next, err := store.AmendProxy(sess.Policy, digest, pattern, true)
		if err != nil {
			errorf("%v", err)
			return 1
		}
		digest = next
		fmt.Fprintf(w, "Added %s\n", pattern)
	}
	fmt.Fprintf(w, "Updated and approved %s\n", sess.Policy)
	return 0
}

// withPort writes a destination as a policy pattern. An IPv6 address needs
// brackets before it can carry a port, as in a URL.
func withPort(host string, port int) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(port)
}
