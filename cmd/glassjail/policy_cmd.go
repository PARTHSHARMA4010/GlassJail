package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/PARTHSHARMA4010/GlassJail/internal/kernel"
	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
)

const policyUsage = `Usage:
  glassjail policy init  [-strict] [-profile names] [-project dir]
                                           write a policy to <dir>/` + policy.FileName + ` and trust it. -strict sends all
                                           network traffic through the egress proxy and asks about unknown destinations;
                                           -profile adds what a known tool needs (see 'policy profiles')
  glassjail policy profiles                list the known tool profiles
  glassjail policy suggest [-apply] [session]
                                           list the destinations a session was refused, as rules you could add
  glassjail policy upgrade [-apply] [file] add entries later versions put in the built-in policy
  glassjail policy trust [file]            approve a policy file's current content (default: ./` + policy.FileName + `)
  glassjail policy forget [file]           withdraw approval, e.g. after deleting a policy on purpose
  glassjail policy show  [-policy file] [-project dir]
                                           show what a policy allows on this machine
`

// isHelp reports whether an argument is asking for the usage text, so that
// "policy trust -h" explains itself instead of looking for a file called
// "-h". These two subcommands take a file name rather than flags.
func isHelp(arg string) bool {
	return arg == "-h" || arg == "--help" || arg == "-help"
}

func policyCmd(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, policyUsage)
		return 2
	}
	switch args[0] {
	case "init":
		return policyInit(args[1:])
	case "trust":
		return policyTrust(args[1:])
	case "forget":
		return policyForget(args[1:])
	case "profiles":
		return policyProfiles(os.Stdout)
	case "suggest":
		return policySuggest(os.Stdout, args[1:])
	case "upgrade":
		return policyUpgrade(os.Stdout, args[1:])
	case "show":
		return policyShow(os.Stdout, args[1:])
	case "-h", "--help", "help":
		fmt.Print(policyUsage)
		return 0
	default:
		errorf("unknown policy command %q\n\n%s", args[0], policyUsage)
		return 2
	}
}

func policyInit(args []string) int {
	fs := flag.NewFlagSet("policy init", flag.ContinueOnError)
	project := fs.String("project", ".", "project `directory`")
	strict := fs.Bool("strict", false, "route all network traffic through the egress proxy; ask about unknown destinations")
	profileList := fs.String("profile", "", "comma-separated tool `names` to allow for (implies -strict); see 'policy profiles'")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	content := policy.DefaultJSON()
	switch {
	case *profileList != "":
		names := strings.Split(*profileList, ",")
		for i := range names {
			names[i] = strings.TrimSpace(names[i])
		}
		p, err := policy.WithProfiles(names...)
		if err != nil {
			errorf("%v", err)
			return 1
		}
		content = policy.JSON(p)
	case *strict:
		content = policy.StrictJSON()
	}

	path := filepath.Join(*project, policy.FileName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		errorf("%v", err)
		return 1
	}
	_, err = f.Write(content)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		errorf("%v", err)
		return 1
	}
	if code := trustFile(path); code != 0 {
		return code
	}
	fmt.Printf("Edit %s to fit your project; after every edit, approve it with 'glassjail policy trust'.\n", path)
	return 0
}

func policyTrust(args []string) int {
	path := policy.FileName
	switch len(args) {
	case 0:
	case 1:
		if isHelp(args[0]) {
			fmt.Print(policyUsage)
			return 0
		}
		path = args[0]
	default:
		fmt.Fprint(os.Stderr, policyUsage)
		return 2
	}
	return trustFile(path)
}

// policyUpgrade compares a policy file with the built-in policy and offers
// the entries it lacks. A file keeps whatever it was created with, so one
// written by an earlier version misses anything added since.
func policyUpgrade(w io.Writer, args []string) int {
	fs := flag.NewFlagSet("policy upgrade", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "add the entries to the file and approve the result")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	path := policy.FileName
	switch fs.NArg() {
	case 0:
	case 1:
		path = fs.Arg(0)
	default:
		fmt.Fprint(os.Stderr, policyUsage)
		return 2
	}

	abs, err := policy.Canonical(path)
	if err != nil {
		errorf("%v", err)
		return 1
	}
	content, err := os.ReadFile(abs)
	if err != nil {
		errorf("%v", err)
		return 1
	}
	p, err := policy.Parse(content)
	if err != nil {
		errorf("%s: %v", abs, err)
		return 1
	}

	missing := p.MissingFromDefault()
	if !missing.Any() {
		fmt.Fprintf(w, "%s already has everything the built-in policy does.\n", abs)
		return 0
	}
	fmt.Fprintf(w, "%s is missing entries the built-in policy has:\n", abs)
	for _, group := range []struct {
		label string
		items []string
	}{
		{"read", missing.Read}, {"write", missing.Write},
		{"execute", missing.Execute}, {"protect", missing.Protect},
	} {
		for _, item := range group.items {
			fmt.Fprintf(w, "  %-8s %s\n", group.label, item)
		}
	}
	fmt.Fprintln(w, "\nNothing is removed, and the rest of the policy is left alone.")
	if !*apply {
		fmt.Fprintln(w, "Run again with -apply to add them.")
		return 0
	}

	store, err := policy.DefaultTrustStore()
	if err != nil {
		errorf("%v", err)
		return 1
	}
	updated := policy.JSON(p.AddMissing(missing))
	if _, err := store.Replace(abs, policy.Digest(content), updated); err != nil {
		errorf("%v", err)
		return 1
	}
	fmt.Fprintf(w, "Updated and approved %s\n", abs)
	return 0
}

// policyProfiles lists the known tool profiles and how each was checked.
func policyProfiles(w io.Writer) int {
	fmt.Fprintln(w, "Known profiles, for 'glassjail policy init -profile <names>':")
	for _, p := range policy.Profiles() {
		fmt.Fprintf(w, "\n  %-8s %s\n", p.Name, p.About)
		if len(p.Allow) > 0 {
			fmt.Fprintf(w, "           destinations: %s\n", strings.Join(p.Allow, ", "))
		}
		for label, paths := range map[string][]string{"read": p.Read, "write": p.Write, "execute": p.Execute} {
			if len(paths) > 0 {
				fmt.Fprintf(w, "           %-8s %s\n", label+":", strings.Join(paths, ", "))
			}
		}
		fmt.Fprintf(w, "           checked by: %s\n", p.Verified)
	}
	fmt.Fprintln(w, "\nFor anything not listed, run it once under a policy that allows nothing and")
	fmt.Fprintln(w, "then use 'glassjail policy suggest' to see what it asked for.")
	return 0
}

func policyForget(args []string) int {
	path := policy.FileName
	switch len(args) {
	case 0:
	case 1:
		if isHelp(args[0]) {
			fmt.Print(policyUsage)
			return 0
		}
		path = args[0]
	default:
		fmt.Fprint(os.Stderr, policyUsage)
		return 2
	}
	abs, err := policy.Canonical(path)
	if err != nil {
		errorf("%v", err)
		return 1
	}
	store, err := policy.DefaultTrustStore()
	if err == nil {
		err = store.Forget(abs)
	}
	if err != nil {
		errorf("%v", err)
		return 1
	}
	fmt.Printf("Forgot %s\n", abs)
	return 0
}

func trustFile(path string) int {
	abs, err := policy.Canonical(path)
	if err != nil {
		errorf("%v", err)
		return 1
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		errorf("%v", err)
		return 1
	}
	if _, err := policy.Parse(data); err != nil {
		errorf("%s: %v", abs, err)
		return 1
	}
	store, err := policy.DefaultTrustStore()
	if err == nil {
		err = store.Trust(abs, data)
	}
	if err != nil {
		errorf("%v", err)
		return 1
	}
	fmt.Printf("Trusted %s (%s)\n", abs, policy.Digest(data)[:19])
	return 0
}

// policyShow prints the resolved policy. Unlike run, it also shows
// untrusted policies, since reviewing them is the point.
func policyShow(w io.Writer, args []string) int {
	flags := flag.NewFlagSet("policy show", flag.ContinueOnError)
	policyFile := flags.String("policy", "", "policy `file` (default: the project's "+policy.FileName+", else the built-in policy)")
	project := flags.String("project", ".", "project `directory`")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	proj, err := filepath.Abs(*project)
	if err != nil {
		errorf("%v", err)
		return 1
	}
	g, store, _, err := defaultGuarded()
	if err != nil {
		errorf("%v", err)
		return 1
	}

	pol, src, trust, err := readForShow(*policyFile, proj, store)
	if err != nil {
		errorf("%v", err)
		return 1
	}
	s, err := resolveSetup(pol, src, proj, g)
	if err != nil {
		errorf("%v", err)
		return 1
	}

	fmt.Fprintf(w, "Policy    %s%s\n", src, trust)
	for _, warning := range s.warnings {
		fmt.Fprintf(w, "Warning   %s\n", warning)
	}
	fmt.Fprintf(w, "Project   %s\n\nFilesystem (each path includes everything beneath it)\n", proj)
	for _, r := range s.walls.Paths {
		note := ""
		if _, err := os.Stat(r.Path); errors.Is(err, fs.ErrNotExist) {
			note = "  (missing: skipped)"
		}
		fmt.Fprintf(w, "  %-22s %s%s\n", accessLabel(r.Access), r.Path, note)
	}
	fmt.Fprintf(w, "  %-22s standard devices (/dev/null, /dev/tty, /dev/pts, ...)\n", "device access")
	fmt.Fprintln(w, "  Everything else is denied.")

	n := s.resolved.Network
	switch {
	case n == nil:
		fmt.Fprintln(w, "\nNetwork   unrestricted (add a \"network\" section to restrict it; see 'glassjail policy init -strict')")
	case n.Proxy == nil:
		fmt.Fprintf(w, "\nNetwork   TCP connect only to ports %v; bind only to ports %v\n", n.Connect, n.Bind)
	default:
		def := n.Proxy.Default
		if def == "" {
			def = "ask"
		}
		fmt.Fprintf(w, "\nNetwork   all web traffic goes through GlassJail's egress proxy; direct TCP: connect %v, bind %v\n", n.Connect, n.Bind)
		fmt.Fprintf(w, "  allow    %s\n", listOrNone(n.Proxy.Allow))
		fmt.Fprintf(w, "  deny     %s\n", listOrNone(n.Proxy.Deny))
		fmt.Fprintf(w, "  others   %s", def)
		if def == "ask" {
			fmt.Fprint(w, " (answer prompts with 'glassjail watch')")
		}
		fmt.Fprintln(w)
		if n.Proxy.AllowPrivate {
			fmt.Fprintln(w, "  destinations on local or private networks are permitted (allow_private)")
		}
	}
	fmt.Fprintf(w, "Env       %d variable patterns pass through; all others are removed; GLASSJAIL=1 is set\n", len(s.resolved.EnvPass))
	fmt.Fprintln(w, "\nKernel support on this machine")
	printProtections(w, kernel.Probe(), "  ")
	return 0
}

func listOrNone(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}

func readForShow(explicit, project string, store *policy.TrustStore) (*policy.Policy, policy.Source, string, error) {
	pol, src, err := policy.Load(explicit, project, store)
	var u *policy.UntrustedError
	switch {
	case err == nil && src.Path == "":
		return pol, src, "", nil
	case err == nil:
		return pol, src, " (trusted)", nil
	case errors.As(err, &u):
		pol, perr := policy.Parse(src.Data)
		if perr != nil {
			return nil, src, "", perr
		}
		return pol, src, " (NOT trusted: approve with 'glassjail policy trust')", nil
	default:
		return nil, src, "", err
	}
}
