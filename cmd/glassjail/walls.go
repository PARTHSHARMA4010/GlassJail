package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"

	"github.com/PARTHSHARMA4010/GlassJail/internal/policy"
	"github.com/PARTHSHARMA4010/GlassJail/internal/sandbox"
)

// setup is a policy turned into what the sandbox needs.
type setup struct {
	source   policy.Source
	resolved *policy.Resolved
	walls    *sandbox.Walls
	env      []string
}

// loadSetup selects, verifies, and resolves the policy for project.
func loadSetup(explicit, project string, store *policy.TrustStore) (*setup, error) {
	pol, src, err := policy.Load(explicit, project, store)
	if err != nil {
		return nil, err
	}
	return resolveSetup(pol, src, project, store)
}

func resolveSetup(pol *policy.Policy, src policy.Source, project string, store *policy.TrustStore) (*setup, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	res, err := pol.Resolve(policy.Context{Project: project, Home: home})
	if err != nil {
		return nil, err
	}
	if w, ok := res.WriteCovers(store.Dir()); ok {
		hint := ""
		if w == project {
			hint = " (that is the project directory itself: run GlassJail from a project directory, not a parent like your home)"
		}
		return nil, fmt.Errorf("policy %s grants write access to %s%s, which contains GlassJail's list of trusted policies; "+
			"a sandboxed command could approve its own policy changes", src, w, hint)
	}
	set := maps.Clone(res.EnvSet)
	if set == nil {
		set = map[string]string{}
	}
	set["GLASSJAIL"] = "1" // lets programs know they are sandboxed
	return &setup{
		source:   src,
		resolved: res,
		walls:    toWalls(res),
		env:      policy.Environ(os.Environ(), res.EnvPass, set),
	}, nil
}

// toWalls merges the resolved read/write/execute lists into one rule per path.
func toWalls(r *policy.Resolved) *sandbox.Walls {
	access := map[string]sandbox.Access{}
	var order []string
	add := func(paths []string, a sandbox.Access) {
		for _, p := range paths {
			if _, seen := access[p]; !seen {
				order = append(order, p)
			}
			access[p] |= a
		}
	}
	add(r.Read, sandbox.AccessRead)
	add(r.Write, sandbox.AccessWrite)
	add(r.Execute, sandbox.AccessExecute)

	w := &sandbox.Walls{}
	for _, p := range order {
		w.Paths = append(w.Paths, sandbox.PathRule{Path: p, Access: access[p]})
	}
	if r.Network != nil {
		w.RestrictNetwork = true
		w.Connect, w.Bind = r.Network.Connect, r.Network.Bind
	}
	return w
}

// accessLabel renders an Access set, e.g. "read+write+execute".
func accessLabel(a sandbox.Access) string {
	label := "read"
	if a&sandbox.AccessWrite != 0 {
		label += "+write"
	}
	if a&sandbox.AccessExecute != 0 {
		label += "+execute"
	}
	return label
}

// explainPolicyError prints how to resolve an untrusted or missing policy.
func explainPolicyError(err error) {
	var (
		u *policy.UntrustedError
		m *policy.MissingError
	)
	switch {
	case errors.As(err, &u):
		fmt.Fprintf(os.Stderr, "\nA sandboxed command can edit files in its project, so GlassJail only uses a policy\n"+
			"file whose exact content you have approved. Review it with\n\n"+
			"    glassjail policy show -policy %[1]s\n\n"+
			"and approve it with\n\n"+
			"    glassjail policy trust %[1]s\n", relative(u.Path))
	case errors.As(err, &m):
		fmt.Fprintf(os.Stderr, "\nThis project had an approved policy, and falling back to the built-in one could\n"+
			"loosen its walls. Restore the file (for example with git), or, if you removed it\n"+
			"on purpose, run\n\n"+
			"    glassjail policy forget %s\n", relative(m.Path))
	}
}

func relative(path string) string {
	if wd, err := os.Getwd(); err == nil {
		if r, err := filepath.Rel(wd, path); err == nil {
			return r
		}
	}
	return path
}
