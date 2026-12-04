package policy

import (
	"fmt"
	"slices"
	"strings"
)

// Profile is what a known tool needs on top of the strict policy: the
// places it keeps its own state, and the destinations it talks to.
//
// Every profile here was produced by running the tool under a policy that
// allowed nothing and reading the report, so the entries are what the tool
// actually asked for rather than guesswork. `glassjail policy suggest`
// does the same for anything not listed.
type Profile struct {
	Name     string
	About    string
	Read     []string
	Write    []string
	Execute  []string
	Allow    []string // destinations, as patterns (see package hostrule)
	Verified string   // what was run to confirm the entries
}

// Each entry below is what the tool was observed to ask for. Nothing is
// included on the strength of documentation alone: a destination a tool
// turns out to need is added by `glassjail policy suggest`, which reads it
// from a recorded session.
var profiles = []Profile{
	{
		Name:     "claude",
		About:    "Claude Code",
		Write:    []string{"~/.claude", "~/.claude.json", "~/.claude.json.backup"},
		Allow:    []string{"api.anthropic.com"},
		Verified: "claude -p \"say hi\": asked for api.anthropic.com and nothing else",
	},
	{
		Name:     "npm",
		About:    "npm and the Node toolchain",
		Write:    []string{"~/.npm"},
		Allow:    []string{"registry.npmjs.org"},
		Verified: "npm install left-pad: asked for registry.npmjs.org and nothing else",
	},
	{
		Name:     "git",
		About:    "git over HTTPS, for GitHub",
		Read:     []string{"~/.gitconfig", "~/.config/git"},
		Allow:    []string{"github.com"},
		Verified: "git clone over HTTPS: asked for github.com and nothing else",
	},
}

// Profiles lists the known profiles.
func Profiles() []Profile { return slices.Clone(profiles) }

// FindProfile returns the named profile.
func FindProfile(name string) (Profile, error) {
	for _, p := range profiles {
		if p.Name == name {
			return p, nil
		}
	}
	var names []string
	for _, p := range profiles {
		names = append(names, p.Name)
	}
	return Profile{}, fmt.Errorf("unknown profile %q; the known ones are %s", name, strings.Join(names, ", "))
}

// WithProfiles returns the strict policy extended by the named profiles.
func WithProfiles(names ...string) (*Policy, error) {
	p := Strict()
	for _, name := range names {
		profile, err := FindProfile(name)
		if err != nil {
			return nil, err
		}
		p.Filesystem.Read = appendNew(p.Filesystem.Read, profile.Read...)
		p.Filesystem.Write = appendNew(p.Filesystem.Write, profile.Write...)
		p.Filesystem.Execute = appendNew(p.Filesystem.Execute, profile.Execute...)
		p.Network.Proxy.Allow = appendNew(p.Network.Proxy.Allow, profile.Allow...)
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return p, nil
}

// Missing lists the entries the built-in policy has that p lacks. A policy
// file written by an earlier version keeps whatever it was created with, so
// this is how to see what later versions added.
type Missing struct {
	Read, Write, Execute, Protect []string
}

// Any reports whether anything is missing.
func (m Missing) Any() bool {
	return len(m.Read)+len(m.Write)+len(m.Execute)+len(m.Protect) > 0
}

// MissingFromDefault compares p with the built-in policy.
func (p *Policy) MissingFromDefault() Missing {
	d := Default()
	return Missing{
		Read:    absent(d.Filesystem.Read, p.Filesystem.Read),
		Write:   absent(d.Filesystem.Write, p.Filesystem.Write),
		Execute: absent(d.Filesystem.Execute, p.Filesystem.Execute),
		Protect: absent(d.Filesystem.Protect, p.Filesystem.Protect),
	}
}

// AddMissing returns p with the missing entries added, changing nothing else.
func (p *Policy) AddMissing(m Missing) *Policy {
	out := *p
	out.Filesystem.Read = appendNew(slices.Clone(p.Filesystem.Read), m.Read...)
	out.Filesystem.Write = appendNew(slices.Clone(p.Filesystem.Write), m.Write...)
	out.Filesystem.Execute = appendNew(slices.Clone(p.Filesystem.Execute), m.Execute...)
	out.Filesystem.Protect = appendNew(slices.Clone(p.Filesystem.Protect), m.Protect...)
	return &out
}

// absent returns the entries of want that have is lacks.
func absent(want, has []string) []string {
	var out []string
	for _, item := range want {
		if !slices.Contains(has, item) {
			out = append(out, item)
		}
	}
	return out
}

func appendNew(list []string, items ...string) []string {
	for _, item := range items {
		if !slices.Contains(list, item) {
			list = append(list, item)
		}
	}
	return list
}
