// Package policy defines GlassJail's policy file: which paths a sandboxed
// command may read, write, and execute, which TCP ports it may use, and
// which environment variables it receives.
package policy

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// FileName is the policy file GlassJail looks for in a project directory.
const FileName = ".glassjail.json"

// CurrentVersion is the policy format version this build understands.
const CurrentVersion = 1

// Policy is the decoded policy file.
type Policy struct {
	Version    int        `json:"version"`
	Filesystem Filesystem `json:"filesystem"`
	Network    *Network   `json:"network,omitempty"` // nil: network unrestricted
	Env        Env        `json:"env"`
}

// Filesystem lists paths, each granting access to everything beneath it.
// "~" is the home directory; relative paths are relative to the project.
type Filesystem struct {
	Read    []string `json:"read,omitempty"`
	Write   []string `json:"write,omitempty"`   // implies read
	Execute []string `json:"execute,omitempty"` // implies read
}

// Network allow-lists TCP ports. Port 0 in Bind allows ephemeral ports.
type Network struct {
	Connect []uint16 `json:"connect"`
	Bind    []uint16 `json:"bind"`
}

// Env selects the environment the sandboxed command receives.
type Env struct {
	Pass []string          `json:"pass,omitempty"` // names; a trailing '*' matches a prefix
	Set  map[string]string `json:"set,omitempty"`
}

//go:embed default.json
var defaultJSON []byte

// DefaultJSON returns the built-in policy exactly as written.
func DefaultJSON() []byte { return slices.Clone(defaultJSON) }

// Default returns the built-in policy.
func Default() *Policy {
	p, err := Parse(defaultJSON)
	if err != nil {
		panic("policy: built-in default is invalid: " + err.Error())
	}
	return p
}

// Parse decodes and validates a policy. Unknown fields are errors, so a
// typo can't silently weaken a policy.
func Parse(data []byte) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("policy: unexpected data after the policy object")
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return &p, nil
}

func (p *Policy) validate() error {
	if p.Version != CurrentVersion {
		return fmt.Errorf("version must be %d, got %d", CurrentVersion, p.Version)
	}
	lists := []struct {
		name  string
		paths []string
	}{
		{"filesystem.read", p.Filesystem.Read},
		{"filesystem.write", p.Filesystem.Write},
		{"filesystem.execute", p.Filesystem.Execute},
	}
	for _, l := range lists {
		for _, path := range l.paths {
			if err := checkPath(path); err != nil {
				return fmt.Errorf("%s: %q: %w", l.name, path, err)
			}
		}
	}
	for _, pat := range p.Env.Pass {
		if err := checkEnvPattern(pat); err != nil {
			return fmt.Errorf("env.pass: %q: %w", pat, err)
		}
	}
	for name := range p.Env.Set {
		if name == "" || strings.ContainsAny(name, "=\x00") {
			return fmt.Errorf("env.set: invalid variable name %q", name)
		}
	}
	return nil
}

func checkPath(p string) error {
	switch {
	case p == "":
		return errors.New("empty path")
	case strings.ContainsRune(p, 0):
		return errors.New("contains a NUL byte")
	case strings.HasPrefix(p, "~") && p != "~" && !strings.HasPrefix(p, "~/"):
		return errors.New(`only "~" and "~/..." are supported`)
	}
	return nil
}

func checkEnvPattern(p string) error {
	name := strings.TrimSuffix(p, "*")
	switch {
	case name == "":
		return errors.New("a pattern must name a variable or prefix; passing everything defeats scrubbing")
	case strings.ContainsAny(name, "*=\x00"):
		return errors.New("'*' is only allowed at the end, and '=' is not allowed")
	}
	return nil
}

// Context anchors relative paths: "~" means Home, other relative paths are
// relative to Project. Both must be absolute.
type Context struct {
	Project string
	Home    string
}

// Resolved is a policy with every path made absolute and deduplicated.
type Resolved struct {
	Read, Write, Execute []string
	Network              *Network
	EnvPass              []string
	EnvSet               map[string]string
}

// Resolve expands the policy's paths in ctx.
func (p *Policy) Resolve(ctx Context) (*Resolved, error) {
	if !filepath.IsAbs(ctx.Project) || !filepath.IsAbs(ctx.Home) {
		return nil, errors.New("policy: project and home directories must be absolute")
	}
	r := &Resolved{
		Read:    expandAll(p.Filesystem.Read, ctx),
		Write:   expandAll(p.Filesystem.Write, ctx),
		Execute: expandAll(p.Filesystem.Execute, ctx),
		EnvPass: slices.Clone(p.Env.Pass),
		EnvSet:  maps.Clone(p.Env.Set),
	}
	if p.Network != nil {
		r.Network = &Network{Connect: slices.Clone(p.Network.Connect), Bind: slices.Clone(p.Network.Bind)}
	}
	return r, nil
}

// ExpandPath makes a policy path absolute in ctx.
func ExpandPath(path string, ctx Context) string {
	switch {
	case path == "~":
		return ctx.Home
	case strings.HasPrefix(path, "~/"):
		return filepath.Join(ctx.Home, path[2:])
	case filepath.IsAbs(path):
		return filepath.Clean(path)
	default:
		return filepath.Join(ctx.Project, path)
	}
}

func expandAll(paths []string, ctx Context) []string {
	var out []string
	for _, p := range paths {
		if abs := ExpandPath(p, ctx); !slices.Contains(out, abs) {
			out = append(out, abs)
		}
	}
	return out
}

// WriteCovers returns the first write path granting access to dir (dir
// itself or one of its ancestors).
func (r *Resolved) WriteCovers(dir string) (string, bool) {
	return covers(r.Write, dir)
}

// AnyCovers returns the first path in any list granting access to dir.
func (r *Resolved) AnyCovers(dir string) (string, bool) {
	for _, list := range [][]string{r.Write, r.Execute, r.Read} {
		if p, ok := covers(list, dir); ok {
			return p, true
		}
	}
	return "", false
}

func covers(paths []string, dir string) (string, bool) {
	for _, p := range paths {
		if p == "/" || dir == p || strings.HasPrefix(dir, p+string(filepath.Separator)) {
			return p, true
		}
	}
	return "", false
}
