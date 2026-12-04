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
	"time"

	"github.com/PARTHSHARMA4010/GlassJail/internal/hostrule"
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
	// Protect lists paths that may not be changed even where writing is
	// otherwise allowed. The kernel's walls can only grant access, never
	// carve an exception out of a granted directory, so these are enforced
	// by watching the calls that change a file. An empty list means
	// nothing is watched, which costs nothing.
	Protect []string `json:"protect,omitempty"`
}

// Network allow-lists TCP ports. Port 0 in Bind allows ephemeral ports.
// With a Proxy section, web traffic goes through GlassJail's egress proxy,
// which applies per-destination rules; the command can then reach only the
// proxy's port, plus any ports listed in Connect.
type Network struct {
	Connect []uint16 `json:"connect"`
	Bind    []uint16 `json:"bind"`
	Proxy   *Proxy   `json:"proxy,omitempty"`
}

// Proxy configures the egress proxy's destination rules. Patterns are
// documented in package hostrule.
type Proxy struct {
	Allow        []string `json:"allow,omitempty"`
	Deny         []string `json:"deny,omitempty"`
	Default      string   `json:"default,omitempty"`       // "ask" (the default), "allow", or "deny"
	AskTimeout   string   `json:"ask_timeout,omitempty"`   // how long an approval prompt waits, e.g. "2m"
	AllowPrivate bool     `json:"allow_private,omitempty"` // permit destinations on local or private networks
}

const (
	defaultAskTimeout = 2 * time.Minute
	minAskTimeout     = 5 * time.Second
	maxAskTimeout     = time.Hour
)

// Rules compiles the destination patterns.
func (p *Proxy) Rules() (*hostrule.Rules, error) {
	return hostrule.NewRules(p.Allow, p.Deny, p.Default)
}

// Timeout is how long an approval prompt waits before the request is denied.
func (p *Proxy) Timeout() (time.Duration, error) {
	if p.AskTimeout == "" {
		return defaultAskTimeout, nil
	}
	d, err := time.ParseDuration(p.AskTimeout)
	if err != nil {
		return 0, fmt.Errorf("ask_timeout: %w", err)
	}
	if d < minAskTimeout || d > maxAskTimeout {
		return 0, fmt.Errorf("ask_timeout must be between %s and %s", minAskTimeout, maxAskTimeout)
	}
	return d, nil
}

// clone returns a deep copy.
func (n *Network) clone() *Network {
	c := &Network{Connect: slices.Clone(n.Connect), Bind: slices.Clone(n.Bind)}
	if n.Proxy != nil {
		p := *n.Proxy
		p.Allow, p.Deny = slices.Clone(n.Proxy.Allow), slices.Clone(n.Proxy.Deny)
		c.Proxy = &p
	}
	return c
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

// strictAllow lists destinations a typical development session needs:
// source hosting and the main package registries.
var strictAllow = []string{
	"github.com", "*.github.com", "*.githubusercontent.com",
	"proxy.golang.org", "sum.golang.org",
	"registry.npmjs.org",
	"pypi.org", "files.pythonhosted.org",
	"crates.io", "index.crates.io", "static.crates.io",
}

// Strict returns the built-in policy with all network traffic routed
// through the egress proxy: the registries above are allowed, anything else
// asks for approval. No other TCP port is reachable.
func Strict() *Policy {
	p := Default()
	p.Network = &Network{
		Connect: []uint16{},
		Bind:    []uint16{0},
		Proxy:   &Proxy{Allow: slices.Clone(strictAllow), Default: "ask"},
	}
	return p
}

// StrictJSON returns Strict() formatted for a policy file.
func StrictJSON() []byte { return mustJSON(Strict()) }

// JSON formats a policy for a policy file.
func JSON(p *Policy) []byte { return mustJSON(p) }

func mustJSON(p *Policy) []byte {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		panic("policy: " + err.Error())
	}
	return append(b, '\n')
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
		{"filesystem.protect", p.Filesystem.Protect},
	}
	for _, l := range lists {
		for _, path := range l.paths {
			if err := checkPath(path); err != nil {
				return fmt.Errorf("%s: %q: %w", l.name, path, err)
			}
		}
	}
	if n := p.Network; n != nil && n.Proxy != nil {
		if _, err := n.Proxy.Rules(); err != nil {
			return fmt.Errorf("network.proxy: %w", err)
		}
		if _, err := n.Proxy.Timeout(); err != nil {
			return fmt.Errorf("network.proxy: %w", err)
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
	Read, Write, Execute, Protect []string
	Network                       *Network
	EnvPass                       []string
	EnvSet                        map[string]string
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
		Protect: expandAll(p.Filesystem.Protect, ctx),
		EnvPass: slices.Clone(p.Env.Pass),
		EnvSet:  maps.Clone(p.Env.Set),
	}
	if p.Network != nil {
		r.Network = p.Network.clone()
	}
	return r, nil
}

// Canonicalize resolves symbolic links in every path, in place. Resolve
// only expands names; this is the step that touches the filesystem, so a
// caller does it once, after resolving, and before anything compares these
// paths against the ones the kernel reports.
func (r *Resolved) Canonicalize() {
	for _, list := range [][]string{r.Read, r.Write, r.Execute, r.Protect} {
		for i := range list {
			list[i] = Canonicalize(list[i])
		}
	}
}

// Canonicalize resolves symbolic links in path as far as the filesystem
// goes, keeping any trailing part that does not exist yet.
//
// Resolved paths are compared as strings against paths the kernel has
// already resolved for us, so the two have to be spelled the same way.
// Reaching a project or a cache directory through a symbolic link is
// ordinary — a home directory on another disk, a dotfiles layout — and
// comparing the unresolved spelling would refuse changes the policy means
// to allow, and miss protected paths it means to refuse.
//
// A path that cannot be resolved at all (it does not exist, or a directory
// along the way cannot be read) is returned unchanged.
func Canonicalize(path string) string {
	rest := ""
	for p := filepath.Clean(path); ; {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(resolved, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return filepath.Clean(path)
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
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
