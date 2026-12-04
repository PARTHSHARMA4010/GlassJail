package policy

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDefaultIsValid(t *testing.T) {
	p := Default()
	if p.Network != nil {
		t.Error("default policy should leave the network unrestricted until the egress proxy exists")
	}
	if !slices.Contains(p.Filesystem.Write, ".") {
		t.Error("default policy should let the command write its project")
	}
	for _, secret := range []string{"~/.ssh", "~/.aws", "~/.config/gh", "~/.npmrc", "~/.netrc", "~"} {
		for _, list := range [][]string{p.Filesystem.Read, p.Filesystem.Write, p.Filesystem.Execute} {
			if slices.Contains(list, secret) {
				t.Errorf("default policy grants %s", secret)
			}
		}
	}
}

// /etc/resolv.conf is usually a symlink into /run; without read access to its
// target the confined command cannot look up host names at all.
func TestDefaultCanReadResolverConfiguration(t *testing.T) {
	r, err := Default().Resolve(Context{Project: "/work/app", Home: "/home/dev"})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/etc/resolv.conf",
		"/run/systemd/resolve/stub-resolv.conf",
		"/run/resolvconf/resolv.conf",
		"/run/NetworkManager/resolv.conf",
	} {
		if _, ok := covers(r.Read, path); !ok {
			t.Errorf("default policy cannot read %s", path)
		}
	}
	// Only the resolver settings, not the rest of /run.
	for _, path := range []string{"/run/user/1000/bus", "/run/docker.sock", "/run/NetworkManager/devices"} {
		if p, ok := r.AnyCovers(path); ok {
			t.Errorf("default policy reaches %s through %s", path, p)
		}
	}
}

func TestDefaultKeepsPrivateDirsUnreachable(t *testing.T) {
	ctx := Context{Project: "/work/app", Home: "/home/dev"}
	r, err := Default().Resolve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{
		"/home/dev/.ssh",
		"/home/dev/.aws",
		"/home/dev/.config/gh",
		"/home/dev/.config/glassjail",             // trusted-policy list
		"/home/dev/.local/state/glassjail",        // session recordings
		"/home/dev/.local/share/keyrings",         // desktop keyrings
		"/home/dev/.local/share/password-store",   // pass
		"/home/dev/.mozilla",                      // browser profiles
		"/home/dev/.config/google-chrome/Default", // browser profiles
		"/home/dev/.docker",                       // registry credentials
		"/home/dev/.kube",                         // cluster credentials
		"/home/dev/.gnupg",                        // signing keys
		"/home/dev/.netrc",                        // HTTP credentials
		"/home/dev/.npmrc",                        // registry tokens
		"/home/dev/.git-credentials",              // git credentials
		"/home/dev/.bash_history",                 // shell history
		"/home/dev/other-project",                 // other repositories
	} {
		if p, ok := r.AnyCovers(dir); ok {
			t.Errorf("default policy reaches %s through %s", dir, p)
		}
	}
}

func TestParseRejects(t *testing.T) {
	tests := map[string]string{
		"unknown field":      `{"version":1,"filesytem":{}}`,
		"wrong version":      `{"version":2}`,
		"missing version":    `{}`,
		"trailing data":      `{"version":1} {}`,
		"empty path":         `{"version":1,"filesystem":{"read":[""]}}`,
		"other user's home":  `{"version":1,"filesystem":{"read":["~root/x"]}}`,
		"port out of range":  `{"version":1,"network":{"connect":[70000],"bind":[]}}`,
		"pass everything":    `{"version":1,"env":{"pass":["*"]}}`,
		"star in the middle": `{"version":1,"env":{"pass":["A*B"]}}`,
		"bad set name":       `{"version":1,"env":{"set":{"A=B":"x"}}}`,
		"not json":           `version = 1`,
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(input)); err == nil {
				t.Errorf("Parse(%s) succeeded, want error", input)
			}
		})
	}
}

func TestParseAccepts(t *testing.T) {
	p, err := Parse([]byte(`{"version":1,"filesystem":{"read":["~","/etc"]},"network":{"connect":[443],"bind":[0]},"env":{"pass":["LC_*"],"set":{"A":"1"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.Network == nil || !slices.Equal(p.Network.Connect, []uint16{443}) || !slices.Equal(p.Network.Bind, []uint16{0}) {
		t.Errorf("network = %+v", p.Network)
	}
}

func TestResolve(t *testing.T) {
	ctx := Context{Project: "/work/app", Home: "/home/dev"}
	p := &Policy{Version: 1, Filesystem: Filesystem{
		Read:    []string{"~", "~/.gitconfig", "/etc/../etc", "docs", ".", "/etc"},
		Write:   []string{"."},
		Execute: []string{"./bin"},
	}}
	r, err := p.Resolve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/home/dev", "/home/dev/.gitconfig", "/etc", "/work/app/docs", "/work/app"}; !slices.Equal(r.Read, want) {
		t.Errorf("Read = %q, want %q", r.Read, want)
	}
	if !slices.Equal(r.Write, []string{"/work/app"}) || !slices.Equal(r.Execute, []string{"/work/app/bin"}) {
		t.Errorf("Write = %q, Execute = %q", r.Write, r.Execute)
	}
	if _, err := p.Resolve(Context{Project: "rel", Home: "/h"}); err == nil {
		t.Error("relative project: want error")
	}
}

func TestWriteCovers(t *testing.T) {
	trust := "/home/dev/.config/glassjail"
	for _, tt := range []struct {
		write []string
		want  bool
	}{
		{[]string{"/work/app", "/tmp"}, false},
		{[]string{"/home/dev/.config/glassjail-other"}, false},
		{[]string{"/home/dev"}, true},
		{[]string{"/home/dev/.config"}, true},
		{[]string{trust}, true},
		{[]string{"/"}, true},
	} {
		r := &Resolved{Write: tt.write}
		if _, got := r.WriteCovers(trust); got != tt.want {
			t.Errorf("WriteCovers with write=%q = %v, want %v", tt.write, got, tt.want)
		}
	}
}

func TestEnviron(t *testing.T) {
	environ := []string{
		"PATH=/usr/bin", "HOME=/home/dev", "GITHUB_TOKEN=secret", "LC_ALL=C",
		"LC_TIME=en", "GOOGLE_API_KEY=secret", "TERM=xterm", "malformed",
	}
	got := Environ(environ, []string{"PATH", "HOME", "LC_*", "TERM"}, map[string]string{"TERM": "dumb", "GLASSJAIL": "1"})
	want := []string{"PATH=/usr/bin", "HOME=/home/dev", "LC_ALL=C", "LC_TIME=en", "GLASSJAIL=1", "TERM=dumb"}
	if !slices.Equal(got, want) {
		t.Errorf("Environ = %q\nwant      %q", got, want)
	}
}

func TestTrustStore(t *testing.T) {
	s := &TrustStore{Path: filepath.Join(t.TempDir(), "glassjail", "trusted.json")}
	const path = "/work/app/.glassjail.json"
	data := []byte(`{"version":1}`)

	if ok, err := s.Trusted(path, data); err != nil || ok {
		t.Fatalf("empty store: Trusted = %v, %v; want false, nil", ok, err)
	}
	if err := s.Trust(path, data); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.Trusted(path, data); !ok {
		t.Error("after Trust: not trusted")
	}
	if ok, _ := s.Trusted(path, []byte(`{"version":1,"filesystem":{"write":["~"]}}`)); ok {
		t.Error("changed content is still trusted")
	}
	if ok, _ := s.Trusted("/other/.glassjail.json", data); ok {
		t.Error("same content at another path is trusted")
	}
	info, err := os.Stat(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("trust store mode = %o, want 600", perm)
	}
}

func TestLoad(t *testing.T) {
	store := &TrustStore{Path: filepath.Join(t.TempDir(), "trusted.json")}
	project := t.TempDir()

	p, src, err := Load("", project, store)
	if err != nil || src.Path != "" || p.Version != 1 {
		t.Fatalf("no policy file: got %v, %v; want the built-in default", src, err)
	}

	file := filepath.Join(project, FileName)
	data := []byte(`{"version":1,"filesystem":{"read":["/etc"]}}`)
	if err := os.WriteFile(file, data, 0o644); err != nil {
		t.Fatal(err)
	}
	var untrusted *UntrustedError
	if _, _, err := Load("", project, store); !errors.As(err, &untrusted) {
		t.Fatalf("untrusted project policy: err = %v, want UntrustedError", err)
	}

	canon, _ := Canonical(file)
	if err := store.Trust(canon, data); err != nil {
		t.Fatal(err)
	}
	p, src, err = Load("", project, store)
	if err != nil || src.Path != canon || !slices.Equal(p.Filesystem.Read, []string{"/etc"}) {
		t.Fatalf("trusted project policy: got %+v, %v, %v", p, src, err)
	}

	if err := os.WriteFile(file, append(data, ' '), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load("", project, store); !errors.As(err, &untrusted) || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("edited policy: err = %v, want UntrustedError", err)
	}

	// Deleting a trusted policy must not silently fall back to the default.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	var missing *MissingError
	if _, _, err := Load("", project, store); !errors.As(err, &missing) || missing.Path != canon {
		t.Fatalf("deleted trusted policy: err = %v, want MissingError for %s", err, canon)
	}
	if err := store.Forget(canon); err != nil {
		t.Fatal(err)
	}
	if _, src, err := Load("", project, store); err != nil || src.Path != "" {
		t.Fatalf("after Forget: got %v, %v; want the built-in default", src, err)
	}
}

func TestStrictPolicy(t *testing.T) {
	p, err := Parse(StrictJSON())
	if err != nil {
		t.Fatalf("StrictJSON does not parse: %v", err)
	}
	px := p.Network.Proxy
	if px == nil || px.Default != "ask" || !slices.Contains(px.Allow, "github.com") {
		t.Errorf("strict proxy = %+v", px)
	}
	if len(p.Network.Connect) != 0 {
		t.Errorf("strict policy opens direct TCP ports %v", p.Network.Connect)
	}
	if _, err := Strict().Resolve(Context{Project: "/work", Home: "/home/dev"}); err != nil {
		t.Fatal(err)
	}
}

func TestProxyValidation(t *testing.T) {
	good := `{"version":1,"network":{"connect":[],"bind":[],"proxy":{"allow":["a.test"],"deny":["*.b.test"],"default":"deny","ask_timeout":"30s"}}}`
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatalf("valid proxy policy rejected: %v", err)
	}
	for name, bad := range map[string]string{
		"bad pattern":   `{"version":1,"network":{"connect":[],"bind":[],"proxy":{"allow":["not a host"]}}}`,
		"bad default":   `{"version":1,"network":{"connect":[],"bind":[],"proxy":{"default":"sometimes"}}}`,
		"timeout parse": `{"version":1,"network":{"connect":[],"bind":[],"proxy":{"ask_timeout":"soon"}}}`,
		"timeout small": `{"version":1,"network":{"connect":[],"bind":[],"proxy":{"ask_timeout":"1s"}}}`,
		"timeout large": `{"version":1,"network":{"connect":[],"bind":[],"proxy":{"ask_timeout":"3h"}}}`,
		"unknown field": `{"version":1,"network":{"connect":[],"bind":[],"proxy":{"alow":["a.test"]}}}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: Parse succeeded, want error", name)
		}
	}
}

func TestAmendProxy(t *testing.T) {
	dir := t.TempDir()
	store := &TrustStore{Path: filepath.Join(dir, "state", "trusted.json")}
	path := filepath.Join(dir, FileName)
	original := StrictJSON()
	if err := os.WriteFile(path, original, 0o640); err != nil {
		t.Fatal(err)
	}
	canon, _ := Canonical(path)
	digest := Digest(original)

	newDigest, err := store.AmendProxy(canon, digest, "example.org:443", true)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(canon)
	p, err := Parse(data)
	if err != nil || !slices.Contains(p.Network.Proxy.Allow, "example.org:443") || Digest(data) != newDigest {
		t.Fatalf("amended policy = %s, %v", data, err)
	}
	if ok, _ := store.Trusted(canon, data); !ok {
		t.Error("amended policy is not trusted")
	}
	if info, _ := os.Stat(canon); info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %o, want 640", info.Mode().Perm())
	}
	// Amending the same pattern again changes nothing.
	again, err := store.AmendProxy(canon, newDigest, "example.org:443", true)
	if err != nil || again != newDigest {
		t.Errorf("repeat amend: %v, digest changed = %v", err, again != newDigest)
	}
	// A deny pattern goes to the deny list.
	if _, err := store.AmendProxy(canon, newDigest, "bad.test", false); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(canon)
	if p, _ := Parse(data); !slices.Contains(p.Network.Proxy.Deny, "bad.test") {
		t.Errorf("deny list = %v", p.Network.Proxy.Deny)
	}
}

func TestAmendProxyRefusesChangedOrInvalid(t *testing.T) {
	dir := t.TempDir()
	store := &TrustStore{Path: filepath.Join(dir, "trusted.json")}
	path := filepath.Join(dir, FileName)
	original := StrictJSON()
	os.WriteFile(path, original, 0o644)
	digest := Digest(original)

	// The sandboxed command edits the policy after the session started.
	tampered := append([]byte(nil), original...)
	tampered = append(tampered, ' ')
	os.WriteFile(path, tampered, 0o644)
	if _, err := store.AmendProxy(path, digest, "example.org:443", true); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Errorf("tampered policy: err = %v, want a refusal", err)
	}
	if ok, _ := store.Trusted(path, tampered); ok {
		t.Error("tampered policy was trusted")
	}

	os.WriteFile(path, original, 0o644)
	if _, err := store.AmendProxy(path, digest, "not a host", true); err == nil {
		t.Error("invalid pattern: want error")
	}
	noProxy := []byte(`{"version":1}`)
	os.WriteFile(path, noProxy, 0o644)
	if _, err := store.AmendProxy(path, Digest(noProxy), "a.test", true); err == nil {
		t.Error("policy without a proxy section: want error")
	}
}

func TestCanonicalAllowsMissingFile(t *testing.T) {
	dir := t.TempDir()
	got, err := Canonical(filepath.Join(dir, "absent.json"))
	if err != nil {
		t.Fatal(err)
	}
	realDir, _ := filepath.EvalSymlinks(dir)
	if want := filepath.Join(realDir, "absent.json"); got != want {
		t.Errorf("Canonical = %s, want %s", got, want)
	}
}

// Policy paths are compared against paths the kernel has already resolved,
// so they have to be spelled the same way. A project or a cache directory
// reached through a symbolic link is ordinary, and comparing the
// unresolved spelling refused changes the policy means to allow.
func TestCanonicalize(t *testing.T) {
	dir, err := os.MkdirTemp("", "gj")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	dir, err = filepath.EvalSymlinks(dir) // the temp dir may itself be a link
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "disk", "project")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "project")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}

	tests := []struct{ in, want string }{
		{link, real},
		{filepath.Join(link, "src", "main.go"), filepath.Join(real, "src", "main.go")}, // not created yet
		{real, real},
		{filepath.Join(dir, "nothing", "here"), filepath.Join(dir, "nothing", "here")},
		{"/this-path-does-not-exist", "/this-path-does-not-exist"},
	}
	for _, tt := range tests {
		if got := Canonicalize(tt.in); got != tt.want {
			t.Errorf("Canonicalize(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}

	r := &Resolved{Write: []string{link}, Protect: []string{filepath.Join(link, ".git")}}
	r.Canonicalize()
	if r.Write[0] != real || r.Protect[0] != filepath.Join(real, ".git") {
		t.Errorf("Resolved.Canonicalize left %q / %q", r.Write, r.Protect)
	}
}
