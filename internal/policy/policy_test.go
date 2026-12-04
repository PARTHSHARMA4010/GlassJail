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
