package policy

import (
	"strings"
	"testing"
)

// FuzzParse checks that no input makes the parser panic, and that anything
// it accepts resolves and re-encodes without surprises. A policy file can
// be edited by hand, or by the very command being confined, so the parser
// has to be unshakeable.
func FuzzParse(f *testing.F) {
	f.Add(string(DefaultJSON()))
	f.Add(string(StrictJSON()))
	f.Add(`{"version":1}`)
	f.Add(`{"version":1,"filesystem":{"read":["~"],"protect":["."]}}`)
	f.Add(`{"version":1,"network":{"connect":[443],"bind":[0],"proxy":{"allow":["*.a.test"],"default":"ask","ask_timeout":"30s"}}}`)
	f.Add(`{"version":1,"env":{"pass":["LC_*"],"set":{"A":"1"}}}`)
	f.Add("")
	f.Add("{")
	f.Add(`{"version":1,"filesystem":{"read":["~root"]}}`)

	ctx := Context{Project: "/work/app", Home: "/home/dev"}
	f.Fuzz(func(t *testing.T, data string) {
		p, err := Parse([]byte(data))
		if err != nil {
			if p != nil {
				t.Fatalf("Parse returned both a policy and an error for %q", data)
			}
			return
		}
		if p.Version != CurrentVersion {
			t.Fatalf("accepted version %d", p.Version)
		}
		r, err := p.Resolve(ctx)
		if err != nil {
			t.Fatalf("a policy that parsed did not resolve: %v", err)
		}
		// Every resolved path must be absolute, or a rule could be applied
		// against the wrong place.
		for _, list := range [][]string{r.Read, r.Write, r.Execute, r.Protect} {
			for _, path := range list {
				if !strings.HasPrefix(path, "/") {
					t.Fatalf("resolved path %q is not absolute (from %q)", path, data)
				}
			}
		}
		// What the parser accepts, it must also be able to write back.
		again, err := Parse(JSON(p))
		if err != nil {
			t.Fatalf("a policy did not survive a round trip: %v", err)
		}
		if again.Version != p.Version {
			t.Fatal("the round trip changed the version")
		}
		if p.Network != nil && p.Network.Proxy != nil {
			if _, err := p.Network.Proxy.Rules(); err != nil {
				t.Fatalf("a policy that parsed has unusable rules: %v", err)
			}
			if _, err := p.Network.Proxy.Timeout(); err != nil {
				t.Fatalf("a policy that parsed has an unusable timeout: %v", err)
			}
		}
	})
}
