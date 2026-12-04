package hostrule

import "testing"

// FuzzParse checks that no pattern makes the matcher panic or misbehave.
// Patterns come from policy files, which a confined command can edit.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"example.com", "*.example.com", "example.com:22", "example.com:*", "*", "*:*",
		"", "*.com", ":443", "a..b", "example.com:0", "example.com:99999",
		"10.0.0.1", "*.0.0.1", "[::1]", "xn--bcher-kva.example",
	} {
		f.Add(seed)
	}

	hosts := []string{"example.com", "a.example.com", "EXAMPLE.com.", "127.0.0.1", "::1", "", "a..b"}
	f.Fuzz(func(t *testing.T, pattern string) {
		p, err := Parse(pattern)
		if err != nil {
			return
		}
		if p.String() != pattern {
			t.Fatalf("a pattern that parsed does not print back: %q became %q", pattern, p.String())
		}
		for _, host := range hosts {
			for _, port := range []int{0, 80, 443, 22, 65535} {
				p.Matches(host, port) // must not panic
			}
		}
		// A wildcard pattern must never match an address: a name that
		// resolves somewhere is not the same as the address itself.
		if p.suffix != "" {
			for _, addr := range []string{"127.0.0.1", "10.0.0.1", "::1"} {
				if p.Matches(addr, 443) {
					t.Fatalf("wildcard %q matched the address %q", pattern, addr)
				}
			}
		}
		// Rules built from an accepted pattern must work.
		r, err := NewRules([]string{pattern}, []string{pattern}, "ask")
		if err != nil {
			t.Fatalf("a pattern that parsed was rejected in a rule set: %v", err)
		}
		if action, _ := r.Decide("example.com", 443); action != Deny && action != Ask {
			t.Fatalf("deny did not win over allow for %q: %v", pattern, action)
		}
	})
}
