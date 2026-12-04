package hostrule

import "testing"

func TestParseRejects(t *testing.T) {
	for _, s := range []string{
		"", " ", "a b", "http://example.com", "user@example.com", "example.com/path",
		"example.com:0", "example.com:70000", "example.com:http", "*.com", "*.*.example.com",
		"exa$mple.com", "a..b", ".example.com", "例え.jp",
		"[::1", "[::1]x", "[::1]:0", "[not-an-address]", "::1:notaport",
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", s)
		}
	}
}

func TestMatches(t *testing.T) {
	tests := []struct {
		pattern string
		host    string
		port    int
		want    bool
	}{
		{"example.com", "example.com", 443, true},
		{"example.com", "EXAMPLE.com.", 80, true},
		{"example.com", "example.com", 22, false},
		{"example.com", "www.example.com", 443, false},
		{"example.com", "badexample.com", 443, false},
		{"example.com:22", "example.com", 22, true},
		{"example.com:22", "example.com", 443, false},
		{"example.com:*", "example.com", 5432, true},
		{"*.example.com", "api.example.com", 443, true},
		{"*.example.com", "a.b.example.com", 443, true},
		{"*.example.com", "example.com", 443, false},
		{"*.example.com", "evilexample.com", 443, false},
		{"*.example.com", "api.example.com", 8080, false},
		{"*.example.com:*", "api.example.com", 8080, true},
		{"*", "anything.test", 443, true},
		{"*", "anything.test", 22, false},
		{"*:*", "anything.test", 22, true},
		{"10.0.0.5", "10.0.0.5", 443, true},
		{"10.0.0.5", "10.0.0.6", 443, false},
		{"*.0.0.1", "127.0.0.1", 443, false}, // a "*." pattern never matches an address
		{"*", "127.0.0.1", 443, true},        // but "any host" includes addresses
		{"example.com", "127.0.0.1", 443, false},
		// An address is matched as an address, in any of its spellings.
		{"2001:db8::1", "2001:db8::1", 443, true},
		{"2001:db8::1", "2001:0db8:0000:0000:0000:0000:0000:0001", 443, true},
		{"2001:db8::1", "2001:db8::2", 443, false},
		{"2001:db8::1", "2001:db8::1", 22, false},
		{"[2001:db8::1]:22", "2001:db8::1", 22, true},
		{"[2001:db8::1]:*", "2001:db8::1", 5432, true},
		{"[::1]:443", "::1", 443, true},
		{"::ffff:10.0.0.5", "10.0.0.5", 443, true}, // the same address, mapped
		{"10.0.0.5", "::ffff:10.0.0.5", 443, true},
		{"2001:db8::1", "example.com", 443, false},
	}
	for _, tt := range tests {
		p, err := Parse(tt.pattern)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tt.pattern, err)
		}
		if got := p.Matches(tt.host, tt.port); got != tt.want {
			t.Errorf("%q.Matches(%q, %d) = %v, want %v", tt.pattern, tt.host, tt.port, got, tt.want)
		}
	}
}

func TestRules(t *testing.T) {
	r, err := NewRules(
		[]string{"github.com", "*.github.com", "evil.github.com"},
		[]string{"evil.github.com", "*.tracker.test"},
		"ask")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		host string
		want Action
		rule string
	}{
		{"github.com", Allow, "github.com"},
		{"api.github.com", Allow, "*.github.com"},
		{"evil.github.com", Deny, "evil.github.com"}, // deny wins over allow
		{"a.tracker.test", Deny, "*.tracker.test"},
		{"unknown.test", Ask, "default"},
	}
	for _, tt := range tests {
		if got, rule := r.Decide(tt.host, 443); got != tt.want || rule != tt.rule {
			t.Errorf("Decide(%q) = %v, %q; want %v, %q", tt.host, got, rule, tt.want, tt.rule)
		}
	}
}

func TestRulesDefaultsAndErrors(t *testing.T) {
	for def, want := range map[string]Action{"": Ask, "ask": Ask, "allow": Allow, "deny": Deny} {
		r, err := NewRules(nil, nil, def)
		if err != nil || r.Default() != want {
			t.Errorf("default %q: got %v, %v; want %v", def, r, err, want)
		}
	}
	if _, err := NewRules(nil, nil, "maybe"); err == nil {
		t.Error("unknown default: want error")
	}
	if _, err := NewRules([]string{"bad host"}, nil, ""); err == nil {
		t.Error("bad allow pattern: want error")
	}
	if _, err := NewRules(nil, []string{"*.com"}, ""); err == nil {
		t.Error("bad deny pattern: want error")
	}
}
