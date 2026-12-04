// Package hostrule matches network destinations (host and port) against
// allow and deny patterns.
//
// A pattern is a host optionally followed by a port:
//
//	example.com          that host, on the web ports 80 and 443
//	*.example.com        any subdomain of example.com (not example.com itself)
//	example.com:22       that host on that port only
//	example.com:*        that host on any port
//	*                    any host, on the web ports
//	*:*                  anything
//
// Wildcard patterns never match IP addresses, so "*.0.0.1" cannot match
// "127.0.0.1".
package hostrule

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Action is what to do with a destination.
type Action int

const (
	Allow Action = iota
	Ask
	Deny
)

func (a Action) String() string {
	switch a {
	case Allow:
		return "allow"
	case Ask:
		return "ask"
	default:
		return "deny"
	}
}

// Pattern is a parsed destination pattern.
type Pattern struct {
	text    string
	any     bool   // "*"
	suffix  string // ".example.com" for "*.example.com"
	host    string // exact host
	port    int    // exact port; 0 means the web ports
	anyPort bool
}

func (p Pattern) String() string { return p.text }

// Normalize lower-cases host and removes a trailing dot.
func Normalize(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// Parse validates and parses a pattern.
func Parse(s string) (Pattern, error) {
	if s == "" {
		return Pattern{}, errors.New("empty pattern")
	}
	if strings.ContainsAny(s, " \t\r\n/@") {
		return Pattern{}, errors.New("must be a host optionally followed by :port")
	}
	p := Pattern{text: s}
	hostPart := s
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		hostPart = s[:i]
		portPart := s[i+1:]
		if portPart == "*" {
			p.anyPort = true
		} else {
			n, err := strconv.Atoi(portPart)
			if err != nil || n < 1 || n > 65535 {
				return Pattern{}, fmt.Errorf("invalid port %q", portPart)
			}
			p.port = n
		}
	}
	hostPart = Normalize(hostPart)
	switch {
	case hostPart == "*":
		p.any = true
	case strings.HasPrefix(hostPart, "*."):
		rest := hostPart[2:]
		if !strings.Contains(rest, ".") {
			return Pattern{}, errors.New("a wildcard needs at least two labels after \"*.\" (for example *.example.com)")
		}
		if err := validHost(rest); err != nil {
			return Pattern{}, err
		}
		p.suffix = "." + rest
	default:
		if err := validHost(hostPart); err != nil {
			return Pattern{}, err
		}
		p.host = hostPart
	}
	return p, nil
}

func validHost(h string) error {
	if h == "" || len(h) > 253 {
		return errors.New("invalid host name")
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("invalid host name %q", h)
		}
		for _, c := range label {
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return fmt.Errorf("invalid character %q in host name %q (use punycode for international names)", c, h)
			}
		}
	}
	return nil
}

// Matches reports whether the pattern covers host:port.
func (p Pattern) Matches(host string, port int) bool {
	switch {
	case p.anyPort:
	case p.port != 0:
		if port != p.port {
			return false
		}
	default:
		if port != 80 && port != 443 {
			return false
		}
	}
	host = Normalize(host)
	if p.any {
		return true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return p.suffix == "" && host == p.host
	}
	if p.suffix != "" {
		return strings.HasSuffix(host, p.suffix)
	}
	return host == p.host
}

// Rules decides destinations: deny patterns first, then allow patterns,
// then the default action.
type Rules struct {
	allow, deny []Pattern
	def         Action
}

// NewRules parses the patterns and the default action ("ask" when empty,
// "allow", or "deny").
func NewRules(allow, deny []string, def string) (*Rules, error) {
	r := &Rules{}
	switch def {
	case "", "ask":
		r.def = Ask
	case "allow":
		r.def = Allow
	case "deny":
		r.def = Deny
	default:
		return nil, fmt.Errorf("default must be \"ask\", \"allow\", or \"deny\", got %q", def)
	}
	for _, group := range []struct {
		name string
		in   []string
		out  *[]Pattern
	}{{"allow", allow, &r.allow}, {"deny", deny, &r.deny}} {
		for _, s := range group.in {
			p, err := Parse(s)
			if err != nil {
				return nil, fmt.Errorf("%s %q: %w", group.name, s, err)
			}
			*group.out = append(*group.out, p)
		}
	}
	return r, nil
}

// Default is the action for destinations no pattern covers.
func (r *Rules) Default() Action { return r.def }

// Decide returns the action for host:port and the pattern that decided it
// ("default" when none did).
func (r *Rules) Decide(host string, port int) (Action, string) {
	for _, p := range r.deny {
		if p.Matches(host, port) {
			return Deny, p.text
		}
	}
	for _, p := range r.allow {
		if p.Matches(host, port) {
			return Allow, p.text
		}
	}
	return r.def, "default"
}
