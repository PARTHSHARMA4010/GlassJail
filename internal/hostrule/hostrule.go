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
//	93.184.216.34        that address, on the web ports
//	[2001:db8::1]:443    that address on that port (brackets as in a URL)
//
// A "*." pattern never matches an IP address, so "*.0.0.1" cannot match
// "127.0.0.1"; "*" means any host, addresses included. An address is
// matched as an address rather than as text, so the many spellings of one
// IPv6 address all match the same pattern.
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
	any     bool       // "*"
	suffix  string     // ".example.com" for "*.example.com"
	host    string     // exact host
	ip      netip.Addr // set when host is an address rather than a name
	port    int        // exact port; 0 means the web ports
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
	// An IPv6 address carries colons of its own, so the host comes first:
	// bracketed as in a URL, or on its own with no port.
	hostPart := s
	switch addr, addrErr := netip.ParseAddr(s); {
	case strings.HasPrefix(s, "["):
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return Pattern{}, errors.New("missing \"]\" after the address")
		}
		inside, err := netip.ParseAddr(s[1:end])
		if err != nil {
			return Pattern{}, fmt.Errorf("brackets are for an IP address: %q is not one", s[1:end])
		}
		p.ip = inside.Unmap()
		if rest := s[end+1:]; rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return Pattern{}, fmt.Errorf("unexpected %q after the address", rest)
			}
			if err := p.setPort(rest[1:]); err != nil {
				return Pattern{}, err
			}
		}
	case addrErr == nil:
		p.ip = addr.Unmap() // a bare address: all of it is the host
	default:
		if i := strings.LastIndexByte(s, ':'); i >= 0 {
			hostPart = s[:i]
			if err := p.setPort(s[i+1:]); err != nil {
				return Pattern{}, err
			}
		}
	}
	if p.ip.IsValid() {
		p.host = p.ip.String()
		return p, nil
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
		if addr, err := netip.ParseAddr(hostPart); err == nil {
			p.ip = addr.Unmap()
			p.host = p.ip.String()
			return p, nil
		}
		if err := validHost(hostPart); err != nil {
			return Pattern{}, err
		}
		p.host = hostPart
	}
	return p, nil
}

func (p *Pattern) setPort(s string) error {
	if s == "*" {
		p.anyPort = true
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q", s)
	}
	p.port = n
	return nil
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
	// An address is compared as an address: one IPv6 address has many
	// spellings, and a name pattern must not match any of them.
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return p.ip.IsValid() && p.ip == addr.Unmap()
	}
	if p.ip.IsValid() {
		return false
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
