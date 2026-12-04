//go:build !linux

package egress

import (
	"net/netip"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
)

// ProcessFor is unavailable outside Linux.
func ProcessFor(client, proxyAddr netip.AddrPort) *approve.Process { return nil }
