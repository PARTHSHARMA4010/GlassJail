//go:build !linux

package egress

import "net/netip"

// IdentifyCaller cannot identify callers outside Linux.
func IdentifyCaller(client, proxyAddr netip.AddrPort, supervisor int) Caller {
	return Caller{}
}

// ProcessFor cannot name the caller outside Linux.
func ProcessFor(client, proxyAddr netip.AddrPort) *Caller { return nil }
