//go:build !linux

package control

import "net"

// PeerCheck has nothing to check outside Linux; the token still applies.
func PeerCheck(supervisor int) func(net.Conn) error { return nil }
