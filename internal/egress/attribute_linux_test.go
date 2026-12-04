//go:build linux

package egress

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestParseProcAddr(t *testing.T) {
	got, err := parseProcAddr("0100007F:1F90")
	if err != nil || got != netip.MustParseAddrPort("127.0.0.1:8080") {
		t.Errorf("parseProcAddr = %v, %v; want 127.0.0.1:8080", got, err)
	}
	for _, bad := range []string{"", "0100007F", "01000:1F90", "ZZZZZZZZ:1F90", "0100007F:ZZ"} {
		if _, err := parseProcAddr(bad); err == nil {
			t.Errorf("parseProcAddr(%q): want error", bad)
		}
	}
}

func TestProcessForFindsOwnConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	defer func() { (<-accepted).Close() }()

	client := netip.MustParseAddrPort(c.LocalAddr().String())
	server := netip.MustParseAddrPort(ln.Addr().String())
	proc := ProcessFor(client, server)
	if proc == nil || proc.Pid != os.Getpid() || !strings.Contains(proc.Cmd, "egress.test") {
		t.Errorf("ProcessFor = %+v, want this test process (pid %d)", proc, os.Getpid())
	}
	if other := ProcessFor(netip.MustParseAddrPort("127.0.0.1:1"), server); other != nil {
		t.Errorf("ProcessFor for an unknown connection = %+v, want nil", other)
	}
}
