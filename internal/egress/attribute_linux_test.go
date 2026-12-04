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

func TestIdentifyCallerFindsOwnConnection(t *testing.T) {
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
	// This process is its own caller, so naming it as the supervisor is
	// how the test says "inside the sandbox".
	caller := IdentifyCaller(client, server, os.Getpid())
	if !caller.Known || caller.Pid != os.Getpid() || !strings.Contains(caller.Cmd, "egress.test") {
		t.Errorf("IdentifyCaller = %+v, want this test process (pid %d)", caller, os.Getpid())
	}
	if !caller.InSandbox {
		t.Error("a caller descending from the named supervisor should be inside the sandbox")
	}
	// With an unrelated supervisor, the same caller is outside it.
	if outside := IdentifyCaller(client, server, 999999); !outside.Known || outside.InSandbox {
		t.Errorf("with an unrelated supervisor: %+v, want known but outside", outside)
	}
	if unknown := IdentifyCaller(netip.MustParseAddrPort("127.0.0.1:1"), server, os.Getpid()); unknown.Known {
		t.Errorf("an unknown connection = %+v, want not known", unknown)
	}
}
