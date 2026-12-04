//go:build linux

package egress

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const maxCmdLen = 120

// IdentifyCaller finds the process that owns the client end of a loopback
// connection to the proxy at proxyAddr, by matching the connection in
// /proc/net/tcp to a socket a process holds open, and reports whether it
// descends from supervisor (that is, whether it is inside the sandbox).
//
// It is best effort: a caller it cannot identify is reported with Known
// false, and the proxy then serves the connection and records that it could
// not tell who asked.
func IdentifyCaller(client, proxyAddr netip.AddrPort, supervisor int) Caller {
	inode := socketInode(client, proxyAddr)
	if inode == "" {
		return Caller{}
	}
	pid, ok := processHoldingSocket(inode)
	if !ok {
		return Caller{}
	}
	return Caller{
		Pid:       pid,
		Cmd:       commandLine(pid),
		Known:     true,
		InSandbox: descends(pid, supervisor),
	}
}

// ProcessFor names the process behind a connection, for approval prompts.
func ProcessFor(client, proxyAddr netip.AddrPort) *Caller {
	c := IdentifyCaller(client, proxyAddr, 0)
	if !c.Known {
		return nil
	}
	return &c
}

// processHoldingSocket finds the process with the given socket open.
func processHoldingSocket(inode string) (int, bool) {
	want := "socket:[" + inode + "]"
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return 0, false
	}
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name())); err == nil && link == want {
				return pid, true
			}
		}
	}
	return 0, false
}

// descends reports whether pid is ancestor or one of its descendants.
func descends(pid, ancestor int) bool {
	if ancestor <= 0 {
		return false
	}
	for range 64 {
		if pid == ancestor {
			return true
		}
		if pid <= 1 {
			return false
		}
		parent, err := parentOf(pid)
		if err != nil {
			return false
		}
		pid = parent
	}
	return false
}

func parentOf(pid int) (int, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, errors.New("malformed stat")
	}
	fields := strings.Fields(s[i+1:])
	if len(fields) < 2 {
		return 0, errors.New("malformed stat")
	}
	return strconv.Atoi(fields[1])
}

// socketInode returns the inode of the established TCP socket whose local
// end is client and remote end is server.
func socketInode(client, server netip.AddrPort) string {
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if inode := scanSockets(name, client, server); inode != "" {
			return inode
		}
	}
	return ""
}

func scanSockets(name string, client, server netip.AddrPort) string {
	f, err := os.Open(name)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		local, err1 := parseProcAddr(fields[1])
		remote, err2 := parseProcAddr(fields[2])
		if err1 == nil && err2 == nil && sameEndpoint(local, client) && sameEndpoint(remote, server) {
			return fields[9]
		}
	}
	return ""
}

// sameEndpoint compares two endpoints, treating an IPv4-mapped IPv6
// address as equal to the IPv4 one it maps.
func sameEndpoint(a, b netip.AddrPort) bool {
	return a.Port() == b.Port() && a.Addr().Unmap() == b.Addr().Unmap()
}

// parseProcAddr parses an address field of /proc/net/tcp, where the address
// is a little-endian hex number: 8 hex digits for IPv4, 32 for IPv6.
func parseProcAddr(s string) (netip.AddrPort, error) {
	ipHex, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	var addr netip.Addr
	switch len(ipHex) {
	case 8:
		word, err := strconv.ParseUint(ipHex, 16, 32)
		if err != nil {
			return netip.AddrPort{}, err
		}
		addr = netip.AddrFrom4([4]byte{byte(word), byte(word >> 8), byte(word >> 16), byte(word >> 24)})
	case 32:
		// Four little-endian 32-bit words, in order.
		var raw [16]byte
		for i := range 4 {
			word, err := strconv.ParseUint(ipHex[i*8:(i+1)*8], 16, 32)
			if err != nil {
				return netip.AddrPort{}, err
			}
			raw[i*4+0] = byte(word)
			raw[i*4+1] = byte(word >> 8)
			raw[i*4+2] = byte(word >> 16)
			raw[i*4+3] = byte(word >> 24)
		}
		addr = netip.AddrFrom16(raw)
	default:
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	return netip.AddrPortFrom(addr, uint16(port)), nil
}

// commandLine returns a process's command line, shortened for display.
func commandLine(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(b) == 0 {
		if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
			return exe
		}
		return ""
	}
	parts := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	for i, p := range parts {
		if strings.ContainsAny(p, " \t\"'") {
			parts[i] = strconv.Quote(p)
		}
	}
	s := strings.Join(parts, " ")
	if r := []rune(s); len(r) > maxCmdLen {
		s = string(r[:maxCmdLen-1]) + "…"
	}
	return s
}
