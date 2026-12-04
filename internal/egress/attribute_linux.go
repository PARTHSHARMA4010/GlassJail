//go:build linux

package egress

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/PARTHSHARMA4010/GlassJail/internal/approve"
)

const maxCmdLen = 120

// ProcessFor finds the program that owns the client end of a loopback
// connection to the proxy at proxyAddr, by matching the connection in
// /proc/net/tcp to a socket held open by some process. It is best effort:
// it returns nil when the owner can't be determined, and prompts are shown
// without a program name.
func ProcessFor(client, proxyAddr netip.AddrPort) *approve.Process {
	inode := socketInode(client, proxyAddr)
	if inode == "" {
		return nil
	}
	want := "socket:[" + inode + "]"
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return nil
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
				return &approve.Process{Pid: pid, Cmd: commandLine(pid)}
			}
		}
	}
	return nil
}

// socketInode returns the inode of the established TCP socket whose local
// end is client and remote end is server.
func socketInode(client, server netip.AddrPort) string {
	f, err := os.Open("/proc/net/tcp")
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
		if err1 == nil && err2 == nil && local == client && remote == server {
			return fields[9]
		}
	}
	return ""
}

// parseProcAddr parses an IPv4 "0100007F:1F90" entry of /proc/net/tcp,
// whose address is stored as a little-endian hex number.
func parseProcAddr(s string) (netip.AddrPort, error) {
	ipHex, portHex, ok := strings.Cut(s, ":")
	if !ok || len(ipHex) != 8 {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	ip, err := strconv.ParseUint(ipHex, 16, 32)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	addr := netip.AddrFrom4([4]byte{byte(ip), byte(ip >> 8), byte(ip >> 16), byte(ip >> 24)})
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
