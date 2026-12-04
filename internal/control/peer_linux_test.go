//go:build linux

package control

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDescends(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()

	if !descends(cmd.Process.Pid, os.Getpid()) {
		t.Error("a child process is not reported as a descendant")
	}
	if !descends(os.Getpid(), os.Getpid()) {
		t.Error("a process is not reported as its own descendant")
	}
	if descends(os.Getpid(), cmd.Process.Pid) {
		t.Error("a parent is reported as a descendant of its child")
	}
	if descends(1, os.Getpid()) {
		t.Error("init is reported as a descendant")
	}
}

func TestPeerCheck(t *testing.T) {
	dir, _ := os.MkdirTemp("/tmp", "gj")
	defer os.RemoveAll(dir)
	ln, err := Listen(filepath.Join(dir, "c.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	try := func(supervisor int) error {
		accepted := make(chan net.Conn, 1)
		go func() { c, _ := ln.Accept(); accepted <- c }()
		c, err := net.Dial("unix", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		server := <-accepted
		defer server.Close()
		return PeerCheck(supervisor)(server)
	}

	// The test process is its own peer, so naming it (or its parent) as the
	// supervisor puts the peer inside the supervisor's process tree.
	for name, supervisor := range map[string]int{"itself": os.Getpid(), "its parent": os.Getppid()} {
		if err := try(supervisor); err == nil || err.Error() != "peer is inside the sandbox" {
			t.Errorf("supervisor = %s: err = %v, want the peer rejected as inside the sandbox", name, err)
		}
	}
	// A supervisor that is not an ancestor leaves the peer outside the sandbox.
	if err := try(999999); err != nil {
		t.Errorf("an unrelated peer was rejected: %v", err)
	}
}
