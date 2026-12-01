package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// The real SO_PEERCRED (#15): a dialed Unix connection's peer is this process's uid, and a TCP connection has none.
func TestPeerUID(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	unix, err := net.Listen("unix", filepath.Join(dir, "p.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close()
	tcp, err := listenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	for _, ln := range []net.Listener{unix, tcp} {
		c, err := net.Dial(ln.Addr().Network(), ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		uid, err := peerUID(s)
		switch ln {
		case unix:
			if err != nil || uid != uint32(os.Getuid()) {
				t.Errorf("a Unix peer: uid %d, %v; want %d", uid, err, os.Getuid())
			}
		case tcp:
			if err == nil {
				t.Errorf("a TCP peer: uid %d, no error", uid)
			}
		}
	}
}
