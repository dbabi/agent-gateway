// Adapted from agentbox internal/broker/peer_linux.go (github.com/dbabi/agentbox, Apache-2.0, same owner), with the
// standard library's syscall in place of golang.org/x/sys/unix, so go.mod requires nothing.

package main

import (
	"errors"
	"net"
	"syscall"
)

// peerUID is the connection's SO_PEERCRED uid: the uid of the process that connected.
func peerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a Unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var serr error
	err = raw.Control(func(fd uintptr) {
		var cr *syscall.Ucred
		if cr, serr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); serr == nil {
			uid = cr.Uid
		}
	})
	if err == nil {
		err = serr
	}
	return uid, err
}
