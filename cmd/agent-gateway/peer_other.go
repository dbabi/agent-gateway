//go:build !linux

// Adapted from agentbox internal/broker/peer_other.go (github.com/dbabi/agentbox, Apache-2.0, same owner).

package main

import (
	"errors"
	"net"
)

// peerUID needs SO_PEERCRED, which only Linux has here: every admin peer is refused elsewhere. Tests swap peer.
func peerUID(net.Conn) (uint32, error) { return 0, errors.New("SO_PEERCRED: Linux only") }
