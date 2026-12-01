//go:build ignore

// resolve.go: egress.Dialer.Addrs with Go's own resolver (PreferGo, so it takes its search list and ndots from
// /etc/resolv.conf), whose every query goes to a fake DNS server on 127.0.0.1. The server answers NXDOMAIN for every
// name but one under a search domain: only-search.example.<any search domain> gets an A record of 93.184.216.99, as
// a wildcard in a search domain would. It prints each question it got, with the search domain left out, and what
// Addrs returned (#64). Nothing leaves this machine. From the repo root: go run results/egress/rooted-dns/resolve.go
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"

	"github.com/dbabi/agent-gateway/internal/egress"
)

const name = "only-search.example"

var (
	mu        sync.Mutex
	questions []string
)

func main() {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go serve(pc)
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", pc.LocalAddr().String()) // every nameserver is the fake one
	}}
	as, err := (&egress.Dialer{Resolver: r}).Addrs(context.Background(), name)
	mu.Lock()
	for _, q := range questions {
		fmt.Println("asked", q)
	}
	mu.Unlock()
	var rf *egress.Refused
	if errors.As(err, &rf) {
		fmt.Printf("Addrs(%q): refused, %s\n", name, rf.Reason) // rf.Err names the resolv.conf server: not printed
	} else {
		fmt.Printf("Addrs(%q): %v %v\n", name, as, err)
	}
}

// serve answers each query: an A record for a name under a search domain, no record for its AAAA, NXDOMAIN for the rest.
func serve(pc net.PacketConn) {
	b := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(b)
		if err != nil {
			return
		}
		q := b[:n]
		var labels []string
		i := 12
		for i < n && q[i] != 0 && i+1+int(q[i]) < n {
			labels = append(labels, string(q[i+1:i+1+int(q[i])]))
			i += 1 + int(q[i])
		}
		if i+5 > n {
			continue
		}
		qtype, end := binary.BigEndian.Uint16(q[i+1:]), i+5
		asked := strings.Join(labels, ".") + "."
		under := strings.HasPrefix(asked, name+".") && asked != name+"."
		shown := asked
		if under {
			shown = name + ".<search domain>."
		}
		mu.Lock()
		questions = append(questions, fmt.Sprintf("%-4s %s", map[uint16]string{1: "A", 28: "AAAA"}[qtype], shown))
		mu.Unlock()
		rcode, answers := byte(3), byte(0) // NXDOMAIN
		if under {
			rcode = 0
			if qtype == 1 {
				answers = 1
			}
		}
		// ID, then QR AA RD, RA and the rcode, one question, the answers; then the question as asked
		out := append([]byte{q[0], q[1], 0x85, 0x80 | rcode, 0, 1, 0, answers, 0, 0, 0, 0}, q[12:end]...)
		if answers == 1 { // the name by pointer, A, IN, TTL 60, 4 bytes
			out = append(out, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 99)
		}
		pc.WriteTo(out, addr)
	}
}
