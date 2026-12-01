//go:build ignore

// hosts.go: config.Parse on configs whose base_url host is no ASCII host name, and for each one Parse takes, one POST
// <base_url>/v1/messages through the gateway's own upstream transport (egress.Dialer.Transport). Its resolver records
// each name it is asked for and answers none, so nothing is dialed and nothing leaves this machine. The request
// carries no key. From the repo root: go run results/config/check-unservable/hosts.go
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/config"
	"github.com/dbabi/agent-gateway/internal/egress"
)

// recorder is a resolver that knows no name.
type recorder struct{ asked []string }

func (r *recorder) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.asked = append(r.asked, host)
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func main() {
	fake := func(string) string { return "sk-ant-api03-FAKE-hosts-go" }
	for _, base := range []string{"https://.", "https://.:443", "https://１２７.０.０.１:9", "https://127。0。0。1:9",
		"https://api.anthropic.com."} {
		_, err := config.Parse([]byte(`{"listen":["unix:/tmp/agent-gateway-hosts-go.sock"],"audit_log":"/tmp/audit.jsonl",
			"upstreams":{"anthropic":{"base_url":"`+base+`","key_env":"K"}},"sessions":[{"name":"s1","key":"`+canary.Mint()+`"}]}`), fake)
		if err != nil {
			fmt.Printf("%s: check: %v\n", base, err)
			continue
		}
		rec := &recorder{}
		req, _ := http.NewRequest("POST", base+"/v1/messages", strings.NewReader("{}"))
		_, err = (&egress.Dialer{Resolver: rec}).Transport().RoundTrip(req)
		fmt.Printf("%s: check: ok; POST /v1/messages: %v; the resolver was asked %q\n", base, err, rec.asked)
	}
}
