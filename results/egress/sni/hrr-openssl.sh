#!/usr/bin/env bash
# hrr-openssl.sh SRC PORT: OpenSSL's s_server behind the proxy of the source tree SRC, for #36. On 127.0.0.1:PORT it
# serves pub.example and evil.example from two throwaway self-signed certificates and picks one by SNI, as a CDN edge
# does. Through a tunnel to pub.example, the client sends a ClientHello for pub.example with no key share, so s_server
# answers with a HelloRetryRequest, then a second ClientHello for evil.example. Loopback only, a minted session key.
# OPENSSL= is OpenSSL 3 or later (macOS's LibreSSL has no -cert2).
set -u
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct
SRC=${1:?usage: hrr-openssl.sh SRC PORT} PORT=${2:?usage: hrr-openssl.sh SRC PORT}
OPENSSL=${OPENSSL:-openssl}
D=$(mktemp -d /tmp/agent-gateway-fix-hrr.XXXXXX)
echo "# bash results/egress/sni/hrr-openssl.sh $SRC $PORT"
echo "# $("$OPENSSL" version); $(go version); proxy.go sha256 $(shasum -a 256 "$SRC/internal/egress/proxy.go" | cut -c1-16)"
cp -R "$SRC/go.mod" "$SRC/internal" "$D/"
for n in pub evil; do
  "$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=$n.example" \
    -keyout "$D/$n.key" -out "$D/$n.pem" 2>/dev/null
done
cat >"$D/internal/egress/hrr_openssl_test.go" <<'EOF'
package egress

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestOpenSSLHelloRetry(t *testing.T) {
	h := newHarness(t, func(p *Proxy) {
		p.Dialer.dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, n, os.Getenv("HRR_EDGE"))
		}
	})
	resp, c, br := h.connect(t, "pub.example:443", basic(h.key))
	t.Logf("CONNECT pub.example:443: %s", resp.Status)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	versions, groups, sigalgs := ext(43, vec(1, []byte{3, 4})), ext(10, vec(2, []byte{0, 0x1d})), ext(13, vec(2, []byte{4, 3, 8, 4}))
	c.Write(record(sni("pub.example"), versions, groups, sigalgs, ext(51, vec(2)))) // no key share
	hd := make([]byte, 5)
	io.ReadFull(br, hd)
	sh := make([]byte, int(hd[3])<<8|int(hd[4]))
	io.ReadFull(br, sh)
	hrr := hd[0] == 22 && len(sh) >= 38 && sh[0] == 2 && [32]byte(sh[6:38]) == sha256.Sum256([]byte("HelloRetryRequest"))
	t.Logf("after a ClientHello for pub.example: a record of type %d, %d bytes; a HelloRetryRequest: %v", hd[0], len(sh), hrr)
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	c.Write(record(sni("evil.example"), versions, groups, sigalgs, ext(51, vec(2, []byte{0, 0x1d}, vec(2, k.PublicKey().Bytes())))))
	rest, err := io.ReadAll(br)
	t.Logf("after a second ClientHello for evil.example: %d bytes, then %v: %.48q", len(rest), err, rest)
	c.Close()
	time.Sleep(100 * time.Millisecond)
	t.Logf("audit log:\n%s", h.log)
}
EOF
(sleep 15 | "$OPENSSL" s_server -accept "127.0.0.1:$PORT" -naccept 1 -tls1_3 -groups X25519 -trace -cert "$D/pub.pem" \
  -key "$D/pub.key" -servername evil.example -cert2 "$D/evil.pem" -key2 "$D/evil.key" >"$D/s_server.out" 2>&1) >/dev/null 2>&1 &
sleep 1
(cd "$D" && HRR_EDGE="127.0.0.1:$PORT" go test -count=1 -v -run '^TestOpenSSLHelloRetry$' ./internal/egress/ 2>&1)
sleep 1
echo "== s_server: the names it read, and the certificate it sent"
grep -E 'Hostname in TLS extension|Switching server context|Subject: CN' "$D/s_server.out"
