package egress

import (
	"bufio"
	"encoding/binary"
)

// maxRecord is a whole TLS record: a 5-byte header and at most 2^14 bytes (RFC 8446 5.1).
const maxRecord = 5 + 1<<14

// peekRecord peeks the first TLS record in br, which must buffer maxRecord bytes. It stops at the header of a record
// that is not a handshake or is longer than TLS allows, and a short read returns what came: helloSNI refuses each.
func peekRecord(br *bufio.Reader) []byte {
	h, err := br.Peek(5)
	if err != nil || h[0] != 22 {
		return h
	}
	n := 5 + int(binary.BigEndian.Uint16(h[3:]))
	if n > maxRecord {
		return h
	}
	rec, _ := br.Peek(n)
	return rec
}

// helloSNI returns the server name in rec, a TLS record that must hold exactly one whole ClientHello (RFC 8446
// 4.1.2) whose server_name extension holds exactly one host_name (RFC 6066 3, as OpenSSL and BoringSSL require). what
// is "" then, else why not: not_tls (no ClientHello that fits this one record, or a malformed one), no_sni, or ech (an
// encrypted_client_hello extension, RFC 9849: the name that counts is the inner one, which no proxy can read).
func helloSNI(rec []byte) (name, what string) {
	bad := false
	r := &tlsReader{rec, &bad}
	if r.num(1) != 22 { // handshake
		return "", "not_tls"
	}
	r.next(2) // legacy_record_version
	hs := r.vec(2)
	r.end()
	if hs.num(1) != 1 { // client_hello
		return "", "not_tls"
	}
	ch := hs.vec(3)
	hs.end()           // the ClientHello and nothing else: one split across records is refused
	ch.next(2 + 32)    // legacy_version, random
	ch.vec(1)          // legacy_session_id
	ch.vec(2)          // cipher_suites
	ch.vec(1)          // legacy_compression_methods
	if len(ch.b) > 0 { // TLS 1.2 lets a ClientHello end before its extensions
		exts := ch.vec(2)
		for len(exts.b) > 0 {
			switch typ, data := exts.num(2), exts.vec(2); typ {
			case 0: // server_name
				list := data.vec(2)
				data.end()
				if list.num(1) != 0 || name != "" { // host_name, in one extension
					bad = true
				}
				name = string(list.vec(2).b)
				list.end()
				if name == "" {
					bad = true
				}
			case 0xfe0d: // encrypted_client_hello
				return "", "ech"
			}
		}
	}
	ch.end()
	switch {
	case bad:
		return "", "not_tls"
	case name == "":
		return "", "no_sni"
	}
	return name, ""
}

// tlsReader reads the big-endian numbers and length-prefixed vectors of TLS (RFC 8446 3). A read past the end reads
// nothing and sets *bad, which a vector shares with the reader it came from, so a parse checks it once at the end.
type tlsReader struct {
	b   []byte
	bad *bool
}

func (r *tlsReader) next(n int) []byte {
	if n > len(r.b) {
		*r.bad, r.b = true, nil
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *tlsReader) num(n int) int {
	x := 0
	for _, c := range r.next(n) {
		x = x<<8 | int(c)
	}
	return x
}

func (r *tlsReader) vec(n int) *tlsReader { return &tlsReader{r.next(r.num(n)), r.bad} }

// end sets *bad unless r was read to its end.
func (r *tlsReader) end() {
	if len(r.b) > 0 {
		*r.bad = true
	}
}
