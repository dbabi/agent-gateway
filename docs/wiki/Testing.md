# Testing

How agent-gateway is tested: what each test runs, what it shows, what it does not, and where its evidence goes.
For an overview, start at [Home](README.md).

Every test uses fake keys, and the gateway's upstream is always a stand-in on the same machine.
No test has reached the real Anthropic or OpenAI APIs yet.
That run is planned, and it needs the repo owner's keys ([#21](https://github.com/dbabi/agent-gateway/issues/21)).

To check a change, run this from the repository root:

```sh
scripts/check.sh
```

## At a glance

| Test | Command | Runs on | Time | Writes |
|---|---|---|---|---|
| Format, vet, unit tests and shellcheck | `scripts/check.sh` | macOS or Linux | about 10 s with a warm Go build cache | nothing |
| Claude Code and Codex through the gateway | `scripts/e2e-cli.sh` | the host, with both CLIs at their pinned versions | 5 to 6 s for both CLIs, after two `go build`s | `results/e2e-cli/<UTC time>/` |
| The same, and record the replay corpus again | `scripts/e2e-cli.sh -record` | the same | the same | also `internal/schema/testdata/replay/` |
| The Docker quickstart | `scripts/docker-quickstart.sh <OUTDIR>` | the Lima VM from `scripts/vm/lima.yaml`, or a CI runner | 727 ms for the Claude Code turn. The image builds took 0 s, from Docker's cache; a build without the cache was not timed. | `<OUTDIR>`, a source copy in `/tmp` and three images, all inside the VM |
| Benchmarks | `scripts/bench.sh` | macOS or Linux | about 3 min | `results/bench/gateway-<UTC time>.txt` |
| CI | runs on each push to `main`, each pull request, manual dispatch, and every Monday at 06:23 UTC | GitHub's Ubuntu runners, amd64 and arm64 | about 1.5 min for `unit` and `lint`; the `e2e` job and the quickstart have no time measured yet | the CI run, and the e2e and quickstart runs' directories as its artifacts |
| Nightly fuzzing | `.github/workflows/fuzz.yml`, every night at 02:41 UTC | GitHub's Ubuntu runners, amd64 | 30 min for each fuzz test, 5 at once | a crash input, as the run's artifact |

The times come from one Apple M5 Pro and from [CI run 46349256876](https://github.com/dbabi/agent-gateway/actions/runs/46349256876).

## Which test to run

| You change | Run |
|---|---|
| Anything | `scripts/check.sh`. It must pass. |
| The request path, the schemas or the proxy | `scripts/check.sh` and `scripts/e2e-cli.sh`. The pull request template also accepts `scripts/docker-quickstart.sh`. Of the two scripts, only the quickstart sends traffic through the proxy. |
| The Claude Code or Codex version | Update the pin and record the replay corpus again. See [Update the CLI pins](#update-the-cli-pins). |
| A claim that something works or is fast | Keep its command and output under `results/`. See [Where results go](#where-results-go). |

In the pull request, list each command you ran, the commit it ran on and the result.
Link the evidence: a `results/` path or a CI run.
These rules come from [AGENTS.md](../../AGENTS.md) and the [pull request template](../../.github/pull_request_template.md).
[Contributing](Contributing.md) covers the rest of the flow.

## `scripts/check.sh`

It is the quality bar for every change. Before you run it, install:

- Go 1.26.11, the version `go.mod` names. The script puts `$HOME/sdk/go1.26.11/bin` first on `PATH`, so a Go there wins over the one on your `PATH`.
- `shellcheck`.
- On Linux, a C compiler such as `gcc`. The race detector needs cgo.

The script changes to the repository root first, so you can start it from any directory.
It runs four steps and stops at the first failure:

| Step | Command | Fails when |
|---|---|---|
| 1 | `gofmt -l .` | a file is not formatted. It prints `gofmt: <files>`. |
| 2 | `go vet ./...` | vet reports a problem |
| 3 | `go test -race -count=1 ./...` | a test fails, or the race detector finds a data race |
| 4 | `shellcheck scripts/*.sh examples/docker/*.sh` | shellcheck reports a problem |

- `-race` is there because the gateway and the proxy serve each connection on its own goroutine.
- `-count=1` turns off Go's test cache, so a cached pass never counts as a run.
- The script hides log lines that start with a year, which the code under test writes. You see one line per package.
- It sets `GOPROXY=direct`. The module has no dependencies: `go.mod` has no `require` line.

A passing run prints `gofmt: ok`, `go vet: ok`, one `ok` line per package, and `shellcheck: ok` last.
Any failure exits non-zero.

The script writes no file. To keep a run as evidence:

```sh
scripts/check.sh 2>&1 | tee results/check-$(date -u +%Y%m%d).txt
```

The pipe hides the script's exit status, so check that the file ends with `shellcheck: ok`.

The script does not run staticcheck or govulncheck. The `lint` job in [CI](#ci) does.

## Unit tests

The unit tests are Go tests in each package.
They need only Go, and none of them skips.
They touch only this machine: every server listens on `127.0.0.1` or on a Unix socket under `/tmp`, and every key is fake.
At the time of writing there are 127 top-level tests on Linux and 126 elsewhere (`TestPeerUID` sits in a `_linux_test.go` file), 10 fuzz tests and 8 benchmarks, in 9 packages. `go test -list . ./...` lists them.

To run one package, or one test:

```sh
go test -race -count=1 ./internal/gateway/
go test -race -count=1 -run '^TestRefusals$' -v ./internal/gateway/
```

| Package | Tests | What they check |
|---|---|---|
| `cmd/agent-gateway` | `TestServe`, `TestListenerStops`, `TestRun`, `TestBind`, `TestBindLiveSocket`, `TestShutdownHonorsBudget`, `TestShutdownStopsEveryListener`, `TestLimit`, `TestAdmin`, `TestAdminRestart`, `TestAdminPeer`, `TestAdminPolicy`, `TestPeerUID` (Linux only), `TestSessionSockets`, `TestLimitShared`, `TestHelloFeatures`, `TestSessionDenyBounds` | `hello` lists `session_sockets` with `session_dir`, and `deny_bounds` only with `audit_max_bytes` too. Eight clients flood one session's `gw.sock` and `proxy.sock` for 5 s with no key, then 5 s with another session's key, about 75,000 refusals in all: the audit log gets 20 deny records with as many `DENY` lines, 15 alerts with as many `ALERT` lines, and 17 `suppressed` records, about one a second, that count every other refusal and alert, and none of the shared listeners' suppressed records. The session's own key gets 200 and a tunnel throughout, within 43 ms. A policy per session (#16), through the whole binary: an add that names one of the config's `policies` gets it, so its web_search gets 200 and a session added with none gets 403 `server_tool`. An unknown policy name gets an error that does not quote it, and the same add with another policy, or none, gets `the name is taken`, while the same policy again is acked. Only the add that names a policy writes `policy` in its `session_add` record. Session sockets, in a gateway with an admin socket, `session_dir` and `relay_uids`, and no other listener: `hello` lists `session_sockets`. Each add acks once the session's `gw.sock` and `proxy.sock` take a dial, at mode 0600 in a 0700 dir. On one session's sockets, its key is served, with `Connection: close`, and a second request on the connection gets only the close. Another session's key or canary gets 403 `wrong_session`, on both sockets; a minted key and the real key get 401, and 407 on the proxy. A peer outside `relay_uids` gets its connection closed with no byte back, and the socket then serves the next one. A revoke acks in about 1 ms, with both sockets and the dir gone, and a tunnel and a request in flight on them closed. The revoked key on the other session's socket gets 403 `wrong_session`. A session with `ttl_s` 1 loses its sockets and dir at the sweep after it, within 2 s. After the stop, the other session's sockets are unlinked, and the audit log has the four alerts, the stop record, and no key. With a shared cap of 1, the second of two idle sockets still takes a connection, though the first one's accept loop waited first; while it is held, a connection on the first socket waits, and its close lets that one through. With its own cap of 1 and a shared cap of 2, a socket at its cap holds no shared slot: the other socket still takes one. The admin socket, in a gateway that starts with no session (`listen` on a Unix socket of mode 0660, the proxy on loopback): `check` says `an admin socket`, and the socket is 0600. `hello` lists `admin` and counts the test hosts. Two sessions are added, a repeated add is acked, another key for a taken name gets an error that holds no key, and `session.list` names both. The first session's key gets 200 on the model API, with the real key upstream, and a CONNECT tunnel that carries TLS. Its request with an unknown field named after the second session's key gets 400 `field`, and neither the refusal nor its record holds that key. A line that is no JSON, an unknown field, two objects on a line, an unknown op and a negative TTL each get their error. After a revoke, the key gets 401 and 407, and the audit log holds the two `session_add` records, the `session_revoke`, the refusals after it, and no key. After a restart the key gets 401 until the same add, which writes a second `session_add`, and then 200. A peer outside `admin_uids`, and one whose uid can't be read, get no reply byte, and the next allowed peer gets its `hello`. On Linux, the real `SO_PEERCRED` gives the uid of a Unix peer, and an error for a TCP one. The whole binary from a config file: `check`, the gateway on a Unix socket (mode 0600) and on loopback TCP, the real key reaching the upstream, the `forward` relay, and a CONNECT tunnel with the session key that carries TLS to a stand-in registry. The audit log gets start, request, tunnel and stop records, with no key in them. 30 refusals before a session on the gateway, and 30 CONNECTs with no key on the proxy, are each counted in full before the stop record, in records or in `suppressed` counts. When the proxy's listener stops on its own, the gateway goes on serving, and `serve` then returns an error, so the process does not exit 0. `mint` and `version` work, and bad arguments fail. Binding refuses a regular file and a non-loopback address, replaces a stale socket, and sets the socket mode. A second bind, or a second `serve` whose TCP port is taken, on a socket that a listener still serves fails with `is in use`, and the first listener still gets the next dial. The connection cap holds a new connection until another one closes. With every slot held, one connection idle and one mid-request, `Shutdown` returns at its 500 ms budget. While one listener drains a request in flight, the others, the proxy's included, refuse new connections, and their idle keep-alive connections are closed. |
| `cmd/fake-upstream` | `TestVendor`, `TestPlaceholder`, `TestSearchTurn` | The stand-in accepts each vendor's key on that vendor's paths only, streams a Responses reply, and echoes the key in its `echo-400` mode. Its log holds the key verdicts but never a key. Its record leaves out the auth headers. With `-placeholder`, each log line says whether its request carried the session key: in the body, a forwarded header, a second `x-api-key`, `Authorization` to Anthropic, `x-api-key` to OpenAI, or the query. No line holds the session key, not even in the query it logs. A Codex request that offers a client `tool_search` gets a `tool_search_call` first, and its command once it sends the search's output back. |
| `internal/audit` | `TestWrite`, `TestForbid`, `TestUnforbid`, `TestOpen`, `TestRotate`, `TestRotateFailClosed`, `TestQuota` | A `Quota` allows its burst at once, then one a second as a fake clock moves, and no more than its burst after an hour; it reports the records it refused once, at a `Flush` or from its timer a second later, and a nil `Quota` allows every record. One JSON line per record, with a UTC timestamp. A record that holds a forbidden value, raw or nested, becomes an `audit_redacted` line, and the write fails. A value under 8 bytes is never forbidden. A value two holders forbade stays forbidden, raw and in hex, until both `Unforbid` it, and an `Unforbid` past the count or of an unknown value does nothing. The file is appended to, with mode 0600. Rotation: 300 records with a cap of 1000 bytes and 3 old files, and a restart every 10 records, leave exactly 4 files, each at most 1000 bytes and mode 0600, whose lines are the last 61 records, whole and in order. A write after `Close` fails and moves no file. A rename that fails fails the write: no file changes, and the record is in none of them. The next write rotates, and one after the file was removed by hand opens a new file and moves no old one. Each rotation logs a line to stderr, with the size of the file it drops: with those, the kept bytes add up to every byte written. A rotation that fails, or one with the file gone, logs none, and one past an old file removed by hand drops nothing. |
| `internal/canary` | `TestMint`, `TestSet`, `TestScanForms`, `TestScanTools`, `TestScanAfterPipe`, `TestScanStream`, `TestScanReset`, `TestScanLarge`, `TestSetOnePass`, `TestOracleLarge`, `FuzzScan`, `FuzzOracle` | Minted session keys: format, length and uniqueness, and which values count as canaries. The scanner finds a canary raw, in JSON, split across lines or quoted pieces, in base64 (standard or URL-safe, at any offset, wrapped at 76 columns), and in hex (either case, `0x` lists, `\x` escapes, spaced). It finds one split across numbered lines (`cat -n`, `grep -n` and its `-A` context lines, the Read tool's arrow) and in `xxd` (`-e` too, at each size of its short last group) and `hexdump -C` dumps, also as a tool result in a JSON string. `TestScanAfterPipe` puts a piped command on a dump's first line, at every distance up to past the text column's cap. `TestScanTools` runs the installed `cat -n`, `nl`, `grep -n` (also `-A2` and `-C2`), `rg -n -A2` and `-C2`, `xxd` (also `-g1`, `-c64`, `-e` and `-e -g8`) and `hexdump -C` on files that hold a canary, each dump also at 16 file sizes and after a piped command, and skips a tool that is missing. It finds a canary cut across two writes, and across the pieces it splits a large write into, even its hex with a `0x` before the last digit, cut between the `0` and the `x`. `Reset` forgets the hits, the tails and each line view's place, a text column that a `|` opened too. It does not fire on another canary, a prefix or a part, nor on a canary split by a word, a number inside a line or a hex word. Once a Set's buffers have grown, a write allocates nothing, with 1 canary or 16. `FuzzOracle` and `TestOracleLarge` check the one-pass scanner against the scanner it replaced, kept as an oracle in `oracle_test.go`: each canary is found exactly when the oracle finds it, alone and in a Set, in one write, in two, in writes of 1 to 7 bytes, and across a 64 KiB piece boundary. The oracle has the one fix that the one-pass scanner has, a byte more in the hex view's tail. Its seeds include a canary's hex with a `0x` before its last digit, cut between the `0` and the `x`, alone and in a Set with a longer canary, which both find. Two more put the key's first piece past the 258 bytes of a text column that a `|` opened, after text and after bytes that look like `xxd` hex, where neither finds it: a column with no cap would join that piece to the next line's `xxd` text. `TestScanLarge` checks that one `|` in a JSON body opens one such column, not the rest of the body, in the loop a Set reads the dump view with. |
| `internal/config` | `TestParse`, `TestParseRefuses`, `TestDuplicateListeners`, `TestCheckRejectsUnservable`, `TestParseAdmin`, `TestParsePolicies`, `TestCapOverflowRejected`, `TestParseSessionDir`, `TestLoad` | `policies` (#16): a session that names one gets it, whole (none of `policy`'s `url_images`), and a session that names none gets no policy of its own. Every field of `policy` and of a named policy reaches the parsed policy as written: `models`, `mcp_servers`, `extra_betas` and the rest. Each misuse is refused with its own text: a session's policy that is not in `policies`, or with no `policies` at all; an unknown server tool or `mcp` in a named policy; an unknown field in a named policy or in a session; a named policy's `models` that names no model, or a model with 0 max tokens; a policy with no name. warmpool's own config, with `session_dir` and `relay_uids [0]`, parses with `session_sockets_conns` at its default, 512, and no warning; with `listen` too, it warns. A `session_dir` of 43 bytes passes. Each misuse is refused with its own text: `session_dir` with no `admin_listen`, relative, unclean or over 43 bytes, with no `relay_uids` or an empty list; `relay_uids` with no `session_dir`, a negative uid, and one past 2^32-1. Parsing and defaults, listeners in the form `serve` binds (a path as written, an address unmapped with no zone), keys from `key_env` (trimmed) or `key_file`, lowercased proxy entries, NAT64 prefixes and deny prefixes. It refuses a NAT64 prefix of a length RFC 6052 does not allow, an IPv4 one and an address with no length. It refuses a deny prefix with bits set past its length, an IPv4-mapped one and an address with no length, each with the error that [Configuration](Configuration.md#deny_prefixes) quotes. It refuses, each case with the start of its own error, so a case refused by another check fails: unknown fields and trailing data; no listener, or one on `0.0.0.0`, a LAN address, `localhost` or a relative socket path; a listener named twice, in one list or across both, or at the admin socket's path, also as a path with `//` or `/./` in it, an IPv4-mapped address or an address with a zone (two on port 0, another loopback address on the same port, and `/opt/bin/../run/gw.sock` next to `/opt/run/gw.sock`, which a symlink can make two files, pass); a socket path that holds a NUL; a socket mode open to others, with no owner write (`0400`, `0000`, `0060`), or with group bits and no group write (`0640`), while `0620` passes; a socket path one byte past this platform's limit, also one past it only as written, with `/./` segments, while one at it passes; no audit log; `audit_max_bytes` below 1 MiB or past 1 GiB, `audit_keep` 0 or 1001 with it, or `audit_keep` without it (each at its least and its most is taken); plain HTTP to a host that is not in `unsafe_test_hosts`; an IP literal as `base_url` (`https://1.2.3.4`, `https://[::1]:8443`), one with no host name (`https://:443`), or one whose host is no ASCII host name of two labels (`https://.`, `https://.:443`, fullwidth digits, ideographic full stops, one label), while a rooted one (`https://api.anthropic.com.`) passes; an unknown vendor; no key source, two key sources, or a missing key file; a test host off loopback, or one that is no host name (`localhost`); no sessions, by the sessions check itself; a short session key or a repeated session name; an unknown server tool, or `mcp` in `server_tools`; a `policy.models` vendor other than `anthropic` and `openai`, or a model in it with 0 max output tokens; a `policy.models` that names no model of a vendor in `upstreams` (`{}`, one empty vendor list, or models only for a vendor with no upstream, alone or next to an empty list), while one that shuts a vendor out passes; a vendor or an IP literal on the proxy list; a negative cap, or one past its most, such as `max_reply_bytes` 2^63-1 or `body_timeout_s` 9300000000 (each cap at its most is taken); a real key used as a session key; a key with a control byte; a TCP or relative `admin_listen`, one with no `admin_uids`, and a negative uid. With `admin_listen` and `admin_uids`, a config with no `listen` and no `sessions` passes, and the store starts empty; without it, each is refused by its own check. A vendor with no key gets a warning, not an error. |
| `internal/egress` | `TestCheckAddr`, `TestCheckAddrIPv6Reserved`, `TestParseEntry`, `TestAddrs`, `TestRootedLookup`, `TestAddrsOwn`, `TestAddrsDeny`, `TestOwnAddrs`, `TestDial`, `TestProxyRefusals`, `TestProxySessionSocket`, `TestProxySessionSocketQuotas`, `TestProxyRefusalQuota`, `TestProxyAuditDown`, `TestProxyTunnel`, `TestProxyCaps`, `TestUnauthDoesNotStarve`, `TestHeadWait`, `TestKeylessOwnPool`, `TestProxyOneWayStream`, `TestServeRetriesEMFILE`, `TestSNIMismatchRefused`, `TestSNIHelloRetry`, `TestHelloSNI`, `TestProxyKey`, `FuzzHelloSNI` | Address checks: private, loopback, link-local, shared (100.64.0.0/10), multicast and broadcast IPv4; loopback, link-local, unique-local, multicast and IPv4-mapped IPv6; NAT64 and 6to4 forms of private IPv4; zoned addresses. Every IPv6 address outside `2000::/3` is refused: IPv4-compatible (`::127.0.0.1`, also with a public address), IPv4-translated (`::ffff:0:127.0.0.1`), `100:0:0:1::1`, `1::1` and `e000::1`. Under a network's own NAT64 prefix of each length RFC 6052 allows, a private IPv4 address is refused and a public one passes, also under a unique-local prefix, and the well-known prefix still counts. `ParseNAT64` refuses other lengths, IPv4, IPv4-mapped, zoned and unmasked prefixes, and a name with such an answer is refused. A proxy entry is a host name and a port: wildcards, IP literals, `localhost`, non-ASCII names and bad ports are refused. Name resolution: every answer must be public, and answers come back unmapped, without duplicates, in order. No answer, or a resolver error, is a refusal. The resolver is asked for the name with a final dot, so one that applies a search list, as Go's does, tries no search domain: with `ndots:1` a name that exists only under a search domain's wildcard is `no_such_name`, and with `ndots:5` the wildcard answers for no name, public or private. A name that ends in a dot keeps one, and an `unsafe_test_hosts` name is never asked. The check of the box itself, with a fake interface list: an answer that is one of its addresses, IPv4-mapped too, or in the network of one of its global addresses is refused, an IPv6 network counting as at least its /64, and so is a NAT64 or 6to4 answer that carries such an IPv4 address. One such answer next to a public one refuses the name, the next /64 passes, and a name in `unsafe_test_hosts` gets no check. With no interface list, a name that resolves is refused, while a fixed name, an IP literal and a name that does not exist read none. An answer in `deny_prefixes`, IPv4-mapped too, is refused, and so is a NAT64 or 6to4 answer that carries one, while the next address passes. `ParseDeny` takes a prefix of any length, `/0` too, and refuses an IPv4-mapped one, an unmasked one, an address with no length, a zone and a non-address. `TestOwnAddrs` reads this machine's interface list: it holds `127.0.0.1/8`, with IPv4 unmapped, and the test logs only counts. The dialer tries the checked answers in order, dials only IP literals, times out, and refuses UDP and bad ports. Proxy refusals, each with its status and code: 407 with no or a wrong session key; 403 for an IP literal, an LLM vendor (even a listed one), an unlisted host or port, a non-public answer, or the box's own address, which no audit record names; 502 for a name that does not resolve; 405 for plain HTTP. A host that is the session key's hex in DNS labels gets its 403 and a deny record with its session and code and no entry: the audit log swapped that record for an `audit_redacted` line before the review of [#11](https://github.com/dbabi/agent-gateway/issues/11). 10,000 CONNECTs with no key, from 32 clients in about 1.5 s, leave 25 records and 2 `suppressed` records that count the other 9,975, while a CONNECT with the session's key during the flood gets its tunnel within 10 ms, and 20 refusals of the session keep all 20 records; with `require_session: false`, 2,000 plain-HTTP GETs with no key leave 12 records and a count of the rest. On a session's own socket (`ServeSession`), with `require_session` true and false: its key gets its tunnel; another session's key or canary, live or in its tomb, a config session's too, gets 403 `wrong_session` and an `alert` record; a minted key or none gets 407 `proxy_auth` with `Proxy-Authenticate`. Their deny records have the socket and an empty session, and the shared listener still takes another session's key. Under quotas of 2 and 1 (`TestProxySessionSocketQuotas`), of 4 refusals with no key and 3 with another session's key, 2 get a record and 5 are counted, and of the 3 alerts 1 gets a record and 2 are counted. With the audit log down, a CONNECT gets 503 `audit_unavailable`, and the ClientHello sent with it never reaches the upstream. A tunnel opens with a ClientHello for its host, carries bytes both ways, logs its byte counts, and falls back to the second answer. A first record of 16 KiB, the most TLS allows, passes, whether it comes with the CONNECT or after the 200. The SNI check, with every dial landing on a TLS edge that serves any name: a ClientHello for the CONNECT host, in any case, gets TLS end to end. One for another name or for none, with ECH, a trailing dot or a Kelvin sign (which Unicode folds to k, and ASCII does not), plain HTTP, or nothing in time gets 403 `sni_mismatch` in the tunnel and an audit record, and the edge never sees it. With an edge that asks every client to retry with P-256, crypto/tls's client retries and gets TLS end to end, and a second ClientHello for another name gets 403 `sni_mismatch` right after the HelloRetryRequest. `helloRetry` reads a HelloRetryRequest, and cannot tell from a record cut before the random. The parser reads crypto/tls's own ClientHello, and refuses two names, an empty name, another name type, a record split or padded, and every cut of a good one. Caps: 2 tunnels per session (429), idle tunnels closed, a one-way download and a one-way upload that each run 5 times the idle timeout and arrive whole, the proxy's connection cap (503) while a tunnel holds its one slot, and no answer to a request head over 16 KiB. Twice `max_conns` connections that send nothing, with no key, leave a session's CONNECT served: only `max_conns` of them wait for their head, a new one closes the oldest, and a tunnel no longer waits, so a new round of them leaves it open. A connection that sends nothing is closed at its 5 s head timeout, not sooner, while twice `max_conns` others send their heads and go and one more waits: only the ones still waiting count. With `require_session: false`, `max_conns` CONNECTs with no key or a wrong one hold all their slots, one more gets 503, and a session's CONNECT is still served. A listener whose first 3 accepts fail with EMFILE still serves a tunnel, after pauses of 5, 10 and 20 ms, and `Serve` ends only once its listener closes. The proxy reads the session key from `Basic` or `Bearer` credentials. |
| `internal/gateway`: requests | `TestForward`, `TestCrossVendorBetaDropped`, `TestStream`, `TestRefusals`, `TestPolicyOpen`, `TestCaps`, `TestCapsStreamOutlivesBodyTimeout`, `TestBadChunkDenied`, `TestSessionRequests`, `TestCanaryScanUnderBodyCap`, `TestBodySlotWait`, `TestAddedSession`, `TestSessionPolicy`, `TestSessionSocket`, `TestSessionSocketCanary`, `TestRequestCanary`, `TestRequestCanaryHexEscapes`, `TestRequestCanaryDump`, `TestAuditDown` | A session's own policy (#16) replaces the default for its requests alone: with the default closed, web_search and web_fetch's beta pass for a session whose policy opens them, and get 403 `server_tool` and 400 `beta_header` for one that names none. With web_search open by default, a session whose policy is the zero one gets 403 for it. No refused request reaches the upstream. On a session's own socket (`SessionHandler`), its key gets 200. Another session's key or canary, live or in its tomb, a config session's too, gets 403 `wrong_session` (`permission_error`, `x-should-retry: false`), whose reply names no session; each writes an `alert` record with the socket, the owner and `live`, and a deny record with the socket and no session. Under the socket's quotas, of 30 refusals 10 get a record and a `DENY` line and 20 are counted, and a `wrong_session` after 401s spent the refusals' quota still gets its alert. So do the session's canary refusals (`TestSessionSocketCanary`): after its own 10 refusals with no key, under quotas of 2, a request that carries its canary gets its 403 `canary` record in full, with its `DENY` line, and so does a reply that carries its key, 502 `canary_reply`, beside its alert; the other 8 refusals are counted. A minted key, the real key and the session's own decoy get 401 `session` and no alert, and so does its own key once revoked. Past the second's quota of refusals before a session, a `wrong_session` still writes its alert. The shared listener still takes another session's key. A session added to the store after `Handler`, as the admin socket adds one, gets 200 within 1 s: its share of the body slots is made at its first request. Once revoked, its key gets 401 `session` and a deny record. Forwarding: the real key goes in, the session key never goes out, and only listed headers pass. Each vendor gets only its own beta header: the other vendor's, with a value its own vendor's check refuses, stays behind, on each endpoint. A POST goes up as `application/json` whatever the client sent, and a GET with no `Content-Type`. OpenAI's `store` goes out as `false`. `GET /openai/v1/models` works. The gateway answers `HEAD /anthropic/api/hello` itself. A gzip body is checked, then sent decoded. Refusals, each with its status and `what`, and none reaching the upstream: a missing, wrong or real key; unknown paths and queries; URL images and PDFs; `mcp_servers`; server tools; unknown fields; betas; models; `max_tokens`; bad JSON; depth; 262,145 JSON values; an unknown or broken encoding. Some cases also check the message: the pointer for a URL image and `mcp_servers`, and the vendor's wording for an unknown field and a beta. `TestValidate` checks the pointer of every refused shape. OpenAI refusals use OpenAI's error envelope and send `x-should-retry: false`. A policy opening lets its shape through. Caps: body bytes, gunzipped bytes (a gzip bomb), body read time (the 408 must reach the client), reply bytes (a buffered reply refused, a stream cut) and requests in flight per session. A stream of 600 ms, under a body timeout of 300 ms, arrives whole. A body with a bad chunk size line, one its client ends short, and one whose chunked trailer line is the session key, each get 400 `field` and a deny record of their session, and the key stays off stderr. With one body slot and 4 requests in flight, each with a body that still holds escapes after one JSON decode, no sample of every goroutine's stack finds two of them in the canary scan, and each request gets 200. With `max_bodies` 1, another session's body waits for the one body slot until the first body is read. One whose wait runs out first gets 503 `body_slots` and gives back its session's share, so the session's next request gets 200. A canary in a request: raw, base64, split, split across `cat -n` lines or `grep -n -A1` lines, hex, in a tool input, in `User-Agent`, in the vendor's own beta header (`anthropic-beta`, `openai-beta`), and behind a `\u` escape in a replayed OpenAI tool call's arguments. `TestRequestCanaryHexEscapes` hides the key's hex in a body behind each escape that can change a form's hex digits (`\b`, `\f`, `\u`, `\x`, `\X`), on the first decode, and on the second after one with only `\\`: each is refused, since only a form decoded without them skips the hex view. `TestRequestCanaryDump` sends a tool result that dumps the key with the installed `xxd` or `hexdump -C`, after the tool call whose piped command made it, with descriptions of 0 to 299 bytes: each is refused and none reaches the upstream. A failing audit log: 503, and nothing is forwarded. |
| `internal/gateway`: replies | `TestReplyChecks`, `TestUpstreamAuth`, `TestStreamHeldThenReleased`, `TestStreamLongLine`, `TestUpstreamCutErrors`, `TestUpstreamErrorNotLogged` | The real key in a reply body, in base64, in hex (either case, buffered and streamed), in a header or split across stream events, and a canary in a body or a stream: the reply is refused or the stream cut, and each one writes an `alert` record. A table of 26 replies of both vendors, each with its status, whether the agent's read breaks, its `llm_end` outcome, and how much of the secret reached the agent, in its body or its headers: the OpenAI key in a buffered body and in a header, a canary in a header of a buffered reply and of a stream, the OpenAI key or a canary in hex in a header's name, or in hex split between a header's name and its value, the OpenAI key split across two headers, a UTF-16LE body with the OpenAI key or a canary behind a `\u` escape, a body that is not UTF-8, a type with `charset=utf-7`, two `Content-Encoding` values on an OpenAI reply, a buffered reply whose read breaks, the OpenAI key split across two Responses or two Chat Completions deltas, also read in two parts that end just after the closing quote of its first half, the Anthropic key or a canary split across two text deltas with the second's `data:` line behind a BOM, and the Anthropic key's second half on two `data:` lines that a line of only a BOM ends (each cut, `event_lines`), a Responses stream and a Chat Completions stream that break, and a clean reply and a clean stream, which arrive as sent. Every line of `relay` runs. The clean events before a match still arrive. A buffered Chat Completions or Responses reply whose tool-call arguments hold the real key or a canary behind a `\u` escape is refused. So is a reply with two `Content-Encoding` values, `identity` then a gzipped body that holds the real key, and one with two `Content-Type` values, on two lines or listed on one. The real key or a canary split across two Chat Completions refusal deltas is cut, as across content deltas, and so is one split across tool-call names, or across the deprecated `function_call` name or arguments, or across two arguments deltas that each repeat the call's name. A stream that splits the key across two events, read in two parts split at each of its bytes, and again with no newline at its end: each one is cut, and no part of the key reaches the agent. The real key or a canary split across two delta events is cut in four framings: a stream request's reply labelled `application/json`, lines that end in a bare CR, each event's data on two `data:` lines, the last delta on a line past 4 MiB, and the last delta with a sibling of a type the view does not expect (`choices` or a text delta's `thinking` as a number) or a member named `Delta` after it. The real key as base64 wrapped at 64 columns or with a space, hex in mixed case or with spaced bytes, percent-encoding in mixed case, or split by a line break: a buffered reply gets `502 upstream`, and a stream with it in a text delta is cut, with no half of it passed. A secret split between a start event and the block's first delta is cut: `content_block_start` text and thinking, `message_start` content, and Responses' `response.created` output, `response.output_item.added` arguments and content, and `response.content_part.added` text. So is one whose halves sit on either side of an event that a client which parses each `data:` line alone reads differently from an SDK: a delta line inside a document with no delta, or a delta split over two lines. A JSON reply labelled `text/event-stream` to a request with no stream gets the buffered checks. A decoy that starts with `n`, split across two text or thinking deltas right after a backslash, all in one read, is cut and alerted. The real key or a canary behind a `\u` escape in an `error` or `message_start` event, which carries no delta, is cut, and none of it reaches the agent. A JSON escape split across two `partial_json` deltas, each in a read of its own, inside the real key or a canary (`\u002d` for its first `-`, `\n` in its middle, or `\u0073` for its first byte, cut after each of its bytes but the last), cuts the stream, and nothing reaches the agent: `reflect` for the key, `canary_reply` for a canary. A clean stream with `\n` or `\u0041` split so between two `partial_json` or two Chat arguments deltas arrives as sent, both deltas before the upstream's end. An upstream 429 passes as the vendor sent it. A forged `Agent-Gateway-Denial` header from the upstream is dropped. An upstream that refuses the key, a vendor with no key, or an upstream that can't be reached gets the gateway's own error. A stream held back on a partial key passes whole when nothing completes it. A 2 MiB line read 1 KiB at a time takes at most 4 times as long as the same bytes in 1 KiB events. An upstream that breaks off a stream after a partial tool call breaks the agent's stream too: its read fails, and the outcome is `upstream_cut`. An agent that goes away mid-stream is `client_gone`, from a stream that waits and from one that goes on, where the gateway's write fails, and so is one that goes away before the upstream answers, or after its head and before a buffered body, with no refusal and no `DENY` line. A client that half-closes after a whole request gets no reply at all, never an empty 200, while it waits for the upstream or for a body slot. An upstream that sends the injected key back in its status line (also with a control byte between each two of its bytes), in a header line with no colon, or in a stream's chunked trailer line gets 502 `upstream`, or the stream cut, and its log line leaves the error's text out. |
| `internal/gateway`: views and matcher | `TestUnescapeJSON`, `TestSSEText`, `TestMatcher`, `FuzzMatcher` | The scans see JSON escapes decoded, and decoded again for a JSON document inside a JSON string. They also see the text that a stream's deltas join into, for Anthropic, Responses and Chat Completions, at any chunk size, with lines ended by CRLF, CR or LF, with an event's data on several `data:` lines, and with each `data:` line a JSON document of its own. A JSON data line then an empty one is read once. A field of another type, such as a number for `choices`, or a member named in another case, hides no delta. A start event's text is read, and a done event's is not. An event whose data lines read as one text joined and another one by one fails (`event_lines`): a delta on three lines that are no JSON alone, and a delta line inside a document with no delta or another delta. So does a line that starts with a BOM, which Claude Code and the TypeScript SDKs drop and the Python SDKs keep: a `data:` line behind one, a line of only one, and one at the stream's start. A line or an event's data past 4 MiB fails. The joined text, decoded again, decodes an escape split across two `partial_json` deltas as the whole text decodes it, cut after each byte, in reads of 1, 3, 17 and all of the stream, and an escape still open at the end as it stands. The reply matcher finds the real key raw, in base64 at every alignment, percent-encoded, and in hex in either case, at every chunk size, and passes a clean stream unchanged. Its canary scanner of the key finds it in base64 wrapped at 64 columns or with a space, hex in mixed case or with spaced bytes, percent-encoding in mixed case, and split by a line break, at every chunk size. |
| `internal/schema` | `TestValidate`, `TestBetas`, `TestPolicyOpens`, `TestPolicyModels`, `TestPolicyBetas`, `TestClientToolSearch`, `TestReplayTurn2`, `TestToolChoice`, `TestServerToolConfig`, `TestReplay`, `TestRecordKeepsCorpus`, `TestReplayPins`, `FuzzValidate`, `FuzzValidateFamilies`, `FuzzDecodeOracle` | Requests shaped as the vendors document them pass: a Claude Code turn, `count_tokens`, context editing, Codex turns, Chat Completions with a `data:` image, a Responses `input_file`. Each refused shape gets its `what`, pointer and, where Claude Code's retry needs it, the vendor's wording: URL images and documents (also in a Codex tool output), file ids, content sources, `mcp_servers`, `container`, `previous_response_id`, `background`, server tools (also inside Codex namespaces), Anthropic-defined client tools, server-tool result blocks, item references, models, `max_tokens`, unknown fields at any depth, repeated keys, a body of 262,145 JSON values (262,144 pass the count), and `n` above 1. A later turn's server-tool blocks pass only when the policy names that tool. `TestReplayTurn2` sends each family's turn 2, on each vendor that has the family, in the shapes of the vendors' SDKs: sub-tools, nulls, a server tool's `caller`, image generation's settings, a batch of computer actions, and OpenAI's server-run `tool_search`. Each passes with that family allowed, and is refused under the default policy and with every other family allowed. A replay with a key the vendor never sends in one is refused. The client's `computer_call_output` passes only with `computer_use` allowed. `TestToolChoice`: a server tool or MCP server in `tool_choice.tools` is refused under the default policy, on Responses and Chat Completions, and passes and is recorded when the policy names it. A URL or file id is refused under `tool_choice.tools[0].parameters`, under a citation's `tools[0].input_schema`, and in a citation or annotation outside the places a later turn sends a server tool's output back, while a client tool's schema at its own positions may still name `url`. `TestServerToolConfig`: with its family allowed, a `code_interpreter` container id or `container.file_ids`, `file_search`'s `vector_store_ids`, a container id in a Codex namespace, in `tool_choice.tools` and in an Anthropic server tool, `container_id`, `file_ids` and `files`, and a JSON schema or tools list in a server tool (`parameters`, `input_schema`, `function`, `tools`: on each endpoint, in a namespace, an `additional_tools` item, a search result and an `mcp_toolset`) are each refused with 403 `field` at their pointer. A new container, `{"type": "auto"}`, passes. Anthropic bodies go out byte for byte. Betas are checked per vendor and per policy. Each policy opening lets through its own shape and nothing next to it: `mcp_servers` opens no OpenAI `mcp` tool, and `mcp` in `server_tools` opens nothing. A policy can replace the model list, with its own `max_tokens` caps. Under the default policy, Codex's client-run `tool_search` passes, and so does a search result of deferred tools, each with `defer_loading`. A server-run one, or a server tool inside a search result, does not. Nor does a `tool_search_call` or `tool_search_output` item with no `execution`, even with `tool_search` allowed. `FuzzDecodeOracle` checks the one-pass JSON decode against the token walk and encoding/json decode it replaced: see [Fuzz tests](#fuzz-tests). The replay corpus: see [The replay corpus](#the-replay-corpus). |
| `internal/session` | `TestStore`, `TestStoreRefuses`, `TestStoreAdd`, `TestStoreRevoke`, `TestStoreTTL`, `TestOwner` | `Owner` names the session that holds a key or canary, live or revoked, with `live` true or false, and none for a prefix, a real key, a minted key, no key, or a value whose tomb is dropped. A session is found by its exact key, never by a decoy or a prefix. A session's scanner names the slot it hit (`key` or `canaries[0]`). Request and connection slots are capped per session, and a released slot is free again. The store refuses a missing or repeated name, a short or repeated key, an invalid canary, a key listed as its own canary, and a zero cap. An added session is found at once, with the store's caps and its policy, and the same add again changes nothing, its expiry included. The same name with another policy, or none, is taken (#16). `Add` refuses a taken name (a config session's too), a value another session holds, a real key, a bad name (in a text that quotes no name or key) and a short key. A revoked key is refused at once, its tomb keeps its key and canary taken, and its name is free. A key is found 1 ns before its TTL runs out and refused at it, before any `Sweep`. `Sweep` ends it once, and returns its values when its tomb's hour is up. Past `MaxTombs`, one `Sweep` drops the oldest tomb only. |

### Fuzz tests

| Fuzz test | Package | It checks |
|---|---|---|
| `FuzzScan` | `internal/canary` | A canary split across two writes is found exactly when one write finds it. Skipping the numbered view where it keeps what the raw view keeps loses nothing that a full numbered pass finds. |
| `FuzzOracle` | `internal/canary` | Each canary is found exactly when the scanner before [#10](https://github.com/dbabi/agent-gateway/issues/10), kept as an oracle in `oracle_test.go`, finds it: alone and in a Set from each canary in turn, in one write, in two, and in writes of 1 to 7 bytes. |
| `FuzzDecodeOracle` | `internal/schema` | `decodeLimited` gives the tree that the token walk and encoding/json decode it replaced give, kept as an oracle in `json_oracle_test.go`, or both refuse the body, and a refusal for a cap is one for the same cap: at the real caps, and at caps of up to 15 levels and 255 values. It has the seeds of `FuzzValidate`, and edge cases of numbers, escapes, literals and caps. |
| `FuzzHelloSNI` | `internal/egress` | A ClientHello that `helloSNI` accepts gives crypto/tls's own server the same name, or crypto/tls refuses it. |
| `FuzzMatcher` | `internal/gateway` | The reply matcher finds the key at any chunk size exactly when the whole stream holds it, and passes a clean stream unchanged. |
| `FuzzUnescapeJSON` | `internal/gateway` | Bytes read as a JSON string's body decode as `encoding/json` decodes them, and bytes that are a JSON document hold each of its strings, keys too, whole in the view: the scans see each string as the client does. The view is never longer than its bytes, so the views stay within the body's caps, and bytes with no backslash are their own view. |
| `FuzzSSEText` | `internal/gateway` | Unless the view fails, the text an SDK reads by its own line rules, with a BOM at a line's start dropped, as Claude Code and the TypeScript SDKs do, and kept, as the Python SDKs do (`sdkText`, which shares none of the view's line code), is a start of the view's text, so the upstream's framing can't hide a key from the joined view. A stream's joined text, and why the view stops, are the same in one read and in reads of 1 to 256 bytes. After the reads, `end` is just past a line's end, and the bytes up to it give the whole text: the bytes past it, which the relay holds back, have given none. |
| `FuzzProxyHead` | `internal/egress` | A connection's first bytes, on a shared listener or on a session's own socket: a head that parses gets an answer, and one that does not gets none. Each refusal is exactly what the proxy writes for a code on its list, with that code's status, so it echoes no byte of the request. A 200 goes only to a CONNECT with a session's key, that session's on its own socket, to a listed entry that is no LLM vendor. No record holds a key, nor does any record the proxy writes, which the audit log would swap for an `audit_redacted` line, and no log line holds one in a form the audit log finds. Its inputs say `{key}`, `{hexkey}` (its hex in DNS labels), `{other}` and `{basic}` where the session keys go, so no corpus file holds one. |
| `FuzzValidate` | `internal/schema` | No body makes `Validate` panic. Nothing the default policy passes holds a refused field or a URL key, and every tools entry, message block and input item in it has a type of the client's own: no server tool, MCP, or search the vendor ran. It finds URL keys and types with walks of its own, which call none of the code they check, so a hole in that code fails it. Its seeds are the replay corpus and the bodies of `TestValidate`, `TestPolicyOpens`, `TestClientToolSearch`, `TestReplayTurn2` and `TestToolChoice`. |
| `FuzzValidateFamilies` | `internal/schema` | With every server-tool family allowed, nothing `Validate` passes holds a field refused whatever its value. It looks for no URL: a server tool's own output, sent back on a later turn, holds the vendor's URLs. It has the seeds of `FuzzValidate`. |

In a normal `go test` run, each fuzz test runs only its seed inputs.
To fuzz one for longer, from the repository root:

```sh
go test -run '^$' -fuzz '^FuzzScan$' -fuzztime 10m ./internal/canary/
```

A crash input lands in that package's `testdata/fuzz/<fuzz test>/`. Commit it with the fix, so it stays a regression test.
Every night, the [`fuzz` workflow](#nightly-fuzzing) fuzzes each of them for 30 minutes.
Each of the three that [#11](https://github.com/dbabi/agent-gateway/issues/11) added, `FuzzUnescapeJSON`, `FuzzSSEText` and `FuzzProxyHead`, caught a mutant of the code it fuzzes, and each fuzzed for 2 minutes on 4 workers with no crash ([results/fuzz/](../../results/fuzz/)).

### What the unit tests do not show

- No unit test runs a CLI or reaches a vendor. The upstream is an in-process test server (Go's `httptest`) or the stand-in.
- The proxy tests answer DNS from a map and dial an echo server, not a resolver or a registry.
- The tests of the box's own addresses use a fake interface list. Only `TestOwnAddrs` reads this machine's, and it checks the list's form, not a refusal.
- No open issue names a gap in the tests. The first audit's four, [#61](https://github.com/dbabi/agent-gateway/issues/61), [#62](https://github.com/dbabi/agent-gateway/issues/62), [#67](https://github.com/dbabi/agent-gateway/issues/67) and [#70](https://github.com/dbabi/agent-gateway/issues/70), are fixed.

## End-to-end run: `scripts/e2e-cli.sh`

This run puts the real, unmodified Claude Code and Codex CLIs through the gateway.
The upstream is the stand-in, [`cmd/fake-upstream`](../../cmd/fake-upstream/main.go): a test server that answers like the vendors and checks the key the gateway injects.
The gateway, the proxy and the stand-in listen only on `127.0.0.1`, plus one Unix socket for the gateway. Every key is fake.

### What it pins

The first settings in [`scripts/e2e-cli.sh`](../../scripts/e2e-cli.sh) pin the CLI versions, and the Codex release file that CI installs:

```sh
CLAUDE_VERSION=2.1.333
CODEX_VERSION=0.172.0
CODEX_SHA256=a2342a8f7f68f088be30620ccfe9cb84162c93a6b56177855961cda3ed6be392
```

- The script stops if `claude --version` or `codex --version` reports another version.
- The replay corpus was recorded with these versions. `TestReplayPins` checks that on every `go test`.
- CI's [`e2e` job](#ci) reads these lines too ([#13](https://github.com/dbabi/agent-gateway/issues/13)). It installs Claude Code with npm, and Codex from its GitHub release: `codex-x86_64-unknown-linux-musl.tar.gz`, which must have the SHA-256 `CODEX_SHA256`. `TestReplayPins` also checks that the job reads its pins here and names no version of its own.
- The Docker agent image pins Claude Code on its own, as `ARG CLAUDE_CODE_VERSION=2.1.333` in [`examples/docker/Dockerfile.agent`](../../examples/docker/Dockerfile.agent). No test ties the two pins together.

### Before you run it

| Need | For |
|---|---|
| `claude` 2.1.333 and `codex` 0.172.0 on `PATH` | the CLIs under test. If one is not on `PATH`, set `CLAUDE=` or `CODEX=` to its path. |
| Go 1.26.11 | building the gateway and the stand-in |
| `jq`, `nc`, `openssl`, and `shasum` or `sha256sum` | the summary, the port checks, the fake keys and the key fingerprints |
| Ports 18120, 18121 and 18129 free on `127.0.0.1` | the gateway, the proxy and the stand-in. `GW_PORT=`, `PROXY_PORT=` and `UP_PORT=` move them, for a host whose other users hold those ports. |

The CLIs run under `env -i`.
If `claude` or `codex` on your `PATH` is a wrapper script that needs your `HOME`, point `CLAUDE=` or `CODEX=` at the binary itself:

```sh
CODEX=/path/to/codex scripts/e2e-cli.sh
```

### One run

| Step | What happens |
|---|---|
| 1. Check | Checks both CLI versions against the pins, and that the three ports are free. |
| 2. Build | Builds `agent-gateway` and `fake-upstream` into a temporary directory. |
| 3. Keys | Makes two random keys in the vendors' formats. The gateway uses them as its real keys, and the stand-in accepts only them. Mints a session key. |
| 4. Start | Starts the stand-in on `127.0.0.1:18129`, with the session key as its `-placeholder`. Starts the gateway on `127.0.0.1:18120` and a Unix socket, with the proxy on `127.0.0.1:18121` and one session. Both vendors point at the stand-in through `unsafe_test_hosts`, so the gateway reaches it through the same pinned dialer it uses for a vendor, over plain HTTP. |
| 5. Run the CLIs | Runs each CLI once, with an empty `HOME` and only the variables it needs, on the prompt `Say hi, then run: echo hi`. Claude Code gets `ANTHROPIC_BASE_URL=http://127.0.0.1:18120/anthropic` and the session key as `ANTHROPIC_API_KEY`. Codex gets a `config.toml` with a model provider at `http://127.0.0.1:18120/openai/v1`, on the Responses API, and the session key in `GW_SESSION_KEY`. That config turns off web search, apps, skill search, analytics and feedback. |
| 6. Tool turn | The stand-in answers each CLI's first turn with a tool call, so each CLI runs `echo hi` and sends another request. Codex offers a client `tool_search`, so the stand-in first asks it for a search: Codex runs it over its own deferred tools, and sends back what it found before it gets the command. Claude Code runs with `--dangerously-skip-permissions`, and Codex with `-s read-only`. The stand-in's only command is `echo hi`. |
| 7. Keep | Copies the logs and outputs to `results/e2e-cli/<UTC time>/`. Fails if any of those files holds one of the three keys. Writes `summary.txt`. |
| 8. Judge | Runs the checks below. |
| 9. Record | With `-record` only, and only once the run has passed: writes the replay corpus from this run. See [The replay corpus](#the-replay-corpus). |

### Pass or fail

| Check | Message when it fails |
|---|---|
| A request reached the stand-in | `no request reached the stand-in` |
| Every request carried a key the stand-in accepts | `a request reached the stand-in without the right key` |
| Each vendor got a request with its own key | `no anthropic request carried the injected key`, or the same for `openai` |
| No request carried the session key: the stand-in saw it in no header, URL or body | `a request carried the session key upstream` |
| No request the stand-in recorded holds the session key | `a recorded request holds the session key` |
| No Anthropic request carried `Authorization`, and no OpenAI request `x-api-key` | `a request carried the other vendor's auth header` |
| Both CLIs exited 0 | `claude exited <status>`, or the same for `codex` |
| Both CLIs printed the stand-in's reply, `agent-gateway fake upstream reply` | `claude did not print the stand-in's reply`, or the same for `codex` |

- The stand-in checks the key on every request and logs its verdict: `ok:<fingerprint>`, `bad` or `none`. The fingerprint is the first 8 hex digits of the key's SHA-256. The stand-in never logs the key. With `-placeholder`, it also logs whether the request carried the session key anywhere, raw: its `placeholder` member. A missing member fails the check too. The session key never reaches the log: where a request put it in a field the log copies, such as the query, the log has `<placeholder>`.
- A passing run ends with `PASS: both CLIs ran through the gateway; every upstream request carried the injected key, none the session key (<run directory>)` and exits 0.
- A failing run prints one line per failed check, then `FAIL: see <run directory>`, and exits 1.
- With `-record`, a failing run is not recorded, so the corpus stays as it was. If the run passes but `TestReplay` fails on the record, the corpus stays as it was too: the script prints `FAIL: the run passed, but its replay corpus was not recorded (see above)` and exits 1. See [Troubleshooting](#troubleshooting).
- A wrong CLI version or a busy port stops the run before it starts, with exit 1 and no run directory.

### Output

The run directory, `results/e2e-cli/<UTC time>/`, holds:

| File | Holds |
|---|---|
| `summary.txt` | The CLI versions and exit statuses, the two key fingerprints, the stand-in's requests counted by vendor, method, path and key verdict, and the gateway's audit records counted by type, decision, `what` and outcome |
| `upstream.jsonl` | The stand-in's log, one line per request: vendor, method, path, query, key verdict, header names, betas, body length and SHA-256, and whether the request carried the session key. No key and no body. |
| `audit.jsonl` | The gateway's audit log |
| `claude.out`, `codex.out` | Each CLI's output |
| `gateway.err` | The gateway's log |

These lines are expected in a passing run:

- The first line of `gateway.err` is `<UTC date and time> WARNING unsafe_test_hosts: upstream.test resolves to loopback with no check; never use this in production`. Every gateway log line starts with the date and time in UTC, such as `2026/11/30 01:46:01`.
- `gateway.err` has `DENY ... status=400 what=beta_header` lines. Claude Code sends betas the gateway does not allow, gets the vendor's 400 for each, and retries without them.
- `claude.out` can start with `Warning: no stdin data received in 3s, proceeding without it.` Claude Code inherits the script's stdin. It prints this warning when that stdin is not a terminal and sends no data or end of file within 3 s, such as an open pipe. Run the script with `< /dev/null` to skip the wait and the warning.

### The replay corpus

The replay corpus, [`internal/schema/testdata/replay/`](../../internal/schema/testdata/replay/), holds the requests the pinned CLIs sent in one e2e run, with their text taken out.
`go test` checks it against the gateway's default policy.
So a schema change that would refuse what the CLIs send fails `scripts/check.sh` and CI.

Each file holds one request:

| Field | Holds |
|---|---|
| `cli` | The CLI and its version, from its `User-Agent`, such as `claude-cli 2.1.332` or `codex_exec 0.172.0` |
| `path`, `query` | The vendor path and query, such as `/v1/messages` and `beta=true` |
| `beta` | The `anthropic-beta` header as it reached the stand-in: the betas left after the gateway refused the rest and Claude Code retried |
| `body` | The body, with every string replaced by `x` except the values the schema reads, such as `type`, `role`, `model`, `effort`, `status` and `execution`. `data:` URLs become `data:x`. No prompt, tool description or system text is kept. |

The stand-in never records the `x-api-key` or `Authorization` header.

`TestReplay` checks, on every `go test`:

- Each file names a gateway endpoint, and its betas and body pass the default policy.
- The corpus holds requests from both CLIs.
- At least one request holds each of `tool_use`, `tool_result`, `thinking`, `tool_search_call`, `tool_search_output`, `function_call` and `function_call_output`. These come from each CLI's requests after its first: Codex's turn after its tool search, and each CLI's turn after its command.

`scripts/e2e-cli.sh -record` writes the corpus again.
Once the run has passed, it calls `go test -run 'TestReplay$' -record <file>` in `internal/schema`, with the stand-in's record of every request.
That writes one file per CLI request as `NN-<cli>.json` into a new directory beside `testdata/replay/`.
Only if those files hold requests of both CLIs, and pass the checks above, do they replace `testdata/replay/`.
Otherwise `TestReplay` fails, and the corpus stays as it was, with `<file> holds requests of map[...], not of both CLIs: testdata/replay is left as it was`, or with the failed checks and then `the new corpus fails the checks above: testdata/replay is left as it was`.
`TestRecordKeepsCorpus` checks each outcome on every `go test`, in a copy of the corpus: a record with no Codex request, an empty one, one with each CLI's first turn only, and the corpus's own requests, which give it back byte for byte.

### Update the CLI pins

`TestReplayPins` reads the two pin lines from `scripts/e2e-cli.sh`.
It fails if any corpus file was recorded with another version.
So a new pin fails `go test` until you record the corpus again:

1. Install the new version of the CLI.
2. Set `CLAUDE_VERSION=` or `CODEX_VERSION=` in `scripts/e2e-cli.sh`. Keep the `NAME=version` form: the test and the CI job find the pins with a regular expression. For a new Codex version, set `CODEX_SHA256=` to the `digest` that `gh release view rust-v<version> -R openai/codex --json assets` gives `codex-x86_64-unknown-linux-musl.tar.gz`, without its `sha256:`.
3. Run `scripts/e2e-cli.sh -record`. It must end with `PASS:`.
4. Run `scripts/check.sh`.
5. Put the pin, the new corpus and the new `results/e2e-cli/<UTC time>/` directory in one pull request.

If the gateway refuses something the new version needs, that CLI fails, and `gateway.err` names the refusal in a `DENY` line.

### What it does not show

- **The real vendors, and TLS to them.** The upstream is the stand-in, over plain HTTP ([#21](https://github.com/dbabi/agent-gateway/issues/21)).
- **The proxy.** The CLIs get no `HTTPS_PROXY`, so no traffic goes through it. The Docker quickstart's probes cover it.
- **Every request shape.** Neither CLI sent `count_tokens` or Chat Completions in the recorded runs, so only unit tests cover those.
- **Linux, in `results/`.** Every run in `results/e2e-cli/` was on macOS. CI's `e2e` job runs the script on Linux amd64, and keeps each run with the CI run, not in `results/`.
- **Codex's own sandbox on Linux.** The `e2e` job installs no `bwrap`, which Codex's read-only sandbox uses on Linux, so there its `echo hi` may fail. Its tool turn still goes through the gateway, which is what the run checks.

## Docker quickstart run: `scripts/docker-quickstart.sh`

This run is the README's [quickstart next to Docker](../../README.md#quickstart-next-to-docker), measured.
Claude Code runs in a container with `--network none`. Its only ways out are the gateway's two Unix sockets, in a shared volume.
The run happens in a Lima VM (a Linux VM on the Mac), so its containers and listeners stay off your Mac.
CI's `docker` job runs it on the runner's own Docker ([#14](https://github.com/dbabi/agent-gateway/issues/14)).

### The Lima VM

[`scripts/vm/lima.yaml`](../../scripts/vm/lima.yaml) defines one VM:

| Setting | Value | What it means for you |
|---|---|---|
| `vmType` | `vz` | Apple's Virtualization framework, so macOS only |
| `images` | Ubuntu 24.04 server cloud image, arm64 | You need an Apple Silicon Mac. |
| `cpus`, `memory`, `disk` | 2, 4 GiB, 16 GiB | |
| `nestedVirtualization` | `true` | The VM gets `/dev/kvm`. Lima supports this only on Apple M3 or later, with macOS 15 or later. The quickstart does not need it, so on an older Mac, delete this line first. |
| `mounts` | the checkout at `/src`, read-only | Its `location` is a fixed path. If your checkout is somewhere else, change `location` first. The script reads the repo there and never writes to it. |
| `ssh.localPort` | `18127` | Lima's SSH port on the Mac |
| `portForwards` | every guest port ignored | No guest port reaches the Mac. |
| `provision` | installs `docker.io` and `jq` with apt, then adds the user to the `docker` group | It exits at once if Docker is already installed. |

### Run it

> **Warning:** The script deletes any containers named `agent-gateway-gw` and `agent-gateway-up`, and the volumes `agent-gateway-sock`, `agent-gateway-audit` and `agent-gateway-conf`, before and after each run.
> The README quickstart uses two of those volume names. Run the script only in the Lima VM, or on a CI runner.

The first start needs internet on the Mac, to download the Ubuntu image, and in the VM, to install Docker with apt.
The run needs internet in the VM too. It pulls `golang:1.26`, `node:22-slim` and `busybox:1.36` from Docker Hub, and the agent image installs Claude Code from npm and `curl` with apt.

From the repository root on the Mac:

```sh
limactl start --name agent-gateway scripts/vm/lima.yaml   # later runs: limactl start agent-gateway
stamp=$(date -u +%Y%m%dT%H%M%SZ)
limactl shell agent-gateway bash /src/scripts/docker-quickstart.sh "/tmp/agent-gateway-quickstart/$stamp"
limactl copy -r "agent-gateway:/tmp/agent-gateway-quickstart/$stamp" results/docker-quickstart/
limactl stop agent-gateway
```

- The script writes the run's files to the directory you pass it, inside the VM. The `limactl copy` line puts the run under `results/docker-quickstart/`.
- It also leaves `/tmp/agent-gateway-src.XXXXXX` in the VM, and never deletes it. That directory holds a copy of the sources, and the run's `gw.json` with its session key. The script's key check reads only the output directory.
- The images it builds, `agent-gateway`, `agent-gateway-fake-upstream` and `agent-gateway-agent`, stay in the VM's Docker, with the images it pulls.
- It runs `docker` through `sudo` only if `docker info` fails without it. In the VM it does: provisioning adds the user to the `docker` group, and that takes effect only at a later login. A CI runner's user is in the group already.

> **Warning:** `limactl delete agent-gateway` deletes the VM and its disk, with any run output still in it. Copy the results out first.

### One run

| Step | What happens |
|---|---|
| 1. Clean up | Deletes the containers and volumes named in the warning above, if they exist. |
| 2. Build | Copies `go.mod`, `cmd/`, `internal/`, `Dockerfile` and `examples/` from the repo the script is in, `/src` in the VM, to a temporary directory. Builds the gateway image `agent-gateway`, the stand-in's image `agent-gateway-fake-upstream` (the Dockerfile's `fake-upstream` target), and the agent image `agent-gateway-agent` with Claude Code 2.1.333, the version `examples/docker/Dockerfile.agent` pins. |
| 3. Config | Makes two random keys in the vendors' formats, and mints a session key. Edits `examples/docker/gw.json` with `jq`: it sets the session key, points both vendors at the stand-in (`http://upstream.test:18129`), maps `upstream.test` and `registry.test` to `127.0.0.1` in `unsafe_test_hosts`, and adds `registry.test:18129` to the proxy allowlist. Runs `agent-gateway check` on the result. |
| 4. Start | Runs the gateway container with the socket, audit and config volumes and the two keys. Runs the stand-in from its own image, as the gateway's user, in the gateway container's network namespace, on `127.0.0.1:18129`. The stand-in logs into the audit volume. |
| 5. Claude Code | Runs `claude -p "Say hi, then run: echo hi"` in an agent container with `--network none`, the socket volume read-only, and `--group-add 10001`, the gateway's group, so it can use the sockets. Inside, `agent-gateway forward` puts the two sockets on the container's loopback, at ports 18120 and 18121. |
| 6. Probes | Runs eight `curl` probes from a second agent container. See the table below. |
| 7. Keep | Copies the audit log and the stand-in's log out of the gateway container, and saves the gateway's log and version. Fails if any file holds one of the three keys. |
| 8. Judge | Passes only if the probes print exactly the expected text, Claude Code exited 0 and printed the stand-in's reply, a `/v1/messages` request reached the stand-in, every request the stand-in saw carried the injected key, and the TLS probe's tunnel left a `connect_end` record with bytes both ways. |

A passing run ends with `PASS: Claude Code in a --network none container reached the stand-in only through the gateway, with the key injected`.
A failing run prints what failed, such as `probes differ from the expected`, then `FAIL: see <OUTDIR>`.

### Probes

| Probe | Expected | Why |
|---|---|---|
| CONNECT to the allowlisted `registry.test:18129`, then TLS that names it | `200 000` | The proxy opens the tunnel (200), and the ClientHello names the host, so it goes on to the stand-in. The stand-in speaks plain HTTP and answers it with a 400, so curl's TLS fails (000). The judge also wants this tunnel's `connect_end` record, with bytes up and down: they went from the forwarder through the proxy's socket and the proxy to the stand-in, and back. The run in `results/` predates this probe. |
| CONNECT to the allowlisted `registry.test:18129`, then a plain-HTTP `GET /v1/models` in the tunnel | `200 403` | The proxy opens the tunnel (200), then refuses the plain HTTP in it (403 `sni_mismatch`): a tunnel must start with a TLS ClientHello for its host. The run in `results/` predates this check and printed `200 401`, the stand-in's answer. |
| CONNECT to `example.com:443` | `403 000` | The proxy refuses the CONNECT (403): the host is not on the allowlist. No request follows (000). |
| CONNECT to `api.anthropic.com:443` | `403 000` | The proxy never forwards to an LLM vendor. |
| CONNECT with no session key | `407 000` | The proxy needs the session key. |
| `curl https://example.com/` with no proxy | `000`, then `curl exit 6` | The container has no network, so the name does not resolve. |
| A Messages request with the session key in its prompt | `403` | The session key is a canary. |
| A Messages request with a URL image | `403` | The default policy refuses URL images. |

### Output

The run directory holds:

| File | Holds |
|---|---|
| `build.txt` | The build time in seconds, and the gateway's and the stand-in's image sizes in bytes |
| `claude.out` | Claude Code's output |
| `timing.txt` | The Claude Code run's time in ms, and its exit status |
| `probes.out` | The probes' output |
| `audit.jsonl` | The gateway's audit log |
| `upstream.jsonl` | The stand-in's log, as in the e2e run |
| `audit-summary.txt` | The audit records counted by type, decision, `what` or `code`, and outcome |
| `gateway.log` | The gateway container's log |
| `version.txt` | The output of `agent-gateway version` |

### What it does not show

- **Codex.** The agent image holds only Claude Code.
- **A real registry or vendor.** The allowlisted registry is the stand-in, reached through `unsafe_test_hosts`, so the probes touch only the VM (decision 18 in [DECISIONS.md](../../DECISIONS.md)).
- **Other machines, in `results/`.** The runs in `results/docker-quickstart/` were in one arm64 VM. CI's `docker` job runs it on amd64 runners, and keeps each run with the CI run, not in `results/`.

## Benchmarks: `scripts/bench.sh`

```sh
scripts/bench.sh
```

It runs `go test -run '^$' -bench . -benchtime 2s -count 5 ./internal/gateway/` and takes about 3 min.
It writes `results/bench/gateway-<UTC time>.txt` with the command, the CPU, the Go version, and the load average before and after.
A busy host slows every number, so the file records the load.

| Benchmark | What it times |
|---|---|
| `BenchmarkRoundTrip/via-gateway` | One small Messages request through the gateway to an in-process stand-in, and back |
| `BenchmarkRoundTrip/direct` | The same request, straight to the stand-in. The difference is what the gateway adds. |
| `BenchmarkRequestChecks/8KiB`, `/1024KiB`, `/16384KiB` and `/source-16384KiB` | The checks on one request body: the schema check and the canary scans, raw and JSON-unescaped once and twice. The body holds escaped backslashes, so it gets the third scan. The first three are prose, which lets the canary views skip most of their work; `/source-16384KiB` is 16 MiB of this repo's Go source, as a JS client encodes it, whose `//`, `:=`, `||`, `0x` and escapes in strings make them do it. MB/s is body bytes per second. |
| `BenchmarkRequestCanary/8KiB`, `/1024KiB`, `/16384KiB` and `/source-16384KiB` | The same bodies' canary scans alone, without the schema check |
| `BenchmarkRequestSchema/8KiB`, `/1024KiB`, `/16384KiB` and `/source-16384KiB` | The same bodies' schema check alone, without the canary scans |
| `BenchmarkReplyChecks/buffered` and `/stream` | About 1 MiB of reply text through the gateway from a stand-in: a buffered reply, scanned raw and JSON-unescaped once and twice, and a stream of text deltas, scanned raw, as the joined view, and as each event goes out. MB/s is reply bytes per second. |

`BenchmarkRequestChecks/16384KiB` is the benchmark that [#10](https://github.com/dbabi/agent-gateway/issues/10) asks to reach 200 MB/s, which leaves 87 ms for the 17.4 MB body.
At load average 14 to 21 it ran at 330 to 366 MB/s, 47.5 to 52.7 ms ([results/bench/gateway-20261201T071858Z.txt](../../results/bench/gateway-20261201T071858Z.txt)): the canary scans take most of it, and the schema check about 6 ms.
Its prose is the body the views skip the most of: in one run at load 16 to 19 it ran at 311 to 352 MB/s, and `/source-16384KiB` at 128 to 146 MB/s, short of 200 MB/s ([results/bench/gateway-20261201T084325Z.txt](../../results/bench/gateway-20261201T084325Z.txt)).
At a load of 50 and more, other agents' builds and VMs slow it to about half that, so compare a run with one made at the same load, or run both sides in turns ([results/canary/speed/bench.txt](../../results/canary/speed/bench.txt)).

## CI

[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs on every push to `main`, every pull request and manual dispatch.
It also runs every Monday at 06:23 UTC, to catch drift in Go and the runner images.
The workflow has read-only access to the repo, and checks it out without saved credentials.
The `unit` and `lint` jobs take the Go version from `go.mod`.

| Job | Runs on | What it does | Required |
|---|---|---|---|
| `unit` | `ubuntu-26.04` (amd64) and `ubuntu-26.04-arm` (arm64), as two legs | `go vet ./...`, then `go test -race -count=1 ./...` | through `test` |
| `test` | `ubuntu-26.04` | Passes only if both `unit` legs passed. | yes |
| `lint` | `ubuntu-26.04` | gofmt, `go vet`, staticcheck v0.8.2, shellcheck on `scripts/*.sh` and `examples/docker/*.sh`, and govulncheck v1.10.0 | yes |
| `e2e` | `ubuntu-26.04`, after `test` | Installs the Claude Code and Codex that `scripts/e2e-cli.sh` pins: Claude Code with npm, and Codex from its GitHub release, checked against `CODEX_SHA256`. Runs the script with stdin from `/dev/null`, then uploads its run directory, once the script has made one, as the artifact `e2e-cli`, whether it passed or not. | no |
| `docker` | `ubuntu-26.04`, after `test` | Builds the gateway image, runs `agent-gateway version` in it, and lists its files: it must hold `agent-gateway` and no `fake-upstream`. Then runs `scripts/docker-quickstart.sh` on the runner's Docker, and uploads its output directory as the artifact `docker-quickstart`, whether it passed or not. | no |

The ruleset on `main` requires a pull request and the `test` and `lint` checks.
It blocks force pushes and deleting the branch.

CI does not run `scripts/bench.sh`.

To run the rest of `lint` locally, after `scripts/check.sh`:

```sh
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
```

Both need internet: they download the tools, and govulncheck also reads Go's vulnerability database.

### Nightly fuzzing

[`.github/workflows/fuzz.yml`](../../.github/workflows/fuzz.yml) runs every night at 02:41 UTC and on manual dispatch ([#11](https://github.com/dbabi/agent-gateway/issues/11)).
Like CI, it has read-only access to the repo.

| Job | What it does |
|---|---|
| `targets` | Lists every fuzz test with `go test -list '^Fuzz' ./...`, so a new one joins with no edit. A package that does not build, or a list with no fuzz test, fails the run. |
| one per fuzz test, named after it | Fuzzes it for 30 minutes, at most 5 jobs at once. It starts from the corpus that the last night saved in GitHub's cache, and saves it again, so the nights add up. A crash fails the job and the run, and uploads the package's `testdata/fuzz/<fuzz test>/` as the artifact `crash-<fuzz test>`. A fuzz test that runs the whole time with no crash passes. |

A pull request that changes the workflow runs it too, with 1 minute per fuzz test and no corpus saved, so the change shows on the pull request.
The workflow's commands, run by hand on a scratch module, exit 1 on a crash and leave the input where the upload looks, and exit 0 at the end of the time with none ([results/fuzz/exit-codes.txt](../../results/fuzz/exit-codes.txt)).

## Where results go

`results/` holds the command and output behind every claim that something works or is fast.

| Path | Written by | Holds |
|---|---|---|
| `results/check-<date>.txt` | you, by saving the output of `scripts/check.sh` | one run of the quality bar |
| `results/e2e-cli/<UTC time>/` | `scripts/e2e-cli.sh` | one e2e run: summary, logs and CLI outputs |
| `internal/schema/testdata/replay/` | `scripts/e2e-cli.sh -record` | the replay corpus |
| `results/docker-quickstart/<UTC time>/` | you, with `limactl copy`, from the directory the script wrote in the VM | one quickstart run: logs, probes and timing |
| `results/bench/gateway-<UTC time>.txt` | `scripts/bench.sh` | one benchmark run, with the CPU, Go version and load |
| `results/fuzz/` | you, by saving the output of the runs | the new fuzz tests' mutants and runs, and the fuzz workflow's exit codes ([#11](https://github.com/dbabi/agent-gateway/issues/11)); in `review/`, the fixes from the review of #11, and the real Claude Code through the gateway with a BOM in a stream (`bom-e2e.sh`) |
| `results/ci/e2e/` | you, by saving the output of the checks | `TestReplayPins` before and after its check of the `e2e` job, and the script's fingerprint without `shasum` ([#13](https://github.com/dbabi/agent-gateway/issues/13)) |
| `results/ci/docker-quickstart/` | you, by saving the output of the checks | the quickstart script's copy from `/src` off the VM, and its new lines in a fake repo with a fake `docker` ([#14](https://github.com/dbabi/agent-gateway/issues/14)) |
| `results/ci/key-scrub/` | `e2e.sh` with stub CLIs, and `docker.sh` with a fake `docker` | the e2e and quickstart scripts' key check, before and after the review of #13 and #14 |
| a CI run | GitHub Actions | the job logs, and as artifacts: the e2e run's directory (`e2e-cli`), the quickstart's output directory (`docker-quickstart`) and a fuzz crash's input (`crash-<fuzz test>`) |

- Never put a key, a session key or a canary value in a committed log, audit record, error message or test fixture ([AGENTS.md](../../AGENTS.md)). The e2e and quickstart scripts fail if a file they keep holds one of their run's keys. Each deletes every such file first, and the quickstart script checks its files again however it ends, so CI never uploads one.
- Never attach an audit log from a run with real keys to a pull request. The planned run with real keys keeps only a summary, with no keys, in `results/real-vendors/` ([#21](https://github.com/dbabi/agent-gateway/issues/21)).
- Each issue names, in its "Evidence path" field, where its proof will go.

## Results at the time of writing

Each row names the commit that added its evidence.
A later commit can change a result, so run the test again before you rely on it.

| Test | Result | Evidence | Added in |
|---|---|---|---|
| `scripts/check.sh` | Passed: gofmt, go vet, `go test -race` in all 9 packages, and shellcheck. | [`results/check-20261130.txt`](../../results/check-20261130.txt) | `e74a200` |
| e2e, first run | Claude Code exited 0. Codex exited 1: the gateway refused its `tool_search` tool as a server tool, with 403 `server_tool` at `/tools/8/type`, on each of its 6 tries. The gateway now admits Codex's client-run `tool_search` shape, and no other (decision 14 in [DECISIONS.md](../../DECISIONS.md)). | [`results/e2e-cli/20261130T014252Z-codex-tool_search-refused/`](../../results/e2e-cli/20261130T014252Z-codex-tool_search-refused/) | `cf8b0dc` |
| e2e | Passed. Both CLIs exited 0. 4 requests reached the stand-in, 2 Messages and 2 Responses, each with its vendor's injected key. Claude Code got 4 `beta_header` refusals and retried without those betas. | [`results/e2e-cli/20261130T014605Z/`](../../results/e2e-cli/20261130T014605Z/) | `cf8b0dc` |
| e2e, after `CLAUDE=` and `CODEX=` were added | Passed, with the same counts. | [`results/e2e-cli/20261130T020643Z/`](../../results/e2e-cli/20261130T020643Z/) | `996aff6` |
| e2e, the stand-in's search turn, before `defer_loading` | Claude Code exited 0. Codex ran the stand-in's tool search, and the gateway refused the turn that sent the result back, with 400 `field` at `/input/5/tools/0/tools/0/defer_loading`. Codex exited 1. A Responses tool may now say `defer_loading` (decision 47 in [DECISIONS.md](../../DECISIONS.md)). | [`results/e2e-cli/20261201T002529Z-codex-defer_loading-refused/`](../../results/e2e-cli/20261201T002529Z-codex-defer_loading-refused/) | the fix for [#63](https://github.com/dbabi/agent-gateway/issues/63) |
| e2e, with the search turn, recorded | Passed. Both CLIs exited 0. 5 requests reached the stand-in, 2 Messages and 3 Responses, each with its vendor's injected key. Claude Code got 4 `beta_header` refusals and retried without those betas. | [`results/e2e-cli/20261201T002643Z/`](../../results/e2e-cli/20261201T002643Z/) | the fix for [#63](https://github.com/dbabi/agent-gateway/issues/63) |
| Replay corpus | 5 requests: 2 from Claude Code 2.1.333 to `/v1/messages?beta=true`, and 3 from Codex 0.172.0 to `/v1/responses`, its turn after the tool search among them. | [`internal/schema/testdata/replay/`](../../internal/schema/testdata/replay/) | the fix for [#63](https://github.com/dbabi/agent-gateway/issues/63) |
| Docker quickstart, in the Lima VM with Ubuntu 24.04 and Docker 29.1.3 | Passed. The Claude Code turn took 727 ms and exited 0. All 7 probes gave the expected answer. The gateway image was 5,359,616 bytes, `fake-upstream` included. Since [#69](https://github.com/dbabi/agent-gateway/issues/69) the stand-in has an image of its own, which no run has built yet. | [`results/docker-quickstart/20261130T015147Z/`](../../results/docker-quickstart/20261130T015147Z/) | `962c77c` |
| Benchmarks, Apple M5 Pro, go1.26.11, load average 36 to 63 | A small request: 211 to 302 µs through the gateway, and 104 to 172 µs direct. Request checks: 22.6 to 25.8 MB/s, which is 0.35 to 0.38 ms for 8 KiB, 43 to 45 ms for 1 MiB, and 0.67 to 0.72 s for 16 MiB. The host also ran other VMs, so treat these numbers as upper bounds. | [`results/bench/gateway-20261130T015607Z.txt`](../../results/bench/gateway-20261130T015607Z.txt) | `e74a200` |
| The proxy's SNI check: `TestSNIMismatchRefused` before and after the fix, `FuzzHelloSNI` for 90 s, and the quickstart's first probe on loopback | Before: through a tunnel to `pub.example`, the edge was asked for `api.openai.com` and for no name, and the audit log held only allow records. After: the edge was asked only for `Pub.Example`, and the 6 refusals each have an `sni_mismatch` record. The fuzz run tried 2.1 million inputs and found no ClientHello that `helloSNI` accepts and crypto/tls reads as another name. The probe printed `200 403`. | [`results/egress/sni/`](../../results/egress/sni/) | the fix for [#36](https://github.com/dbabi/agent-gateway/issues/36) |
| The second ClientHello after a HelloRetryRequest: `TestSNIHelloRetry` before and after the fix, and OpenSSL 3.6.4's `s_server` behind the proxy (`hrr-openssl.sh`) | Before: the second ClientHello, for another name, reached the edge, and the audit log held no `sni_mismatch`. `s_server` read `evil.example` from it, switched its context and sent the `CN = evil.example` certificate. After: 403 `sni_mismatch` right after the HelloRetryRequest, and `s_server` read only `pub.example`. | [`results/egress/sni/`](../../results/egress/sni/) | the fix for [#36](https://github.com/dbabi/agent-gateway/issues/36) |
| The proxy's idle timeout: `TestProxyOneWayStream` before and after the fix, and with the write side's deadline never set again | Before: with a 300 ms idle timeout, a download that trickles 30 bytes over 1.5 s was cut at 301 ms with 10 of its 35 bytes, and an upload was cut the same way at 358 ms. After: both ran to their end, in about 1.54 s. The mutant cut both again. | [`results/egress/idle-one-way/`](../../results/egress/idle-one-way/) | the fix for [#47](https://github.com/dbabi/agent-gateway/issues/47) |
| An accept error on the proxy: `TestServeRetriesEMFILE` and `TestListenerStops` before and after the fix, and `emfile.sh`, which runs the binary with a limit of 24 open files and 30 silent proxy connections, and asks the gateway's own socket before, while and after they are open | Before: `Serve` ended at the first EMFILE, and the tunnel got no answer. Once the proxy's listener stopped, `serve` stopped the gateway too and returned nil. The binary ran out of descriptors on the proxy's socket, then exited by itself with status 0 and removed both sockets. After: the proxy retried every 5 ms, doubling to 1 s, then answered 407 once the connections closed. The gateway's own socket answered 404 before the connections and after them, and nothing while they were open: the limit is the process's, so the gateway's accept failed with EMFILE too (`net/http` logged it and retried), and that request's connection closed with no reply. The binary exited 0 only on SIGTERM. Once a listener stopped, `serve` went on serving the gateway, and then returned the error. With the pause taken out, the test fails: the tunnel was served 2 ms in. | [`results/egress/accept-emfile/`](../../results/egress/accept-emfile/) | the fix for [#48](https://github.com/dbabi/agent-gateway/issues/48) |
| Silent connections with no key against the proxy's slots: `TestUnauthDoesNotStarve` before and after the fix, and with a tunnel left among the connections that wait for their head | Before, with `max_conns` 8: of 16 connections that sent nothing, 8 held every slot and 8 got 503, and a session's CONNECT got 503 `too_many_conns`. After: the session's CONNECT got 200, and 8 more silent connections left its tunnel open. The mutant closed that tunnel. | [`results/egress/proxy-starve/`](../../results/egress/proxy-starve/) | the fix for [#49](https://github.com/dbabi/agent-gateway/issues/49) |
| CONNECTs with no key, with `require_session: false`, against the sessions' slots: `TestKeylessOwnPool` before and after the fix | Before, with `max_conns` 8: 8 CONNECT heads with no key or a wrong one got 200, held every slot while the proxy waited for their ClientHello, and a session's CONNECT got 503 `too_many_conns`. After: a ninth CONNECT with no key got 503, and the session's got 200 and its tunnel. | [`results/egress/proxy-starve/`](../../results/egress/proxy-starve/) | the fix for [#49](https://github.com/dbabi/agent-gateway/issues/49) |
| The wait for a CONNECT head: `TestHeadWait` before and after the fix, and with `headTimeout` set back to 30 s | Before, with `max_conns` 2: a connection that sent nothing was closed 55 ms in, after 4 others had sent their heads, while only one more waited. After: it was closed at its head timeout, 5 s in. With 30 s, it was still open 10 s in, and the test failed. | [`results/egress/proxy-starve/`](../../results/egress/proxy-starve/) | the fix for [#49](https://github.com/dbabi/agent-gateway/issues/49) |
| IPv6 forms of private addresses: `TestCheckAddrIPv6Reserved` before and after the fix | Before: `::169.254.169.254`, `::127.0.0.1`, `::ffff:0:127.0.0.1`, `100:0:0:1::1`, `1::1` and `e000::1` each passed as public, and no config could name a network's own NAT64 prefix. After: each is refused as `not_global6`, and under a prefix in `proxy.nat64_prefixes` an address that carries `169.254.169.254` is refused as `nat64_private`, at every prefix length. | [`results/egress/ipv6-check/`](../../results/egress/ipv6-check/) | the fix for [#50](https://github.com/dbabi/agent-gateway/issues/50) |
| The admin socket: `TestAddedSession` before and after the fix, #15's tests with `-race`, 6 mutants, the forbidden-value benchmark, and a `serve` on macOS | Before: a session added after `Handler` got 503 `body_slots` after 5 s, every request. After: 200 in 2 ms, and the body-slot tests pass 20 times with `-race`. Each mutant fails the test meant to catch it: no `Forbid` at add (`TestAdmin`), a `Find` that ignores the TTL (`TestStoreTTL`), an `Add` that takes a tomb's value (`TestStoreRevoke`), a `Forbid` with no count (`TestUnforbid`), no peer check (`TestAdminPeer`) and the shares made in `Handler` (`TestAddedSession`). Each forbidden value costs a record about 3.5 µs. On macOS the admin socket refuses every peer. `TestPeerUID` runs on Linux only, in CI. | [`results/session/admin-socket/`](../../results/session/admin-socket/), [`results/audit/forbid-count/bench.txt`](../../results/audit/forbid-count/bench.txt) | the fix for [#15](https://github.com/dbabi/agent-gateway/issues/15) |
| One pass over the bytes for every canary and view: `scripts/bench.sh` on origin/main `6e5aaa8` and after it, and `turns.sh`, which runs both sides in turns, on an Apple M5 Pro with go1.26.11 at load average 47 to 69 | The request checks of the 16 MiB body: 8.4 to 11.9 MB/s before and 28.7 to 49.8 after. In turns, they ran 3.7 to 4.4 times as fast, and their canary scans 4 to 10 times. That is short of the 200 MB/s that #10 asks for: the schema check alone took 177 to 258 ms, and the canary scans 141 to 226 ms, of the 87 ms it leaves. | [`results/bench/gateway-20261201T031103Z.txt`](../../results/bench/gateway-20261201T031103Z.txt), [`results/bench/gateway-20261201T031244Z.txt`](../../results/bench/gateway-20261201T031244Z.txt), [`results/canary/one-pass/bench.txt`](../../results/canary/one-pass/bench.txt) | the change for [#10](https://github.com/dbabi/agent-gateway/issues/10) |
| `FuzzOracle`, the one-pass scanner against the scanner it replaced, both with a byte more in the hex view's tail, for 3 minutes on every core | 3.26 million inputs, and each canary was found exactly when the old scanner found it. Before that byte, the 4 seeds for a hex form cut at a `0x` failed on a Set that gave every canary the longest canary's tail. | [`results/canary/one-pass/`](../../results/canary/one-pass/) | the change for [#10](https://github.com/dbabi/agent-gateway/issues/10) |
| A canary's hex with a `0x` before its last digit, cut between the `0` and the `x`: `TestScanStream`, `TestScanLarge` and `TestRequestCanary` on origin/main `6e5aaa8`, on `2750beb` and after the fix, and `TestScanReset` on a mutant whose `Reset` keeps the dump view's place | Before, on both: missed at that cut and when a 64 KiB piece of one write ended there, and a request body with the session key's hex so, its `0` at offset 65535, got 200 from the vendor. After: found, and that request got 403 and never reached the vendor. The mutant failed `TestScanReset`. | [`results/canary/one-pass/hex-tail.txt`](../../results/canary/one-pass/hex-tail.txt) | the review of [#10](https://github.com/dbabi/agent-gateway/issues/10) |
| Request checks at 200 MB/s: `scripts/bench.sh` on `a263dd2` and after the change, `turns.sh` with both sides in turns, a CPU profile of each side, and a Scanner over 4 MiB of each of 9 kinds of worst-case text, on an Apple M5 Pro with go1.26.11 | The request checks of the 16 MiB body: 62.5 to 74.9 MB/s before, at load average 10 to 19, and 330.0 to 366.1 MB/s after, at load 14 to 21, or 137.4 to 311.3 while the load fell from 54 to 20. In turns, at load 14 to 33, they ran 3.2 to 6.1 times as fast, the schema check 19 to 28 times and the canary scans 1.9 to 2.5 times. Before, the profile put half the time in the schema check's two passes through encoding/json. The worst-case text scanned 0.93 to 6.1 times as fast, the one below 1 within the noise. That 16 MiB body is prose, which lets the canary views skip most of their work: on 16 MiB of Go source, in one run at load 16 to 19, the checks ran at 127.9 to 145.8 MB/s, short of 200, where the prose ran at 310.9 to 352.2. | [`results/bench/gateway-20261201T060339Z.txt`](../../results/bench/gateway-20261201T060339Z.txt), [`results/bench/gateway-20261201T071555Z.txt`](../../results/bench/gateway-20261201T071555Z.txt), [`results/bench/gateway-20261201T071858Z.txt`](../../results/bench/gateway-20261201T071858Z.txt), [`results/bench/gateway-20261201T084325Z.txt`](../../results/bench/gateway-20261201T084325Z.txt), [`results/canary/speed/`](../../results/canary/speed/) | the second pass of [#10](https://github.com/dbabi/agent-gateway/issues/10) |
| `FuzzOracle` on the Set with a loop per view, and `FuzzDecodeOracle`, the one-pass JSON decode against the token walk and encoding/json decode it replaced, each for 3 minutes on every core | `FuzzOracle`: 2.4 million inputs, and each canary was found exactly when the old scanner found it. `FuzzDecodeOracle`: its first run found that the decoder counted an array element at a `}`, where the walk's `More` counts none, so a body that is not JSON, at the value cap, got the cap's refusal instead of the one for bad JSON; two seeds pin it. After the fix, 38 million inputs, each with the same tree or the same refusal. | [`results/canary/speed/fuzz.txt`](../../results/canary/speed/fuzz.txt), [`results/schema/one-pass/fuzz.txt`](../../results/schema/one-pass/fuzz.txt) | the second pass of [#10](https://github.com/dbabi/agent-gateway/issues/10) |
| The hex view's skip for a JSON-unescaped form: `TestRequestCanaryHexEscapes` against 5 mutants of the rule, and the decoder's two `}` seeds against the count it fixed | Each mutant fails its test: with `\u`, `\b`, `\f`, or `\x` and `\X` taken for escapes that keep the hex digits, or with a `ResetHex` that outlives `Reset`, a body that hides the session key's hex behind that escape reached the vendor (or, for `\x`, got the schema's 400 where the canary's 403 is due). The count at a `}` failed both seeds. | [`results/canary/speed/mutants.txt`](../../results/canary/speed/mutants.txt) | the second pass of [#10](https://github.com/dbabi/agent-gateway/issues/10) |
| CI on `main` | `unit` (amd64 and arm64), `test`, `lint` and `docker` passed. | [run 46349256876](https://github.com/dbabi/agent-gateway/actions/runs/46349256876) | `77e9137` |
| Real vendors | Not run ([#21](https://github.com/dbabi/agent-gateway/issues/21)) | | |
| The new fuzz tests, `FuzzUnescapeJSON`, `FuzzSSEText` and `FuzzProxyHead`: 7 mutants of the code they fuzz, then 2 minutes each on 4 workers, on an Apple M5 Pro | Each mutant was caught, at the fuzz test's seeds. In their 2 minutes they ran 1.6 million, 5.1 million and 4.0 million inputs, with no crash. | [`results/fuzz/`](../../results/fuzz/) | the fix for [#11](https://github.com/dbabi/agent-gateway/issues/11) |
| The fuzz workflow's commands, on a scratch module | A fuzz test that crashes exited 1 and left its input where the upload step looks; one that does not exited 0 after its 10 s. | [`results/fuzz/exit-codes.txt`](../../results/fuzz/exit-codes.txt) | the fix for [#11](https://github.com/dbabi/agent-gateway/issues/11) |
| The nightly fuzz run | Not run yet ([#11](https://github.com/dbabi/agent-gateway/issues/11)) | | |
| `TestReplayPins` with its check that CI's `e2e` job reads its pins from `scripts/e2e-cli.sh`, before and after the job, and the script's fingerprint on a `PATH` with no `shasum` | Before, `ci.yml` read no pin from the script, and the test failed; after, it passed. With no `shasum`, the old fingerprint stopped the script with exit 127 and no `FAIL` line; the new one gave the fingerprint `shasum` gives. | [`results/ci/e2e/before-after.txt`](../../results/ci/e2e/before-after.txt) | the fix for [#13](https://github.com/dbabi/agent-gateway/issues/13) |
| The `e2e` job in CI | Not run yet ([#13](https://github.com/dbabi/agent-gateway/issues/13)) | | |
| The quickstart script's copy of the sources as it was, on a host with no `/src`, and its new lines in a fake repo with a fake `docker` | Before: the copy failed, as the script's first step after its cleanup would on a runner. After: the lines found the repo from the script's path, copied its five paths, and went through `sudo` only when `docker info` failed. | [`results/ci/docker-quickstart/before-after.txt`](../../results/ci/docker-quickstart/before-after.txt) | the fix for [#14](https://github.com/dbabi/agent-gateway/issues/14) |
| The quickstart in CI's `docker` job | Not run yet ([#14](https://github.com/dbabi/agent-gateway/issues/14)) | | |
| The review of #11: the new tests and seeds on the code of `8ddaaf8` and after the fixes, 7 mutants, each fixed fuzz test for 2 minutes on 4 workers, and the real Claude Code 2.1.333 through the gateway (`bom-e2e.sh`) | Before: a stream that split the injected key across two text deltas, the second's `data:` line behind a BOM, passed whole with no alert, and Claude Code's output held the key. A CONNECT to the session key's hex got its deny record swapped for `audit_redacted`, and `FuzzProxyHead` passed the review's mutant, which writes the key into a record and a log line. After: the gateway cut that stream twice (`event_lines`), and Claude Code's output did not hold the key; the deny record is written whole, without the entry; each mutant fails a test; 4.3 million and 3.6 million inputs, with no crash. | [`results/fuzz/review/`](../../results/fuzz/review/) | the review of [#11](https://github.com/dbabi/agent-gateway/issues/11) |
| The e2e script's key check, with stub CLIs that print the session key (`e2e.sh`) | Before: it deleted the first run file that held a key and stopped, so `codex.out` kept the key. After: both files that held it are deleted, each with its `FAIL` line. | [`results/ci/key-scrub/e2e.txt`](../../results/ci/key-scrub/e2e.txt) | the review of [#13](https://github.com/dbabi/agent-gateway/issues/13) |
| The quickstart script's key check, with a fake `docker` (`docker.sh`) | Before: it deleted the first run file that held a key and stopped, so `gateway.log` kept the key, and a `docker cp` that failed after Claude Code's output was written skipped the check, so `claude.out` kept it. After: every such file is deleted, each with its `FAIL` line, the check runs again at the script's exit, and a clean run still passes, with exit 0. | [`results/ci/key-scrub/docker.txt`](../../results/ci/key-scrub/docker.txt) | the review of [#14](https://github.com/dbabi/agent-gateway/issues/14) |

## Troubleshooting

- **`scripts/e2e-cli.sh` exits 1 and prints nothing.** `claude` or `codex` is not on `PATH`. Install it, or set `CLAUDE=` or `CODEX=` to its path.
- **`FAIL: claude is <version>, the corpus pins 2.1.332: ...`**, or the same for `codex`. Install the pinned version, or move the pin: see [Update the CLI pins](#update-the-cli-pins).
- **`FAIL: port 18120 is in use`**, or 18121 or 18129. Another process listens there, such as a gateway you started. Find it with `lsof -nP -iTCP:18120 -sTCP:LISTEN`.
- **`FAIL: <file> held a key value; it is deleted`.** A file the run kept held one of its keys, and the script deleted it, with a line for each such file. Delete that run's directory under `results/`, and do not commit it.
- **`scripts/e2e-cli.sh -record` ends with `FAIL: the run passed, but its replay corpus was not recorded (see above)`.** `TestReplay` failed on the record, the corpus did not change, and the `go test` lines above say why. If they say `not of both CLIs`, the record lacked one CLI's requests, or its user agent no longer starts with `claude-cli/`, `codex_cli_rs/` or `codex_exec/` (`reUA` in [`internal/schema/replay_test.go`](../../internal/schema/replay_test.go)). If they report `the corpus has no request with a tool_use block or item`, or names `tool_result`, `thinking`, `tool_search_call`, `tool_search_output`, `function_call` or `function_call_output`, a CLI took no tool turn. The first three types are Claude Code's, the last four Codex's. The stand-in found no tool it knows: it calls Claude Code's `Bash`, and Codex's `exec`, `exec_command`, `shell_command` or `shell`, after a search if Codex offers a client `tool_search`. If only the two search types are missing, Codex offered no client `tool_search`. If a new CLI version renamed its tool, add the new name to `toolTurn` in [`cmd/fake-upstream/main.go`](../../cmd/fake-upstream/main.go), and record again.
- **`... was recorded with ..., but scripts/e2e-cli.sh pins ...`** from `TestReplayPins`. A pin changed and the corpus did not. Record it again.
- **`gofmt: <files>`** from `scripts/check.sh`. Run `gofmt -w` on those files.
- **`probes differ from the expected`** from the quickstart. Compare `probes.out` with the [probe table](#probes).

## See also

- [Getting Started](Getting-Started.md): build, configure and run the gateway.
- [Configuration](Configuration.md): every config field, including `unsafe_test_hosts`.
- [How It Works](How-It-Works.md): the request path and the checks these tests cover.
- [Security Model](Security-Model.md): what the checks stop, and their known limits.
- [Contributing](Contributing.md): how a change goes from an issue to a merged pull request.
- [Roadmap](Roadmap.md): the planned test work, such as the CI jobs and fuzzing.
