# Roadmap

agent-gateway is early alpha (v0). It has been tested only with fake keys and stand-in upstreams. Do not use it to protect anything that matters yet.

Milestone 1, v0, is built. Claude Code and Codex run through the gateway against a stand-in upstream, and the Docker quickstart ran in a Lima VM. The first code audit then found 44 problems in v0. Milestone 2 fixes them, and it is next. Milestones 3 to 6 are planned. Status is as of 2026-11-29. Issues marked **Fixed.** were fixed after that.

## Milestones

agent-gateway is built in six milestones, in this order. Each one has a gate: the checks that must pass before it is done.

| Milestone | What it adds | Status |
|---|---|---|
| [1. v0: gateway, proxy and the two CLIs](https://github.com/dbabi/agent-gateway/milestone/1) | The gateway, the proxy, the config file and the binary. Claude Code and Codex through them, and the Docker quickstart. | **Done**, with fake keys and stand-in upstreams. The mascot ([#9](https://github.com/dbabi/agent-gateway/issues/9)) is still open. |
| [2. Fixes from the first audit](https://github.com/dbabi/agent-gateway/milestone/2) | A fix and a regression test for each problem the first code audit found | **Next** |
| [3. Fast checks, fuzzing and CI e2e](https://github.com/dbabi/agent-gateway/milestone/3) | A faster canary scanner, nightly fuzzing, and the end-to-end runs in CI | Planned |
| [4. Sessions and policy](https://github.com/dbabi/agent-gateway/milestone/4) | Short-lived session keys, a policy per session, and config reload | Planned |
| [5. Metrics and operations](https://github.com/dbabi/agent-gateway/milestone/5) | Prometheus metrics, audit log rotation, and a hash chain over the audit log | Planned |
| [6. Real vendors and first release](https://github.com/dbabi/agent-gateway/milestone/6) | A run with real keys, signed release binaries and an image, a threat model, and the wiki | Planned |

## 1. v0: gateway, proxy and the two CLIs

Status: **done**. [Milestone 1 on GitHub](https://github.com/dbabi/agent-gateway/milestone/1)

> Gate: Claude Code and Codex run through the gateway against a fake upstream that checks the injected key, and their request shapes are recorded; tests cover every schema refusal, cap and canary case; the README quickstart runs next to Docker.

What it built:

| Part | What it does | Issue |
|---|---|---|
| Core packages | The canary scanner, the closed schemas, sessions, the audit log, and the proxy with its address checks, adapted from agentbox | [#1](https://github.com/dbabi/agent-gateway/issues/1) |
| Gateway | Adds the real key to each request, checks the request against the closed schemas, blocks canaries in requests and replies, and checks replies for the real key | [#3](https://github.com/dbabi/agent-gateway/issues/3) |
| Config and binary | One JSON config file that refuses unknown fields. The `agent-gateway` command: `serve`, `check`, `mint`, `forward` and `version`. | [#4](https://github.com/dbabi/agent-gateway/issues/4) |
| End-to-end run | `scripts/e2e-cli.sh` runs Claude Code and Codex through the gateway against a stand-in upstream. With `-record`, it also rewrites the replay corpus from the run's request shapes. | [#5](https://github.com/dbabi/agent-gateway/issues/5) |
| Docker quickstart | An agent container with `--network none` reaches out only through the gateway's sockets. | [#6](https://github.com/dbabi/agent-gateway/issues/6) |
| Docs and scripts | README.md with prior art and measured results, DECISIONS.md, STATUS.md, `scripts/check.sh` and `scripts/bench.sh` | [#7](https://github.com/dbabi/agent-gateway/issues/7), [#2](https://github.com/dbabi/agent-gateway/issues/2) |
| CI | On every push to `main` and every pull request: `go vet` and `go test -race` on Linux amd64 and arm64, lint (gofmt, staticcheck, shellcheck, govulncheck), and a Docker build | [#8](https://github.com/dbabi/agent-gateway/issues/8) |

How the gate was checked:

| Gate part | What ran | Evidence |
|---|---|---|
| Both CLIs through the gateway | Claude Code and Codex, unmodified, each ran a turn with a tool call. The stand-in upstream found the real key on every request. | [results/e2e-cli/](../../results/e2e-cli/) |
| Request shapes recorded | The replay corpus. Every `go test` checks it against the default policy. | [internal/schema/testdata/replay/](../../internal/schema/testdata/replay/) |
| Tests for every schema refusal, cap and canary case | `scripts/check.sh`: gofmt, go vet, `go test -race` and shellcheck. The audit later found three paths that no test ran. Each has a test now ([#68](https://github.com/dbabi/agent-gateway/issues/68), [results/gateway/cap-coverage/](../../results/gateway/cap-coverage/)). | [results/check-20261130.txt](../../results/check-20261130.txt) |
| The README quickstart next to Docker | In a Lima VM, Claude Code in a `--network none` container reached the stand-in upstream only through the gateway's sockets. | [results/docker-quickstart/](../../results/docker-quickstart/) |

Every run used fake keys and stand-in upstreams. [Testing](Testing.md) explains each run. A run with real keys is [#21](https://github.com/dbabi/agent-gateway/issues/21), in milestone 6. The first code audit later found holes in these checks. Milestone 2 fixes them.

Still open: [#9](https://github.com/dbabi/agent-gateway/issues/9), Yett the mascot, with its icons, poses, banner and style guide.

## 2. Fixes from the first audit

Status: **next**. [Milestone 2 on GitHub](https://github.com/dbabi/agent-gateway/milestone/2)

> Gate: every finding of the first audit is fixed, each with a regression test that fails before the fix; no session key, canary or real key reaches stderr or the audit log under the leak tests; the proxy checks the TLS SNI against the CONNECT host; no single client can stall other sessions or fill the disk.

The first code audit found 44 problems in v0: 12 high priority, 18 medium and 14 low. Until they are fixed, expect these limits:

- Any client that can reach the gateway's listener can stall other sessions, even with no session key. It can hold the gateway's connections, 30 seconds at a time, with request headers it never finishes.

### High priority

| Issue | Part | Problem |
|---|---|---|
| [#28](https://github.com/dbabi/agent-gateway/issues/28) | Gateway | **Fixed.** Refusals that need no valid session key, such as the 404 for an unknown endpoint and the 401 for a missing or wrong key, each wrote an audit record, with no limit. Now such a refusal closes its connection, and past 10 a second it is only counted, in one record a second. |
| [#29](https://github.com/dbabi/agent-gateway/issues/29) | Gateway | **Fixed.** One session's slow request bodies could hold every body slot and stall all other sessions. Now a session holds at most half the slots, and a wait for one ends in a retryable 503 `body_slots`. |
| [#30](https://github.com/dbabi/agent-gateway/issues/30) | Gateway | **Fixed.** A refusal logged JSON key names that the agent chose, so a canary used as a key name reached stderr, and its record became `audit_redacted`. Now the canary scan comes before the schema refusals, and a refusal leaves out any part that holds a secret. |
| [#31](https://github.com/dbabi/agent-gateway/issues/31) | Gateway | **Fixed.** When a read ended mid-line, the stream check could pass on part of an SSE line, so the first half of a real key split across two events reached the agent. Now a stream passes only whole lines, and a last line with no newline is checked before it goes out. |
| [#32](https://github.com/dbabi/agent-gateway/issues/32) | Gateway | **Fixed.** Non-streamed replies were checked with one level of JSON escapes decoded. OpenAI tool-call arguments need two, so a secret escaped inside them was missed. Now replies and requests are decoded a second time while an escape is left, and every form is checked. |
| [#33](https://github.com/dbabi/agent-gateway/issues/33) | Gateway | **Fixed.** The reply check read only the first `Content-Encoding` value, but forwarded all of them, so a gzipped reply could pass unchecked. Now a reply with more than one `Content-Encoding` or `Content-Type` value is refused. |
| [#34](https://github.com/dbabi/agent-gateway/issues/34) | Gateway | **Fixed.** Chat Completions `delta.refusal` text was not in the joined stream view, so a secret split across refusal deltas was missed. Now it is joined like `content`, and so are tool-call names and the deprecated `function_call`. |
| [#35](https://github.com/dbabi/agent-gateway/issues/35) | Schemas | **Fixed.** Allowing `mcp_servers` also opened OpenAI's hosted `mcp` tool, with its config, including `server_url`, unchecked. Now `mcp_servers` opens MCP for Anthropic only, and `server_tools` can't name `mcp`. |
| [#36](https://github.com/dbabi/agent-gateway/issues/36) | Proxy | **Fixed.** The proxy did not check the TLS SNI, so a tunnel to an allowlisted CDN host could reach any other name on that CDN. Now a tunnel must open with a TLS ClientHello that names the CONNECT host, and so must a second ClientHello after a HelloRetryRequest. |
| [#37](https://github.com/dbabi/agent-gateway/issues/37) | Binary | **Fixed.** A client that sent its headers but held back the body kept its connection forever. Now a refusal before the body is read closes the connection at once, and the server has a read timeout. |
| [#38](https://github.com/dbabi/agent-gateway/issues/38) | Audit log | **Fixed.** A session key or canary split across the parts of the JSON path that a refusal logs reached the audit log and stderr. Now the audit log's check, and the one before the `DENY` line, find it split. |
| [#39](https://github.com/dbabi/agent-gateway/issues/39) | Canary scanner | **Fixed.** A canary split by `cat -n` line numbers, or shown through `xxd` or `hexdump -C`, was not caught. Two views now drop line numbers and read a hex dump's text column. |

### Medium priority

| Issue | Part | Problem |
|---|---|---|
| [#40](https://github.com/dbabi/agent-gateway/issues/40) | Gateway | **Fixed.** A panic while a body was read or checked never gave back its body slot. A session that had lost its share of the slots got 503 `body_slots` for every later request, and once every slot was lost, so did every session. Now the slots go back on a panic too, and the handler refuses a server that would panic in every request it reached: one with no policy, sessions, audit log or transport, or with an upstream that has no base URL. |
| [#41](https://github.com/dbabi/agent-gateway/issues/41) | Gateway | **Fixed.** When the upstream broke mid-stream, the agent saw a clean end, so it could take a cut-off reply as complete. Now the agent's stream breaks too, as it would straight from the vendor, and an agent that leaves mid-stream is logged as `client_gone`. |
| [#42](https://github.com/dbabi/agent-gateway/issues/42) | Gateway | **Fixed.** The joined stream view trusted the upstream's SSE framing. Four framings that a broken or hostile upstream could send let a split secret through. Now the request, not the reply's type, picks the stream checks, lines end at CR, LF or CRLF, an event's `data:` lines are joined, a line or event too long to read cuts the stream, and so does an event whose `data:` lines read as one text joined and another one by one. The view reads each field as a JavaScript client does, and the text a start event opens a block with. |
| [#43](https://github.com/dbabi/agent-gateway/issues/43) | Gateway | **Fixed.** The stream check decoded JSON escapes a second time, even in plain text. A backslash just before a decoy that starts with n, t, r, b or f hid it. Now the joined text is checked as the client reads it too, not only decoded again. |
| [#44](https://github.com/dbabi/agent-gateway/issues/44) | Schemas | **Fixed.** Allowing `tool_search` refused Codex's own `tool_search_call`, and other server tools, once allowed, failed on their second turn. Now the client's own items and blocks are checked as such first, and the blocks and items each family sends back on a later turn have a closed schema of their own, in the shapes of the vendors' SDKs. That includes OpenAI's server-run `tool_search`. |
| [#45](https://github.com/dbabi/agent-gateway/issues/45) | Schemas | **Fixed.** `tool_choice.tools` was not checked, so a server tool or MCP entry passed there under the default policy, and the URL scan skipped some keys by name, not by position. Now `tool_choice.tools` is checked as a tools list, and the URL scan skips a client tool's schema and a server tool's own output only where they sit. |
| [#46](https://github.com/dbabi/agent-gateway/issues/46) | Schemas | **Fixed.** The config of an allowed server tool was not checked, so container ids and `file_ids` passed. Now a `container` there must be a new one, `{"type": "auto"}`, and a container id, `file_ids`, `vector_store_ids`, a JSON schema or a tools list in it is refused. No policy field lists vector stores, so `file_search` can search none yet. |
| [#47](https://github.com/dbabi/agent-gateway/issues/47) | Proxy | **Fixed.** The idle timeout ran per direction, so it cut a long one-way download or upload, 5 minutes in by default. Now a tunnel is idle only when no byte moves either way. |
| [#48](https://github.com/dbabi/agent-gateway/issues/48) | Proxy | **Fixed.** An accept error such as EMFILE (too many open files) stopped the whole gateway, with exit code 0. Now an accept error is retried after a pause that doubles from 5 ms to 1 s. A listener that still stops takes no other with it, and the process then exits non-zero. |
| [#49](https://github.com/dbabi/agent-gateway/issues/49) | Proxy | **Fixed.** Connections that never sent a session key could fill the proxy's connection cap for 30 s at a time and starve every session. Now a connection takes a slot only once its key checks out. Until then it has 5 s to send its CONNECT, and a new connection closes the one that has waited longest, past `caps.max_conns` of them. With `require_session: false`, connections with no key have slots of their own. |
| [#50](https://github.com/dbabi/agent-gateway/issues/50) | Proxy | **Fixed.** The address check passed some IPv6 forms of private IPv4 addresses: `::/96`, `::ffff:0:0:0/96`, and NAT64 prefixes other than `64:ff9b::/96`. Now an IPv6 address is public only in `2000::/3` and outside the listed ranges, or under NAT64 with a public IPv4 address in it, and `proxy.nat64_prefixes` names a network's own NAT64 prefixes. |
| [#51](https://github.com/dbabi/agent-gateway/issues/51) | Config | **Fixed.** A very large cap value overflowed and turned off the reply cap and the body timeout, and `check` still said the config was ok. Now each cap has a most (1 GiB for bytes, a day for seconds), and `check` refuses a value past it. |
| [#52](https://github.com/dbabi/agent-gateway/issues/52) | Binary | **Fixed.** A second `serve` with the same config, or a failed bind, removed the running instance's Unix socket. Now `bind` dials a socket file first and replaces it only if the dial is refused, and `serve` binds every listener before it serves any. |
| [#53](https://github.com/dbabi/agent-gateway/issues/53) | Binary | **Fixed.** Shutdown took longer than its 10 s budget when the connection cap was full: 2 minutes with idle keep-alive connections. Now closing a listener ends its wait for a free slot, and shutdown closes every listener first and drains every server at once, so it closes idle connections at once and gives requests in flight 10 s. |
| [#54](https://github.com/dbabi/agent-gateway/issues/54) | Tests | **Fixed.** `TestSessionRequests` raced the release of its slots and failed at random (429 instead of 200), most often on one CPU. Now it waits until its requests hold their slots, and retries its last request until the slots are back. |
| [#55](https://github.com/dbabi/agent-gateway/issues/55) | Gateway | **Fixed.** The real-key check on replies had no hex view, so a hex-encoded real key in a reply body was not caught. Now it finds the key's hex in either case, and every form the canary scan reads, such as wrapped base64 or spaced hex, in headers, buffered replies and streams. |
| [#56](https://github.com/dbabi/agent-gateway/issues/56) | Gateway | **Fixed.** A JSON-escaped real key in a stream event that is not a delta, such as `error` or `message_start`, reached the agent. Now every event that goes out is checked with its JSON escapes decoded, once and twice, as a buffered reply is. |
| [#57](https://github.com/dbabi/agent-gateway/issues/57) | Scripts | **Fixed.** `scripts/e2e-cli.sh -record` rewrote the replay corpus before it knew whether the run passed. Now only a passing run is recorded, and the new corpus replaces the old one only when it holds requests of both CLIs and passes `TestReplay`'s checks. |

### Low priority

| Issue | Part | Problem |
|---|---|---|
| [#58](https://github.com/dbabi/agent-gateway/issues/58) | Gateway | **Fixed.** The body slot was freed before the canary scans, so the cap on body slots did not cover the costliest check. Now a request holds its body slot until its canary scan is done. |
| [#59](https://github.com/dbabi/agent-gateway/issues/59) | Gateway | **Fixed.** Both vendors' beta headers went to either vendor, and only the target vendor's header was checked. Now each vendor gets only its own beta header, and every POST goes up as `application/json`, not with the client's `Content-Type`. A canary sent in that header gets 403 `canary`. |
| [#60](https://github.com/dbabi/agent-gateway/issues/60) | Gateway | **Fixed.** A body read error that was not a cap got 200 OK, with no body and no audit record. Now it gets 400 `field` and a deny record, and a request whose agent leaves before the vendor answers ends with an `llm_end` record, `client_gone`, and no reply, even to a client that only half-closed. An upstream error that quotes the key, as Go's HTTP client quotes a malformed status line, header line or chunked trailer, no longer reaches stderr. |
| [#61](https://github.com/dbabi/agent-gateway/issues/61) | Tests | **Fixed.** The reply tests skipped OpenAI replies, reads that end mid-line, upstream breaks and canaries in headers. Now a table in `TestReplyChecks` sends both vendors' replies through the reply path, buffered and streamed, with those cases among them, and every line of `relay` runs in a test. The table checks the agent's headers too, and since its review the reply check reads header names, and a key split across headers, and refuses a buffered reply that is not UTF-8. |
| [#62](https://github.com/dbabi/agent-gateway/issues/62) | Tests | **Fixed.** `FuzzValidate` checked a rule that its own policy broke, and it never fuzzed the default policy. Now it fuzzes the default policy, and checks, with walks of its own, that what passes holds no URL key and nothing of a server tool or MCP. A second target allows every family and checks only the fields refused whatever their value. Both start from the replay corpus and the bodies of `TestValidate`, `TestPolicyOpens`, `TestClientToolSearch`, `TestReplayTurn2` and `TestToolChoice`. |
| [#63](https://github.com/dbabi/agent-gateway/issues/63) | Schemas | **Fixed.** `tool_search_call` and `tool_search_output` items passed without `execution`, and no recorded Codex turn pinned their shape. Now an item with no `execution` is refused, whatever the policy, so under the default policy only Codex's own `"execution": "client"` passes. The stand-in answers Codex with a client search first, so the replay corpus holds both items as Codex sends them, and `TestReplay` requires them. Codex sends the tools a search found with `defer_loading`, which a Responses tool may now say. |
| [#64](https://github.com/dbabi/agent-gateway/issues/64) | Proxy | **Fixed.** DNS lookups used the unrooted name, so a search domain from `resolv.conf` could answer for an allowlisted host or a vendor. Now the name is looked up with a final dot, so the resolver tries it alone. |
| [#65](https://github.com/dbabi/agent-gateway/issues/65) | Config | **Fixed.** The same listener path or address could appear twice. `check` passed it, and `serve` then failed. Now a listener named twice, in one list or across both, is refused, also as another spelling of the same path or an IPv4-mapped form of the same address. |
| [#66](https://github.com/dbabi/agent-gateway/issues/66) | Config | **Fixed.** `check` accepted configs that cannot serve: a socket mode with no owner write, an IP literal in `base_url`, a socket path that is too long, or an empty model list. Now `check` refuses each, with its reason. |
| [#67](https://github.com/dbabi/agent-gateway/issues/67) | Tests | **Fixed.** `TestCaps` skipped its read-timeout check whenever the client got a transport error. Now that error fails the test, and a stream that lasts twice the body timeout must arrive whole, so a deadline that also bounded the gateway's writes fails both. |
| [#68](https://github.com/dbabi/agent-gateway/issues/68) | Docs | **Fixed.** STATUS.md said every cap was tested, but no test ran the value-count cap, filled the body slots, or ran the proxy's refusal when the audit log is down. Now a test runs each: a body of 262,145 JSON values gets `400 field`, a second body waits for the one body slot until the first is read, and a CONNECT whose audit record fails gets `503 audit_unavailable` and no tunnel. |
| [#69](https://github.com/dbabi/agent-gateway/issues/69) | Docker image | **Fixed.** The gateway image also shipped `fake-upstream`, so it was not the one static binary that README.md describes, and its 5.4 MB was the size of both. Now the image holds the gateway alone, the stand-in has a build target of its own (`--target fake-upstream`), and CI checks the image's files. README.md gives the binary's size on disk. |
| [#70](https://github.com/dbabi/agent-gateway/issues/70) | Tests | **Fixed.** The "no sessions" case in `TestParseRefuses` was refused for an unknown field, so it never tested the sessions check. Now it empties the sessions list and nothing else, and every case checks that its error is its own check's. |
| [#71](https://github.com/dbabi/agent-gateway/issues/71) | Scripts | **Fixed.** `scripts/e2e-cli.sh` did not check the README.md claim that no upstream request carried the session key. Now the stand-in flags each request that carried it in a header, the URL or the body, and never logs it, and the script fails on a flagged request, on the key in a recorded request, or on a vendor's request with the other vendor's auth header. |

## 3. Fast checks, fuzzing and CI e2e

Status: planned. [Milestone 3 on GitHub](https://github.com/dbabi/agent-gateway/milestone/3)

> Gate: request checks run at 200 MB/s or more on a 16 MiB body with every canary view; a nightly fuzz job covers Validate, the scanners, the SSE view and the proxy head with no crash; the e2e-cli suite and the Docker quickstart run in CI with pinned CLIs.

| Issue | What it adds |
|---|---|
| [#10](https://github.com/dbabi/agent-gateway/issues/10) | **Fixed.** `BenchmarkRequestChecks/16384KiB`, the issue's benchmark, at 200 MB/s or more. The canaries share every view, the JSON body is decoded in one pass, each view reads the body in a loop of its own, and the hex view skips a JSON-unescaped form whose hex digits it read already. The request checks of its 16 MiB body, prose that gets all three scans, run at 330 to 366 MB/s at load average 14 to 21, 4.4 to 5.9 times as fast as before ([results/bench/gateway-20261201T071858Z.txt](../../results/bench/gateway-20261201T071858Z.txt), [results/canary/speed/](../../results/canary/speed/)). That prose lets the canary views skip most of their work. 16 MiB of Go source, whose `//`, `:=`, `||`, `0x` and escapes in strings make them do it, is checked at 128 to 146 MB/s, short of 200 MB/s, where the prose ran at 311 to 352 in the same run ([results/bench/gateway-20261201T084325Z.txt](../../results/bench/gateway-20261201T084325Z.txt)). |
| [#11](https://github.com/dbabi/agent-gateway/issues/11) | **Fixed.** The fuzz tests ran only their seed inputs, and the SSE view, JSON unescaping and the proxy's request head had none. Now `FuzzSSEText`, `FuzzUnescapeJSON` and `FuzzProxyHead` fuzz those, and a nightly workflow, `fuzz.yml`, fuzzes every fuzz test for 30 minutes from the last night's corpus. A crash fails the run and uploads the input; a fuzz test that runs the whole time with no crash passes ([results/fuzz/](../../results/fuzz/)). |
| [#12](https://github.com/dbabi/agent-gateway/issues/12) | **Fixed.** The joined stream view decoded the text of each read alone, so a JSON escape split across two `partial_json` deltas that came in two reads, such as `\u002d` for a key's `-` or a `\n` inside a canary, let the key or the canary through to the agent. Now the view keeps an escape still open at a read's end for the next read, and holds the stream's events meanwhile. Its review found that a Chat call's `name`, repeated beside each arguments delta, split the arguments in the view; a name now counts only in a delta with no arguments text. |
| [#13](https://github.com/dbabi/agent-gateway/issues/13) | **Fixed.** `scripts/e2e-cli.sh` ran only by hand, on macOS. Now CI's `e2e` job installs the Claude Code and Codex it pins, from npm and from Codex's GitHub release, checked against a pinned SHA-256, runs it on Linux, and uploads the run directory. `TestReplayPins` fails if the job names a version of its own, so the job, the script and the replay corpus share one pin. The script falls back to `sha256sum` where there is no `shasum`. |
| [#14](https://github.com/dbabi/agent-gateway/issues/14) | **Fixed.** `scripts/docker-quickstart.sh` ran only in a Lima VM, from the repo at `/src` and with `docker` through `sudo`. Now it finds the repo from its own path, and uses `sudo` only when `docker info` fails without it, and CI's `docker` job runs it on `ubuntu-26.04` and uploads its output directory. |

## 4. Sessions and policy

Status: planned. [Milestone 4 on GitHub](https://github.com/dbabi/agent-gateway/milestone/4)

> Gate: a session added over the admin socket works until its TTL and is refused after it and after a revoke; a per-session policy opens a server tool for one session only; a config reload keeps live streams.

| Issue | What it adds |
|---|---|
| [#15](https://github.com/dbabi/agent-gateway/issues/15) | **Fixed.** Sessions added at run time. A private admin Unix socket (Linux, callers by uid) offers `session.add` (name, the caller's key, canaries, an optional TTL), `session.revoke` and `session.list`, so a new session needs no config edit and no restart ([results/session/admin-socket/](../../results/session/admin-socket/)). |
| [#82](https://github.com/dbabi/agent-gateway/issues/82) | **Fixed.** Each session added over the admin socket gets its own `gw.sock` and `proxy.sock`, which take only its key, one request per connection, from the uids in `relay_uids`. Another session's key gets `403 wrong_session` and an alert, so a key saved in a template works from no other clone, and a revoke closes both sockets and their connections before its ack ([results/session/session-sockets/](../../results/session/session-sockets/)). |
| [#97](https://github.com/dbabi/agent-gateway/issues/97) | **Fixed.** A session's sockets bound the records they write: their refusals' 10 at once and then 1 a second, and their alerts, `wrong_session` and canary refusals, as many again, apart, with one `suppressed` record a second that counts the rest. 10 s of flood on one session's sockets wrote 52 records, where the base wrote 191,642 deny records and alerts ([results/session/deny-bounds/](../../results/session/deny-bounds/)). |
| [#16](https://github.com/dbabi/agent-gateway/issues/16) | **Fixed.** A policy per session, so one agent can use `web_search` while another cannot. `policies` in the config names more policies, and a session in the config file, or one the admin socket adds, may name one of them; every other session gets `policy`. A named policy is whole, and it picks the betas too ([results/session/policy/](../../results/session/policy/)). |
| [#17](https://github.com/dbabi/agent-gateway/issues/17) | **Fixed.** `SIGHUP` reloads the sessions, the policy each names, the default policy, caps and proxy allowlist, for what starts after it, while live streams and tunnels run on under the caps they started with. The sessions added over the admin socket stay. A config that fails a check, or that changes what only a restart applies, such as a listener or `policies`, is refused whole, and the old one stays ([results/config/reload/](../../results/config/reload/)). |

## 5. Metrics and operations

Status: planned. [Milestone 5 on GitHub](https://github.com/dbabi/agent-gateway/milestone/5)

> Gate: Prometheus metrics on a Unix socket cover requests, denials by what, upstream latency and open tunnels; the audit log reopens on SIGHUP with no lost line; a hash chain shows an edited or truncated audit log.

| Issue | What it adds |
|---|---|
| [#18](https://github.com/dbabi/agent-gateway/issues/18) | **Fixed.** Prometheus metrics on `metrics_listen`, a Unix socket or loopback, off by default: requests, refusals by reason (`what`), upstream status and latency, reply bytes, open tunnels, waits for a body slot, and each live session's requests, refusals and tunnels by its name. No label holds a key, a canary or a request value: a test puts the session key, a decoy and a marker in each part of a request, and every label must stay in its closed set ([results/metrics/](../../results/metrics/)). |
| [#19](https://github.com/dbabi/agent-gateway/issues/19) | **Fixed.** `SIGHUP` reopens the audit log, so logrotate can rotate it with no lost line: 8 writers wrote through 20 moves and reopens, with the log's own rotation on and off, and every record was in exactly one file, whole. A reopen that can't open the file fails every record until it can ([results/audit/reopen/](../../results/audit/reopen/)). |
| [#20](https://github.com/dbabi/agent-gateway/issues/20) | **Fixed.** Each audit record carries a `seq` and the hash of the record before it, across the log's own rotation, a reopen and a restart, so an edit, a deletion or a truncation shows. `agent-gateway audit verify` reports the first break, by file and line ([results/audit/chain/](../../results/audit/chain/)). Anyone who can write the files can still rewrite them whole with new hashes: keep the last seq and hash that `verify` prints somewhere else. |
| [#98](https://github.com/dbabi/agent-gateway/issues/98) | **Fixed.** The proxy's refusals with no session had no rate bound: each 407 wrote a record, so a flood with no key turned the log over. Now they are under the model API's quota on refusals before a session, 10 at once and then 10 a second, with one `suppressed` record a second that counts the rest: 10,000 CONNECTs with no key wrote 27 records, where they wrote 10,000 ([results/egress/refusal-quota/](../../results/egress/refusal-quota/)). |
| [#85](https://github.com/dbabi/agent-gateway/issues/85) | **Fixed.** The audit log only grew, so a full disk refused every allowed request with 503 `audit_unavailable`. Now the log rotates under `audit_max_bytes` and `audit_keep`, and its files hold at most (`audit_keep` + 1) × `audit_max_bytes`. A rotation that fails refuses the request, as a full disk does. |

## 6. Real vendors and first release

Status: planned. [Milestone 6 on GitHub](https://github.com/dbabi/agent-gateway/milestone/6)

> Gate: the owner's run with real keys passes for both CLIs with 0 rejections; signed release binaries for linux and darwin on arm64 and amd64, and a container image; a threat model; the wiki.

| Issue | What it adds |
|---|---|
| [#21](https://github.com/dbabi/agent-gateway/issues/21) | The repo owner's run of both CLIs with real Anthropic and OpenAI keys. Only the owner can do it (see below). |
| [#22](https://github.com/dbabi/agent-gateway/issues/22) | Release binaries for Linux and macOS on arm64 and amd64, a `SHA256SUMS` file signed with minisign, and a container image on ghcr.io. Today there is no release: you build from source. |
| [#23](https://github.com/dbabi/agent-gateway/issues/23) | **Fixed.** A [threat model](../THREAT-MODEL.md): the assets, the attackers and their goals, the trust boundaries, each check with the test that proves it, the checks no test proves yet, and the known limits, with their open issues. SECURITY.md, README.md and the [Security Model](Security-Model.md) link it. `TestThreatModel` fails if it names a test that does not exist or links a file that is not there ([results/docs/threat-model/](../../results/docs/threat-model/)). |
| [#24](https://github.com/dbabi/agent-gateway/issues/24) | This wiki: the pages in `docs/wiki`, and a workflow that copies them to the GitHub wiki. |
| [#26](https://github.com/dbabi/agent-gateway/issues/26) | The repo's social preview image. Only the owner can do it (see below). |
| [#27](https://github.com/dbabi/agent-gateway/issues/27) | Keep the name agent-gateway, or rename it before the first release. Only the owner can decide (see below). |

## Steps only the repo owner can take

These issues carry the `needs-human` label. They need real keys, the GitHub web UI, or a decision that is the owner's to make.

| Issue | What the owner does | Status |
|---|---|---|
| [#21](https://github.com/dbabi/agent-gateway/issues/21) | Runs Claude Code and Codex through the gateway with real Anthropic and OpenAI test keys that have a low spend limit, then revokes the keys. It passes when both CLIs finish a tool turn, the only refusals are for betas, and no key is in the audit log. The summary, with no keys, goes under `results/real-vendors/`. | Open |
| [#27](https://github.com/dbabi/agent-gateway/issues/27) | Keeps the name agent-gateway, or picks a new one before the first release tag. agentgateway.dev is an existing gateway project with a near-identical name. | Open |
| [#26](https://github.com/dbabi/agent-gateway/issues/26) | Uploads `mascot/social-preview.png` as the repo's social preview, under Settings, General. GitHub has no API for it. | Open |
| [#25](https://github.com/dbabi/agent-gateway/issues/25) | Started the GitHub wiki, so the wiki workflow can push to it. GitHub makes a wiki's git repo only after someone saves a first page in the web UI. | Done |

## Help with an issue

1. Pick an open issue on this page. Milestone 2 is next. Each issue lists what done looks like and the command that checks it.
2. Follow [Contributing](Contributing.md): a branch named `issue-<n>-<slug>`, a passing `scripts/check.sh`, and a pull request with `Closes #<n>`.
3. Report a security problem privately, as [SECURITY.md](../../SECURITY.md) says. Do not put the details in a public issue.

## Words used on this page

[Home](README.md#words-used-in-this-wiki) explains session key, real key, canary, closed schema, policy, stand-in upstream and refusal.

| Word | Meaning |
|---|---|
| SSE, delta | Server-sent events, the format of a streamed reply. A delta is one event's piece of the reply. |
| joined stream view | The deltas of a stream joined into one text, as the client sees it. The gateway scans it for a secret split across events. |
| body slot | The gateway reads and checks only a few request bodies at once: `caps.max_bodies`, 6 by default. Each body in progress holds a slot. |
| SNI | The host name that a TLS client sends in its first message. A CDN uses it to pick the site. |

## See also

- [Security Model](Security-Model.md): what each check stops, and the known limits.
- [Testing](Testing.md): each run behind the gates, and where its output is kept.
- [STATUS.md](../../STATUS.md): what works, with its evidence.
- [DECISIONS.md](../../DECISIONS.md): each design decision and why.
