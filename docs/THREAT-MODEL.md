# agent-gateway threat model

What agent-gateway protects, who attacks it and what they want, where it trusts and where it checks, the test that
proves each check, and what it does not stop. Every claim here was checked against the code on `main` at 66ba12b
(2026-12-01), and each one that main's merges after it changed, at e14cccd. [Security Model](wiki/Security-Model.md)
has each check in full, [How It Works](wiki/How-It-Works.md) the code behind it, and [DECISIONS.md](../DECISIONS.md)
the reasons. Update this page and the Security Model together. `TestThreatModel`
([threatmodel_test.go](threatmodel_test.go)) fails if this page links a file that is not there, or names a test that no
package declares, that two packages declare, or that [Testing](wiki/Testing.md) does not name.

agent-gateway is v0. It has run only on loopback, with fake keys and stand-in upstreams, never against the real vendors
([#21]). Do not use it to protect anything that matters yet ([SECURITY.md](../SECURITY.md)).

To run a test this page names, from the repo root: `go test -race -count=1 -run '^TestRefusals$' ./...`.

## What it protects

1. **The real keys.** A vendor key spends on its account, and reaches that account's state at the vendor: files,
   batches, stored responses, containers and vector stores.
2. **What leaves the box.** A model request leaves only after every check passes, and only for its vendor. A tunnel
   opens only to an allowlisted `host:port`, at a public address that is not the box's own, and carries only TLS that
   names that host.
3. **The session keys and canaries.** A session key is the agent's only credential, and it works only on this
   gateway. It is also a canary, and so is each decoy in a session's `canaries`: one that turns up in that session's
   requests or replies is a sign of an attempt to move a credential. Another session's values are not looked for there
   ([By design](#by-design)).
4. **The audit log.** One JSON line per decision, written before the request or tunnel it allows, with no secret
   value in it.
5. **Service for every session.** No session, and no client without a key, may stall the others or fill the disk.

## Who attacks

| Attacker | Way in | Goals |
|---|---|---|
| The agent, steered by a prompt injection. This is the most likely attacker. Every tool and package the agent runs counts as the agent. | The model API and the proxy, with its session key | G1 to G6, G9 |
| A broken or hostile upstream: a vendor, or a `base_url` that is not one | Its replies | G1, G7 |
| Another process or user on the box, with no session key | A loopback port, which any local process can reach, or a Unix socket its uid or group may open | G6, G9 |
| A guest that holds another session's key or canary, such as one saved in a microVM template | Its own session's sockets | G8, and G2 with the other session's values, which no check looks for ([By design](#by-design)) |
| Someone on the network | DNS answers, and the path to the vendors and the registries | G1, G4 |

## Attacker goals

- **G1. Get a real key to the agent**: read it on the box, or have a reply carry it back.
- **G2. Send a canary out**: the session key or a decoy, in a request to the vendor.
- **G3. Make the vendor act for the agent**: fetch a URL, reach an MCP server, run a server tool, or use state that
  another request or the org left at the vendor.
- **G4. Reach what the proxy must not**: the box, its LAN, the cloud metadata address, an LLM vendor, a host off the
  allowlist, or another site behind an allowlisted CDN.
- **G5. Use the real key on another vendor API**, such as files, batches or the admin endpoints.
- **G6. Deny service** to the other sessions: take their request slots, body slots, connections or tunnels, or fill
  the disk.
- **G7. Make the agent act on a reply that is not the vendor's**: a forged refusal, or a stream cut off in the middle of
  a tool call, taken for a whole one.
- **G8. Act as another session**, with a key or canary copied from it.
- **G9. Take over the gateway**: use the model API or the proxy without a session key, add sessions, or get a secret
  into the audit log, stderr or the metrics.

## Trust boundaries

| Boundary | What crosses it | Trusted | Control |
|---|---|---|---|
| Operator to gateway | The config file, and the real keys from `key_env` or `key_file` | Yes: whoever can write the config, the key files or the gateway's environment | Unknown fields are refused, and there is no field for a key. A session key or canary that is a real key is refused. `agent-gateway check` runs every config check without serving. A `SIGHUP` reloads the file under the same checks ([#17]): a file that fails one, or that changes what only a restart applies, such as a listener, an upstream, the audit log or `policies`, is refused whole, and the config before it stays. |
| Agent to gateway | Model requests, with the session key | No | A Unix socket (mode `0600` by default) or loopback. The session key. Caps, closed schemas and the canary scan, then an `allow` record, before anything goes upstream. |
| Gateway to vendors | The checked request, and the real key in its auth header | Yes, with the key and the request. Not with the reply. | HTTPS only. Pinned dialing to checked public addresses. The reply is asked for uncompressed. |
| Vendors to agent | Replies, buffered or streamed | No | Checks for the real key and the canaries in the headers and the body, caps on size, and a stream that breaks for the agent when it breaks upstream. |
| Agent to registries, through the proxy | `CONNECT` tunnels, with the session key | No | The allowlist, public answers only, pinned dialing, a `connect` record, and a ClientHello that names the host. The registry is the agent's to trust: its TLS client checks the certificate, and the proxy reads only each ClientHello and the server's answer to it. |
| The host | The gateway's memory, environment and files | Yes: the kernel, root, the gateway's uid, file modes, the resolver for answers that pass the address checks, and the CA roots | None. The gateway does no sandboxing. The Docker quickstart runs the gateway as uid 10001 and the agent as uid 10002 with `--network none`. |
| Other local processes | Connections to a loopback port, or to a Unix socket their uid or group may open | No | The session key on every model request and `CONNECT`, though not on a metrics scrape. Socket modes that are never open to others. Caps per listener and per session. A bound on the records of refusals made before a session is known. |
| The admin socket | `session.add`, `session.revoke` and `session.list`, one JSON line each way | A peer whose uid is in `admin_uids`, which may add any session. No other peer. | Linux only. Mode `0600`, whatever `socket_mode` says. The peer's `SO_PEERCRED` uid must be in `admin_uids`, which has no default, and any other peer gets no reply. An added key and its canaries get the config's checks, and a reply names a value only by its index. |
| Relay to a session's own sockets | One session's requests and `CONNECT`s, on its `gw.sock` and `proxy.sock`, one request per connection | The relay's uid, in `relay_uids`, to bring that session's traffic only | Linux only. A `0700` dir and `0600` sockets. The peer's uid must be in `relay_uids`. Only that session's key, while it is live. Quotas on the records of its refusals and alerts. |
| Gateway to a metrics scraper | Counts on `GET /metrics`, on `metrics_listen` ([#18]) | Yes, with the counts and the live sessions' names: there is no authentication, so whoever reaches the listener reads them | Off by default. A Unix socket at `socket_mode`, or loopback, with its own connection cap. A label holds a word of a closed set, a status code or a session's name, never a key, a canary or a value a request chose, and a session whose name holds a value the audit log forbids is left out. |
| Gateway to its audit log and stderr | One record per decision, and log lines | The file system that holds them | A file created `0600` if it is missing, and opened for append: one already there keeps its mode. A line that holds a secret is redacted. No `allow` record, no request or tunnel. |

## Mitigations, and the test that proves each

Each test is named by its Go function, and may have many cases: [Testing](wiki/Testing.md) says what each checks.
A gateway test that runs requests through `newEnv`
([internal/gateway/gateway_test.go](../internal/gateway/gateway_test.go)) also fails if its audit log or stderr holds a
key or canary.

### G1: get a real key to the agent

| Mitigation | Tests |
|---|---|
| The agent never holds a real key. The gateway reads each one at start, from `key_env` or `key_file`. A session key or canary that is a real key is refused, in the config and on the admin socket, and a real key sent as a session key gets `401 session`. | `TestParseRefuses`, `TestStoreAdd`, `TestRefusals`, `TestSessionSocket` |
| The key goes only in its own vendor's auth header: `x-api-key` for Anthropic, `Authorization: Bearer` for OpenAI. The agent's own auth headers and cookies never go upstream, nor does any header off a short list. An upstream is HTTPS, unless its host is in `unsafe_test_hosts`. | `TestForward`, `TestCrossVendorBetaDropped`, `TestServe`, `TestParseRefuses` |
| A `401` or `403` from the upstream becomes the gateway's own `502 upstream`, with no upstream byte. | `TestUpstreamAuth`, `TestReplyChecks` |
| A reply that carries the real key is refused (`502 upstream`), or its stream is cut, with an alert. The key is found raw, in base64, percent-encoded, in hex, and in every form the canary scan reads. The checks read the headers, names and values, also split across two; a buffered body as sent and with its JSON escapes decoded once and twice; and a stream raw, as the text its deltas join into, that text decoded again as a tool decodes it once joined, so an escape split across two deltas is decoded too ([#12]), and as each event's JSON decodes. While that text ends in the start of the key, or in an escape still open, events are held back. | `TestReplyChecks`, `TestMatcher`, `FuzzMatcher`, `TestStreamHeldThenReleased`, `TestSSEText`, `TestUnescapeJSON` |
| A reply that the agent could read otherwise than the checks do is refused: compressed, with two encodings or two types, with a charset other than UTF-8, or a buffered body that holds a NUL byte or is not UTF-8. | `TestReplyChecks` |
| No real key reaches the audit log or stderr. The log refuses a line that holds one, and a log line about an upstream error that quotes one leaves out its text. | `TestForbid`, `TestUpstreamErrorNotLogged` |

### G2: send a canary out

| Mitigation | Tests |
|---|---|
| The forwarded headers and the body are scanned for each of the session's canaries before any beta or schema check, and a hit is `403 canary`, with nothing sent upstream. The scan reads the body as sent and with its JSON escapes decoded once and twice. It finds a canary raw, split by bytes outside `A-Z a-z 0-9 _ -`, split across numbered lines (`cat -n`, `nl`, `grep -n`), in the text column of an `xxd` or `hexdump -C` dump, in base64 and in hex. A canary used as a JSON key name is a canary refusal too. | `TestRequestCanary`, `TestRequestCanaryDump`, `TestPtrNoCanaryLeak` |
| The scanner finds each form across any split between writes and across its 64 KiB pieces, and finds what the scanner it replaced found. | `TestScanForms`, `TestScanTools`, `TestScanAfterPipe`, `TestScanStream`, `TestScanLarge`, `TestScanReset`, `TestSet`, `TestSetOnePass`, `FuzzScan`, `FuzzOracle`, `TestOracleLarge` |
| A reply that carries a canary is refused (`502 canary_reply`), or its stream is cut, with an alert. | `TestReplyChecks` |
| In the end-to-end run, the stand-in upstream, not the gateway, checks that no request carried the session key: in a header, the URL or the body ([scripts/e2e-cli.sh](../scripts/e2e-cli.sh), [results/harness/placeholder-check/](../results/harness/placeholder-check/)). | `TestPlaceholder` |

### G3: make the vendor act for the agent

| Mitigation | Tests |
|---|---|
| Closed schemas: every object a request may hold has a fixed set of keys, and every block, item and tool a known type. Any other key gets `400 field` in the vendor's own wording, so Claude Code retries without it. An unknown type gets `403`. | `TestValidate`, `TestRefusals`, `FuzzValidate` |
| Fields that make the vendor reach out, or keep or name state there, are refused whatever their value: `container`, `previous_response_id`, `conversation`, `background`, `prompt`, and `mcp_servers` unless `policy.mcp_servers` opens it, for Anthropic only. An OpenAI request goes with `"store": false`. | `TestValidate`, `TestRefusals`, `TestForward`, `FuzzValidate`, `FuzzValidateFamilies` |
| URL keys are refused at any depth: `url`, `image_url`, `file_url` and `file_id`. Only a `data:` URL passes, and the image or PDF sources that `policy.url_images` and `policy.url_documents` open. | `TestValidate`, `TestRefusals`, `TestPolicyOpens`, `TestPolicyOpen`, `TestToolChoice` |
| A server tool passes only if `policy.server_tools` names its family, wherever a tools list sits, `tool_choice.tools` too. OpenAI's hosted `mcp` tool never does. Codex's own `tool_search`, which the client runs, passes, and a search item must say who ran the search. A server tool's own blocks and items, sent back on a later turn, each have a closed schema. | `TestRefusals`, `TestPolicyOpens`, `TestClientToolSearch`, `TestToolChoice`, `TestReplayTurn2` |
| An allowed server tool's config names no existing container, file or vector store, and holds no schema or tools list. | `TestServerToolConfig` |
| `anthropic-beta` values come from a fixed list, plus the betas of the allowed families and `policy.extra_betas`. `openai-beta` may only be `responses=experimental`. Each vendor gets only its own beta header. | `TestBetas`, `TestPolicyBetas`, `TestRefusals`, `TestCrossVendorBetaDropped` |
| A model must be on the allowlist, and a request's output tokens are capped at its model's most. | `TestPolicyModels`, `TestRefusals` |
| A session that names one of `policies`, in the config file or in its `session.add`, gets that policy whole in place of `policy`, for its own requests only, and every other session gets `policy` ([#16]). So the fields above may open a server tool for one session and not another. | `TestSessionPolicy`, `TestParsePolicies`, `TestAdminPolicy` |
| The schemas fit what the pinned Claude Code and Codex send: their recorded requests pass the default policy on every `go test`. | `TestReplay`, `TestReplayPins` |

### G4: reach what the proxy must not

| Mitigation | Tests |
|---|---|
| The proxy takes only `CONNECT`, with the session key as the `Proxy-Authorization` Basic password or Bearer token. | `TestProxyRefusals`, `TestProxyKey` |
| The exact `host:port` must be in `proxy.allow`, with a host name of two labels or more: no IP literal, wildcard or trailing dot. The vendors' API hosts are refused, on the proxy and in `proxy.allow`. | `TestProxyRefusals`, `TestParseEntry`, `TestParseRefuses` |
| The gateway resolves the name itself, with a final dot, so no search domain answers for it. Every answer must be public: IPv4 outside the special-purpose ranges, IPv6 in `2000::/3` and outside them, or under NAT64 with a public IPv4 address in it. No answer may be one of the box's own addresses, in the network of one of its global ones, or in `deny_prefixes`. One answer that fails refuses the whole name. | `TestCheckAddr`, `TestCheckAddrIPv6Reserved`, `TestAddrs`, `TestRootedLookup`, `TestAddrsOwn`, `TestAddrsDeny`, `TestOwnAddrs`, `TestProxyRefusals` |
| The dial goes only to the checked addresses, as IP literals, so an answer that changes after the check (DNS rebinding) is never dialed. The vendors' requests use the same dialer, and a `base_url` host must be a name. | `TestDial`, `TestServe`, `TestCheckRejectsUnservable` |
| The tunnel's first record must be one TLS ClientHello whose one server name is the `CONNECT` host, and so must the second one that a HelloRetryRequest asks for. An Encrypted ClientHello, plain HTTP and any other protocol get `403 sni_mismatch`. | `TestSNIMismatchRefused`, `TestSNIHelloRetry`, `TestHelloSNI`, `FuzzHelloSNI`, `TestProxyTunnel` |
| A `connect` record goes to the audit log before the tunnel opens. If it can't be written, the `CONNECT` gets `503 audit_unavailable`, and no byte goes up. | `TestProxyAuditDown`, `TestProxyTunnel` |

### G5: use the real key on another vendor API

| Mitigation | Tests |
|---|---|
| Five routes go upstream: `POST /anthropic/v1/messages` and `/anthropic/v1/messages/count_tokens`, each with no query or `?beta=true`, `POST /openai/v1/responses`, `POST /openai/v1/chat/completions` and `GET /openai/v1/models`. The gateway answers `HEAD /anthropic/api/hello` itself. Any other method, path or query gets `404 endpoint`. | `TestRefusals`, `TestForward` |

### G6: deny service

| Mitigation | Tests |
|---|---|
| A session has at most `caps.session_requests` requests in flight (`429 session_requests`) and `caps.session_conns` tunnels (`429 session_conns`). | `TestSessionRequests`, `TestProxyCaps` |
| At most `caps.max_bodies` bodies are read and checked at once, their canary scans included, and a session holds at most half of them. A wait for one ends in a retryable `503 body_slots`. A panic gives its slots back, and a session added later gets its share. | `TestCrossSessionBodySlots`, `TestBodySlotWait`, `TestBodyTimeoutFromArrival`, `TestCanaryScanUnderBodyCap`, `TestBodySlotReleasedOnPanic`, `TestAddedSession` |
| A body is capped as sent and gunzipped, must arrive within `caps.body_timeout_s`, and holds at most 64 levels and 262,144 JSON values. A reply is capped too. A cap past its most is refused, so none can overflow into no cap. | `TestCaps`, `TestRefusals`, `TestCapOverflowRejected` |
| A model-API listener serves at most `caps.max_conns` connections at once. A refusal before the body is read closes its connection, so a body held back holds no slot. | `TestLimit`, `TestWithheldBodyFreesSlot`, `TestDenyFloodBounded` |
| On the shared listeners, the records of the model API's refusals made before a session is known, and apart those of the proxy's refusals with no session, come 10 at once and then 10 a second. Past that, a refusal is only counted, in one record a second, and a known session's refusal always gets its own. On a session's own sockets, the records of its refusals, and apart those of its alerts and canary refusals, come 10 at once and then 1 a second. | `TestDenyFloodBounded`, `TestSessionDenyNotSuppressed`, `TestProxyRefusalQuota`, `TestServe`, `TestSessionDenyBounds`, `TestSessionSocketCanary`, `TestProxySessionSocketQuotas`, `TestQuota` |
| A proxy connection takes a slot only once its key checks out, and has 5 s to send its head. Past `caps.max_conns` connections that wait for theirs, a new one closes the oldest. With `proxy.require_session: false`, connections with no key take slots of their own. A tunnel in which no byte moves for `caps.proxy_idle_s` closes. | `TestUnauthDoesNotStarve`, `TestHeadWait`, `TestKeylessOwnPool`, `TestProxyCaps` |
| An accept error such as EMFILE is tried again, and a listener that stops takes no other with it. | `TestServeRetriesEMFILE`, `TestListenerStops` |
| With `audit_max_bytes` and `audit_keep` set, the log rotates, so its files are bounded. A rotation that fails refuses the request, as a full disk does. A `SIGHUP` reopens the log, so logrotate can rotate it instead, with no record lost ([#19]), and a reopen that can't open the file fails every record until it can. | `TestRotate`, `TestRotateFailClosed`, `TestReopen`, `TestHangupReopensAuditLog` |
| A second `serve` can't take a running gateway's socket. A session's sockets have a cap each, and one across all of them that a connection takes only once it comes. | `TestBindLiveSocket`, `TestLimitShared` |

### G7: make the agent act on a reply that is not the vendor's

| Mitigation | Tests |
|---|---|
| A stream that breaks upstream breaks for the agent too, and so does one the gateway cuts: the agent's read fails, so it can't take a cut-off tool call for a whole one. | `TestUpstreamCutErrors`, `TestReplyChecks` |
| `Agent-Gateway-*` headers from the upstream are dropped, so a refusal header is always the gateway's own. | `TestReplyChecks` |

### G8: act as another session

| Mitigation | Tests |
|---|---|
| On a session's own `gw.sock` and `proxy.sock`, only that session's key works, while it is live. Another session's key or canary, live or in its tomb, gets `403 wrong_session` and an `alert` record that names both sessions, and the 403 names neither. | `TestSessionSockets`, `TestSessionSocket`, `TestProxySessionSocket`, `TestOwner` |
| A revoke, a TTL that runs out, or a reload that drops a config session or gives it a new key ([#17]), refuses the old key at once, before any sweep, and a request whose body is still coming when it ends is refused once the body is in. On the session's own sockets, a revoke closes both sockets and every connection on them before it is acked. | `TestStoreRevoke`, `TestStoreTTL`, `TestAdmin`, `TestAddedSession`, `TestSessionSockets`, `TestStoreReload`, `TestReload`, `TestSessionEndsDuringBody` |
| A session's sockets are `0600`, in a `0700` dir, and hand on a connection only from a peer whose uid is in `relay_uids`. Any other peer, or one whose uid can't be read, gets no byte back. | `TestSessionSockets`, `TestParseSessionDir` |
| An ended session's key and canaries stay taken for an hour, so no new session can be added with them. | `TestStoreRevoke`, `TestStoreTTL` |

### G9: take over the gateway

| Mitigation | Tests |
|---|---|
| Every listener is a Unix socket or a loopback IP literal, checked in the config and again at bind. `0.0.0.0`, LAN addresses and even `localhost` are refused. `agent-gateway forward` listens on loopback only. | `TestParseRefuses`, `TestBind`, `TestRun` |
| A Unix socket is set to `socket_mode`, which is never open to others and must let its owner connect, and its group too if it has a group bit. No listener may be named twice. | `TestServe`, `TestBind`, `TestParseRefuses`, `TestCheckRejectsUnservable`, `TestDuplicateListeners` |
| A request with no session key, a wrong one or a real one gets `401 session`, and a `CONNECT` gets `407 proxy_auth`. | `TestRefusals`, `TestProxyRefusals` |
| The admin socket is `0600` whatever `socket_mode` says, and answers only a peer whose `SO_PEERCRED` uid is in `admin_uids`, which has no default. Any other peer, or one whose uid can't be read, gets no reply. | `TestAdmin`, `TestAdminPeer`, `TestPeerUID`, `TestParseAdmin`, `TestParseRefuses` |
| An added key and its canaries get the config's checks: 24 to 512 URL-safe characters, used by no live session and no tomb, and no real key. No reply or error quotes a value. | `TestStoreAdd`, `TestStoreRefuses`, `TestAdmin` |
| No record holds a key or canary. The log refuses a line that holds one, raw, JSON-escaped, split by other bytes, in base64 or in hex, and writes an `audit_redacted` line in its place. A refusal leaves out the part of the request that holds one, and a log line about an error that quotes one leaves out its text. | `TestForbid`, `TestSplitSecretNotLogged`, `TestUnforbid`, `TestPtrNoCanaryLeak`, `TestPtrSplitKeyNotLogged`, `TestBadChunkDenied`, `TestUpstreamErrorNotLogged`, `TestAdmin` |
| No record, no action: a request whose `allow` record can't be written gets `503 audit_unavailable` and goes nowhere, and so does a tunnel. The log is created `0600` if it is missing, and opened for append. | `TestAuditDown`, `TestProxyAuditDown`, `TestRotateFailClosed`, `TestOpen` |
| No metric label holds a key, a canary or a value a request chose, in its path, query, key, beta, model or body, or in a `CONNECT`'s key, host or TLS server name: a label holds a word of a closed set, a status code or a live session's name, and a session whose name holds a value the audit log forbids is left out ([#18]). | `TestMetrics`, `TestProxyMetrics`, `TestText` |

### Mitigations that no test proves

| Mitigation | Code |
|---|---|
| A reply's hop-by-hop headers and its `Set-Cookie` never reach the agent. | `hopHeaders` in [internal/gateway/gateway.go](../internal/gateway/gateway.go) |
| The vendors' transport ignores the proxy settings in the gateway's environment, and its TLS checks the vendor's certificate and host name, as Go's `net/http` does. No test or run has spoken TLS to an upstream: each one is plain HTTP to loopback, through `unsafe_test_hosts`. | `Dialer.Transport` in [internal/egress/dial.go](../internal/egress/dial.go) |
| `Anthropic-Version` goes upstream only as a date, and `X-Openai-Internal-Codex-Responses-Lite` only as `true`. The tests send only values that pass. | `send` in [internal/gateway/gateway.go](../internal/gateway/gateway.go) |
| A route's path with another method gets `404 endpoint`. The tests send other paths and queries, never another method. | `serve` in [internal/gateway/gateway.go](../internal/gateway/gateway.go) |
| `conversation` and `prompt` are refused by the check that refuses `container`, with no case of their own. `FuzzValidate` checks that nothing it passes holds one, but a plain `go test` runs only its seeds. | `never` in [internal/schema/schema.go](../internal/schema/schema.go) |
| A `session_dir`, or a session's dir in it, that is a symlink, another uid's, or open to its group or others is refused. | `checkDir` in [cmd/agent-gateway/sockets.go](../cmd/agent-gateway/sockets.go) |
| A Unix socket is made under umask `0177`, so it is never open to others before its mode is set. | `bind` in [cmd/agent-gateway/main.go](../cmd/agent-gateway/main.go) |
| Request headers past 64 KiB or 30 s end the connection, and so does an admin request line past 64 KiB. | `httpServer` in [cmd/agent-gateway/main.go](../cmd/agent-gateway/main.go), `maxLine` in [cmd/agent-gateway/admin.go](../cmd/agent-gateway/admin.go) |

## Known limits

### Open issues

| Limit | Issue |
|---|---|
| No run has used the real vendors: every key was fake, and every upstream a stand-in. | [#21] |
| There is no signed release: you build from source. | [#22] |

### By design

| Limit | What to do |
|---|---|
| No process sandboxing. Root, or any process that runs as the gateway's uid, can read the real keys from its environment, its `key_file` or its memory. An agent with a network path of its own skips the proxy. | Run the agent as another uid, or in another container with `--network none`, as the Docker quickstart does. |
| The canary scan is a detection aid. Only the configured values are canaries, and any other secret the agent can read goes to the vendor as text. A cipher, compression, a reversed string, or other letters or digits between a canary's pieces hide it. | Keep real secrets out of the agent's reach. Treat a hit as an attempt. A miss proves nothing. |
| The canary scans of a request and its reply look for that request's own session's key and decoys only. Another session's, in a body or a forwarded header, goes through with no refusal and no alert, on a shared listener and on a session's own `gw.sock` alike: only as the request's own key does a session's socket refuse it (`403 wrong_session`). So a guest that holds another session's values, such as ones saved in a microVM template, can send them to the vendor unseen. | Mint a new key and new decoys for every session, and save none where another session's guest can read it. |
| The proxy reads only each ClientHello and the server's answer to it, and never terminates TLS. No canary scan runs on a tunnel, and an HTTP `Host` header for another site behind the same CDN (domain fronting) is that CDN's call. Every tunnel must carry TLS with a server name, so SSH or plain HTTP can't use one. | Keep `proxy.allow` short, with TLS ports only. |
| In a stream, the bytes before a canary, and the part of the real key before a form that only the canary scan reads, such as wrapped base64 or spaced hex, may reach the agent before the cut. The raw key, and its base64, percent-encoding and hex in one piece and one case, never pass in part. | Read the `alert` records. |
| The joined stream view joins every delta in the order it comes, while an SDK keeps each block's and field's text apart. Text the SDK keeps apart, put between two parts of a key, hides the key from the view. It takes a broken or hostile upstream. | Keep `base_url` on the vendors' own endpoints. |
| No budget and no pricing: only each request's output tokens are capped. | Use vendor keys with a spend limit. |
| With `code_interpreter` allowed, a later turn names its container, and OpenAI may reuse an active one, so an agent that learns another container's id can reach it. | Allow `code_interpreter` only in a policy whose sessions may share their containers. |
| A named policy is whole: it takes nothing from `policy`, and one with no `models` gets the built-in model list. A policy covers the model API only: the proxy's allowlist and the caps are the same for every session ([#16]). | Write every field a named policy needs, `models` too. Run the agents that need another allowlist on a gateway of their own. |
| A `SIGHUP` reloads the sessions, the policy each names, the default policy, the proxy allowlist and the caps but `max_conns` and `session_sockets_conns` ([#17]), for what starts after it: a stream or tunnel opened before it runs on, also to a host it took off `proxy.allow`. Any other change, `policies` too, takes a restart, which cuts every stream and tunnel, and a session added over the admin socket keeps the policy it was added with. | To cut what a reload can't, restart `serve`. To give an added session another policy, revoke it and add it again with a new key and new canaries. |
| The check of the box's own addresses knows only the addresses on its interfaces. A public address behind the 1:1 NAT of a cloud VM, or a network reached through an on-link route with no address of the box in it, passes. | List them in `deny_prefixes`. |
| A client with no key can hold every connection of a model-API listener, 30 s at a time, with request headers it never finishes. | Use Unix sockets, with a `socket_mode` that lets in the agent's group only. |
| The config does not refuse a `caps.max_conns` below the sessions times `caps.session_conns`, so two sessions at the defaults can fill the proxy's 64 slots. | Set `caps.max_conns` to at least that product. |
| On a shared listener, a live session's key works by itself, even when that session has its own sockets, and the streams and tunnels already open there outlive a revoke, a TTL that runs out, or a reload that drops the key, a tunnel for as long as bytes move. | With `session_dir`, leave `listen` and `proxy_listen` empty. For a leaked config session key, restart `serve` after the reload. |
| A quota on records hides the records past it, though not the refusals or their count. On the shared listeners, a flood of `401`s or `407`s with no key hides the others of its kind, and on a session's own sockets, a flood of its key replays hides its other alerts. | Read the `suppressed` records. Treat a session's `suppressed` records of its alerts (`"of": "alerts"`) as attempts. |
| Each audit record holds the hash of the one before it, and `agent-gateway audit verify` names the first break ([#20]), but the chain has no key: whoever can write the files can write a new chain. A start goes on from the files as it finds them, so a change made while the gateway is stopped shows only on stderr, where a start's `audit: opened` line does not repeat the stop's `audit: closed` line. | Keep the audit log out of the agents' reach. Keep stderr, and the last seq and hash that `agent-gateway audit verify` prints, where the gateway's user can't write them. |
| The metrics have no authentication ([#18]). On a loopback port, any process on the box reads every live session's name and its counts. On a Unix socket, `socket_mode` decides. | Serve them on a Unix socket out of the agents' reach, or keep `socket_mode` `0600`. |
| The admin socket and the session sockets check their peer with `SO_PEERCRED`, so off Linux they serve no one. | Run them on Linux. |
| Added sessions and tombs live in memory only. An ended key stays taken, and forbidden in the audit log, only while its tomb lasts: an hour, or less past 128 tombs. | Mint a new key for every session. |
| The config file holds every session key and canary in plain text. | Mount it into the gateway alone, read-only. |
| `unsafe_test_hosts` answers its names with loopback addresses, with no DNS and no check, and lets them use plain `http`. `proxy.require_session: false` lets any local process use the proxy. Each logs a warning at start. | Use neither in production. |

## What the tests can't show

| Limit | Effect |
|---|---|
| Every key is fake, and every upstream is a stand-in on loopback that speaks plain HTTP. | The vendors' real replies, and the TLS path to them, have never run ([#21]). |
| The CLIs ran with an empty `HOME` and `env -i`. | A CLI with your own config may send a shape the replay corpus lacks, and the closed schemas then refuse it. |
| `SO_PEERCRED` runs only on Linux, in CI (`TestPeerUID`). Elsewhere the tests fake the peer. | The peer checks of the admin socket and the session sockets are shown on Linux only. |
| The proxy tests answer DNS from a map and dial an echo server. The own-address tests use a fake interface list, and only `TestOwnAddrs` reads the box's own. | The end-to-end runs and the Docker quickstart name their stand-ins in `unsafe_test_hosts`, so they ask no DNS. Go's own resolver ran once, by hand, against a fake DNS server on loopback ([results/egress/rooted-dns/](../results/egress/rooted-dns/)). |
| `TestScanTools` and `TestRequestCanaryDump` run the real `cat`, `nl`, `grep`, `rg`, `xxd` and `hexdump`, and skip a tool that is not installed. | On a box without one, that tool's output goes unchecked. |
| The end-to-end runs use the shared listeners only. | No CLI has run through a session's own sockets: only the unit tests, through the whole binary, run them. |

[#12]: https://github.com/dbabi/agent-gateway/issues/12
[#16]: https://github.com/dbabi/agent-gateway/issues/16
[#17]: https://github.com/dbabi/agent-gateway/issues/17
[#18]: https://github.com/dbabi/agent-gateway/issues/18
[#19]: https://github.com/dbabi/agent-gateway/issues/19
[#20]: https://github.com/dbabi/agent-gateway/issues/20
[#21]: https://github.com/dbabi/agent-gateway/issues/21
[#22]: https://github.com/dbabi/agent-gateway/issues/22
