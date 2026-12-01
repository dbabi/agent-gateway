# agent-gateway: Architecture Design v1

**Status:** v0 is built: `main` at `01acf6f` (2026-12-01, PR #107), with parts of milestones 3 and 4. v1, a release that other people install and use, is designed, not built. Implementation proof is the per-milestone gates in §14.

**Date:** 2026-12-01.

**Changelog:** 2026-12-01, v1: the first design record. It describes `main` at `01acf6f` as built (checked 2026-12-01, 11:43 UTC; `main` moves fast), and v1 as designed: milestones 3 to 9 with their gates (§14), the failure modes and what users see (§13), the security model and its residuals (§12), and what v1 leaves out (§15). [DECISIONS.md](../../DECISIONS.md) stays the record of each built decision. [PLAN.md](PLAN.md) tracks where the build is.

**Base:** Go 1.26.11, standard library only: `go.mod` has no `require` line (D1). CI runs on GitHub's `ubuntu-26.04` and `ubuntu-26.04-arm` runners, with staticcheck v0.8.2 and govulncheck v1.10.0. `scripts/e2e-cli.sh` pins Claude Code 2.1.333 and Codex 0.172.0. The quickstart host was a Lima VM (vz, 2 vCPU, 4 GiB) with Ubuntu 24.04 and Docker 29.1.3 (D17). The bench host is an Apple M5 Pro shared with other builds and VMs.

**Reviews.** One internal code audit of v0, then one review of three v1 plans. No one outside the project has reviewed it yet: milestone 9 needs that.

| Version reviewed | Result | File |
|---|---|---|
| v0, 2026-11-29 | 44 findings: 12 high, 18 medium, 14 low. All fixed, each with a regression test that failed before its fix. | [milestone 2] (#28 to #71); D20 to D42, D46 to D50, D52 to D56 |
| `main` at `66ba12b`, three v1 plans | Scored on completeness for strangers, gate concreteness, dependency order, effort realism and risk coverage: 20, 19.5 and 17 of 25. Merged into one plan. | §14 |

✓ = checked against the Go 1.26.11 source on 2026-12-01; the file and the function or type follow the mark. Dn = decision n in [DECISIONS.md](../../DECISIONS.md).

## 0. Principles
1. **The agent never holds a real key.** It holds a session key that no vendor accepts. The real keys come from `key_env` or `key_file`, never from the config (D10). They go only into the upstream auth header, and never into a reply, a log line or an audit record (D15, D39, D55; `results/gateway/reflect-forms/`, `results/audit/ptr-split/`).
2. **Closed by default.** The gateway refuses any endpoint, field, block type, tool type, beta or model that its schemas do not name (D13). No option admits unknown fields (§15). **Limit:** a CLI that sends a new field breaks until the schema learns it. Codex 0.172.0 exited 1 on one refused field (`results/e2e-cli/20261201T002529Z-codex-defer_loading-refused/`).
3. **Check, record, then forward.** Every request check, then the `allow` record, comes before the vendor dial. Every proxy check but one, then the `allow` record, comes before the proxy's 200. The SNI check comes after the 200: each ClientHello is checked before it goes up, and a mismatch adds a deny record after the allow one (D20, §7). If the `allow` record can't be written, nothing goes upstream (D15; `TestAuditDown`, `TestProxyAuditDown`, `results/gateway/cap-coverage/`).
4. **Fail closed.** A name with one non-public answer is refused whole (D9). An address check that can't read the box's interfaces refuses the name (D44). A config that can't serve fails `check` (D50, `results/config/check-unservable/`). A listener that stops takes no other with it: `serve` logs it and serves on. Once the last listener stops, or at the next SIGINT or SIGTERM, `serve` returns the error, so the process exits 1 and a supervisor sees it (D30, `results/egress/accept-emfile/`).
5. **Local listeners only.** Every listener is a Unix socket or a loopback IP literal, checked in the config and again at bind (D11). `localhost` is refused: what a name resolves to is not the config's to decide. The agent side is plain HTTP, so no client has to trust a gateway CA (D7).
6. **The gateway is one layer, not a sandbox.** The caller isolates the agent: another uid or container, with no network of its own. **Limit:** an agent with a network path of its own skips the proxy, and a process with the gateway's uid can read the real keys (§12).
7. **No client starves another.** Caps per session and per listener, shares of the body slots and quotas on flood records bound what one client takes (D21, D22, D31, D58, D59). Another session's request waits 3 ms while one session trickles 6 bodies, down from 2.703 s (`results/gateway/body-slots/`). **Limit:** two connection-slot gaps stay open until milestone 5 (§13).
8. **Honest guarantees.** The canary scan is a detection aid: a miss proves nothing, and in a stream the bytes before a hit may reach the agent (D5). Every claim of speed or safety points to a command and its output under `results/` (AGENTS.md). §12 keeps the product's residuals apart from the limits of the test model.

## 1. System context
```
 Operator ── gw.json, mounted read-only · real keys in key_env or key_file ── `agent-gateway check`, then `serve`
 Caller on Linux (warmpool) ── admin.sock 0600, peer uid in admin_uids ── hello · session.add · revoke · list
 Relay (peer uid in relay_uids) ── <session_dir>/<name>/gw.sock and proxy.sock: dir 0700, sockets 0600

┌────────────────────────────────────────────────────────────────────────────────────────────┐
│ agent sandbox: another uid or container, --network none                                    │
│   Claude Code, Codex, SDKs: plain HTTP to 127.0.0.1:18120, the session key as the API key  │
│   npm, pip, go, curl: HTTPS_PROXY=http://agent:<session key>@127.0.0.1:18121               │
│   agent-gateway forward: each loopback port to a Unix socket in a shared volume            │
└────────────────────────────────────────────────────────────────────────────────────────────┘
              │ listen: unix:/path or a loopback IP literal       │ proxy_listen
              ▼                                                   ▼
┌────────────────────────────────────────────────────────────────────────────────────────────┐
│ agent-gateway: one process, its own uid (10001 in the image)                               │
│   model API: route · session · slots · body caps · schema · canaries · allow record        │  ── HTTPS, real key, pinned dial ──► Anthropic and OpenAI APIs
│   reply relay: real key · canaries · encoding · charset · whole SSE events                 │  ◄── replies
│   CONNECT proxy: session key · allowlist · public answers · pinned dial · SNI check        │  ── the agent's own TLS, pinned dial ──► allowlisted registries
│   sessions in memory · admin socket · session sockets · metrics · audit log · stderr       │
└────────────────────────────────────────────────────────────────────────────────────────────┘
 Audit log: 0600, append only, hash-chained. SIGHUP reopens it, then reloads the config. Designed, not built: signed releases (#22).
```

agent-gateway runs beside agent sandboxes, as its own uid or container, and holds the real Anthropic and OpenAI keys. It is not a sandbox, a router or a TLS interceptor. A container, VM, microVM or `srt` must leave the agent no network of its own.

### 1.1 Users and uses
| Role | Uses it for | Fit today |
|---|---|---|
| Developer: Claude Code or Codex in a container or VM | Real keys out of the sandbox; no exfiltration through model requests; package registries without open egress | The Docker quickstart, built from source (`results/docker-quickstart/20261130T194701Z/`). API keys only: a subscription login has no key to inject. |
| CI team: CLIs on pull requests and issues, whose text is untrusted | The same three, with the agent in a no-network container on the runner | It can run beside the agent, but no CI workflow is written or measured (milestone 8). |
| Platform team (warmpool, agentbox): many short sessions, some cloned from snapshots | Sessions added and revoked at run time; a key copied into a template works nowhere else; no session floods the rest | On Linux: the admin socket, a session's own sockets, bounded records and a policy per session (`results/session/`). Those runs are from macOS, with the peer check faked; the Linux check, `TestPeerUID`, runs in CI only. warmpool's [egress design] uses them. SIGHUP reloads the config sessions and keeps the added ones (D68), and metrics count each live session (D71). |

The three jobs, as measured with fake keys and stand-in upstreams:
1. **Keep real keys out of the sandbox.** Claude Code 2.1.333 and Codex 0.172.0 each ran a tool turn with a session key. The stand-in saw the real key on all 5 requests and the session key on none (`results/e2e-cli/20261201T060846Z/`).
2. **Stop exfiltration through model requests.** In a `--network none` container, the session key in a prompt got 403, and so did a URL image (`results/docker-quickstart/20261130T194701Z/probes.out`).
3. **Reach registries without open egress.** In the same run, the proxy answered 200 for the allowlisted stand-in, 403 for another host and for an LLM vendor, and 407 with no session key. Direct egress failed with curl exit 6. TLS that names another host gets 403 `sni_mismatch` (`results/egress/sni/probes.txt`).

### 1.2 What they use today instead
| Option | Where it fits | Where it falls short |
|---|---|---|
| The real key in the sandbox's environment | Every CLI and SDK reads it. | Every process and package in the sandbox can read it and send it wherever the sandbox reaches. A copy works until the key is revoked. |
| Anthropic sandbox-runtime (`srt`) | It sandboxes the process (seatbelt, bubblewrap), which agent-gateway does not. Its HTTP and SOCKS proxies take domain allow and deny lists. Its credential mask swaps a sentinel for the real value on egress to allowed hosts. | The mask needs its TLS termination, so clients trust its CA. A masked value is swapped wherever it appears. A URL image is fetched by the vendor, which no domain list sees. It is a complement; the pair is untested (§15). |
| Stripe Smokescreen | Job 3: a CONNECT proxy with a per-client hostname ACL that refuses non-public addresses. | Clients identify with mTLS. It injects no credentials and knows no model API. |
| Fly.io tokenizer | Job 1 for many APIs: the client holds a secret sealed to the proxy's key, and the proxy injects it, limited by allowed hosts and header formats. | The client still holds the sealed secret, over plain HTTP to the proxy. It does not look inside request bodies. |
| LiteLLM, and gateways like Portkey and agentgateway.dev | One API across many providers, with virtual keys, budgets, routing and fallbacks. A virtual key keeps the vendor key out of the sandbox. | They are built for compatibility, so they pass through fields they do not know. No closed schema and no canaries. |
| CyberArk Secretless Broker | The same pattern for MySQL, PostgreSQL, SSH and HTTP: it speaks the target's protocol and does the auth for the client. | No model API and no content checks: schemas, canaries, reply checks. |
| Cloud IAM (Bedrock, Vertex) and short-lived tokens | No long-lived vendor key, and tokens expire. | The sandbox holds a cloud token that works from anywhere until it expires. IAM does not read prompts. |
| Squid, or another allowlist proxy | Job 3, widely packaged. | Reading HTTPS takes TLS interception and a CA every client trusts. No keys and no model API. |

The rows for srt, Smokescreen, tokenizer, LiteLLM, agentgateway.dev and Secretless follow their READMEs, read 2026-11-29 (README.md, Prior art). The cloud IAM and Squid rows are common practice, not checked against a source.

### 1.3 What a stranger needs before v1
| Need | Today | v1 |
|---|---|---|
| Install | From source with Go 1.26, or a self-built image. No release. | Signed binaries for Linux and macOS on amd64 and arm64, and an image on ghcr.io ([#22]; milestones 8 and 9). |
| First success | The Go Quickstart on macOS: 4 runs of `main` at `e14cccd`, 15.9 to 18.4 s from `git clone` to the first reply at load 57 to 61 (`results/quickstart/20261201T111656Z/`), and 4 runs at `7be087d`, 8.7 to 13.9 s at load 13 to 23 (`results/quickstart/20261201T092922Z/`). The Docker quickstart: its saved run is from a Lima VM (`results/docker-quickstart/20261130T194701Z/`). CI's `docker` job has run it on `ubuntu-26.04` on each push to `main` since `7be087d`, with the stand-in's own image ([#69]) and Claude Code 2.1.333 ([#89]); those outputs are CI artifacts only. | The README Quickstart's no-key path, run by CI from its own code blocks against the stand-in, reaches a Claude Code tool turn in 300 s or less on fresh runners (milestone 8). |
| Platforms | Builds on Linux and macOS. The admin socket and session sockets are Linux only: on macOS they refuse every peer (`results/session/admin-socket/darwin-serve.txt`). No Windows build. | The same set, run on 4 Ubuntu runners and 2 macOS runners, arm64 and amd64 (milestone 8), and the own-key path in a new account on the dev Mac, with Docker Desktop or colima (milestone 9). |
| Config | One JSON file. Unknown fields are refused, and `check` refuses a config that can't serve (`results/config/check-unservable/`). `policy` is the default, and a session may name one of `policies` (D67, `results/session/policy/`). SIGHUP reloads the sessions, the policies they name, `policy`, the proxy list and most caps, all or nothing, while live streams and tunnels run on; a change to `policies`, a listener, `max_conns` or `session_sockets_conns` still needs a restart (D68, `results/config/reload/`). | Example configs per role, each checked by `check` in CI (milestone 8). |
| Upgrades | `version` prints `dev` (`results/docker-quickstart/20261130T194701Z/version.txt`). A field the schema does not know breaks a CLI (`results/e2e-cli/20261201T002529Z-codex-defer_loading-refused/`). | Semantic versions, a compatibility promise held by a golden test, a changelog, and a daily run with the newest CLIs (milestone 6). |
| Clients | Measured: Claude Code and Codex, one tool turn each. | The vendors' Python and TypeScript SDKs and the Claude Agent SDK in CI, and a support table (milestone 6). |
| Trust | Apache-2.0, no dependencies, one internal audit with every finding closed. No outside review, no signature, no real-vendor run. The name is close to agentgateway.dev (D19). | A real-key run ([#21]), an attack suite (milestone 7), an outside review and a signed release (milestone 9), and a name decision ([#27]). |

## 2. Components and interfaces
One process and one static binary: 7,012,514 bytes for linux/arm64 and 7,540,898 bytes for amd64 at `b175544` (`results/docker/binary-size/run.txt`). It keeps no state on disk except its audit log; its sockets and session dirs are runtime files. Sessions added at run time live in memory only (D45).

| Component | Package | Holds | Notes |
|---|---|---|---|
| `serve` | `cmd/agent-gateway` (`main.go`, `admin.go`, `sockets.go`, `peer_linux.go`) | the listeners, the admin socket, each added session's sockets | binds every listener before it serves any (D34); signals and shutdown (D35); SIGHUP reopens the audit log, then reloads the config (D68, D69) |
| Model API | `internal/gateway` | the real keys, in memory; the reply views | §5, §6 |
| Schemas and policy | `internal/schema` | one closed schema per endpoint; 35 built-in models with their max output tokens; 16 built-in Anthropic betas | §3 |
| Canary scanner | `internal/canary` | one `canary.Set` per session: its key and decoys | §4 |
| Egress | `internal/egress` | **no secrets**: the address checks, the pinned dialer, the CONNECT proxy, the ClientHello parser | §7 |
| Sessions | `internal/session` | session keys, decoys, TTLs, tombs, per-session caps and each session's policy, in memory | §8 |
| Audit | `internal/audit` | the forbidden values; the record quotas | §9 |
| Config | `internal/config` | parsing, and every check `check` runs | §10 |
| `fake-upstream` | `cmd/fake-upstream` | fake keys; the vendors' stand-in for tests | never shipped: CI fails an image that holds it (D41) |
| Metrics | `internal/metrics` | counters, histograms and a gauge, in memory; no label holds a key, a canary or a request value | §5 (D71) |

Code adapted from agentbox names its source file at the top (D2): the schemas, the canary scanner, the reflect matcher, the address checks, pinned dialing, the proxy, `ReadBody`, the JSON limiter and the stand-in.

### 2.1 Interface inventory (complete)
| Interface | Owner, mode | Allowed peers | Format |
|---|---|---|---|
| `listen` (model API) | Unix: `socket_mode`, default 0600; group bits allowed, other bits never; made under umask 0177 (D11). TCP: a loopback IP literal and port. | whoever the mode admits; any local process on TCP | HTTP/1.1, plain (§2.3) |
| `proxy_listen` | as `listen` | as `listen` | HTTP CONNECT (§2.4) |
| `admin_listen` | Unix only, always 0600 | a `SO_PEERCRED` uid in `admin_uids`, which has no default; Linux only, so every peer is refused elsewhere (D45) | JSON lines (§2.5) |
| `session_dir` | made 0700 at start if missing; `serve` exits 1 unless it is a directory, not a symlink, owned by the gateway's uid, with no group or other bits | the gateway | a directory for each added session's sockets |
| `<session_dir>/<name>/gw.sock` | dir 0700, socket 0600, umask 0177 | a `SO_PEERCRED` uid in `relay_uids`, no default; Linux only (D51) | HTTP, one request per connection, that session's key only |
| `<session_dir>/<name>/proxy.sock` | as `gw.sock` | as `gw.sock` | CONNECT, one per connection, that session's key only |
| `audit_log`, and `.1` to `.<audit_keep>` | created 0600, opened for append; reopened on SIGHUP (D69) | the gateway | JSON lines (§2.7) |
| the config file | read at start, and again on each SIGHUP (D68) | the operator | JSON (§2.6) |
| `key_env`, `key_file` | read at start; on each SIGHUP, `key_file` is read again and `key_env` from the environment `serve` started with, and a changed key refuses the reload (D68); whitespace trimmed | the operator | one key each |
| stderr | the process | the operator or a supervisor | log lines (§2.7) |
| `forward` | `-listen`, a loopback address (default 127.0.0.1:18120); `-to unix:/path` | anything in the agent's network namespace | a byte relay with half-close |
| `metrics_listen` | Unix: `socket_mode`, as `listen`; TCP: a loopback IP literal and port; `check` refuses any other address; its own `max_conns` slots (D71) | whoever the mode admits; any local process on TCP: no authentication | Prometheus text 0.0.4 on `GET /metrics` |
| signals | `SIGHUP`: reopen the audit log, then reload the config (D68, D69). `SIGINT`, `SIGTERM`: close every listener, then drain for at most 10 s (D35) | whoever may signal the gateway's uid | none |
| the vendor APIs, outbound | the gateway dials each upstream's `base_url` host over the pinned dial (§7), adds the real key (§5), and reads reply headers of at most 64 KiB within 10 min. `Transport.Proxy` is nil, so `HTTPS_PROXY` is ignored (§2.8) | the `base_url` host, at answers that pass the address checks; an `unsafe_test_hosts` name at its fixed loopback addresses, with no lookup | HTTPS, whose TLS checks the `base_url` host; plain HTTP only for an `unsafe_test_hosts` name |
| the proxy's dials, outbound | TCP to an allowlisted `host:port`, at the checked answers only, in order, within one 10 s budget (§7) | the `proxy.allow` entries; never an LLM vendor host | bytes both ways; the proxy reads only the ClientHello |
| DNS, outbound | in-process lookups through `net.DefaultResolver`, each name rooted with a final dot (D48), for both kinds of dial | the resolvers the system's configuration names | DNS |
| interface addresses | read with `net.InterfaceAddrs` at each lookup, never cached, for the own-address check (D44) | the kernel | the box's addresses and their networks |

### 2.2 CLI
| Command | What it does | Output |
|---|---|---|
| `serve -config F` | Binds every listener before it serves any (D34). On SIGINT or SIGTERM it closes every listener, drains for at most 10 s, writes the suppressed counts, then the `stop` record (D35). On SIGHUP it reopens the audit log, then reloads the config file, all or nothing (D68, D69). | exit 0 after a signal; exit 1 once the last listener stops, or at a signal after one stopped (D30) |
| `check -config F` | Runs every config check (D50). It opens no log and binds nothing. | Any `WARNING` lines first, on stderr, then `config ok: N listeners, N proxy listeners, N proxy entries[, an admin socket]` on stdout. The first error prints one line and exits 1. |
| `mint` | A session key: `sk-ant-api03-`, 93 `crypto/rand` characters from a 64-letter alphabet, then `AA`: 108 characters. | the key |
| `forward -listen A -to unix:P` | Puts a Unix socket on the agent container's loopback. | none |
| `version` | `agent-gateway <v>`: `dev` unless the build sets `-ldflags -X main.version` (`results/docker-quickstart/20261130T194701Z/version.txt`). | one line |
| `audit verify F` or `audit verify F1 … Fn` | Checks the hash chain (D70). With one path, it reads the log's own old files, oldest first, then the log; with more, those files, oldest first. | `audit verify: ok: N records in N files, seq A to B; the last record's sha256 is H`; or the first break, named by file and line, quoting nothing of it, and exit 1 |

Any error prints `agent-gateway: <err>` and exits 1.

### 2.3 Model API (plain HTTP, D7)
| Route | Upstream | Notes |
|---|---|---|
| `POST /anthropic/v1/messages[?beta=true]` | `/v1/messages` | the key in `x-api-key` |
| `POST /anthropic/v1/messages/count_tokens[?beta=true]` | `/v1/messages/count_tokens` | |
| `POST /openai/v1/responses` | `/v1/responses` | `store` forced to `false`; the key in `Authorization: Bearer` |
| `POST /openai/v1/chat/completions` | `/v1/chat/completions` | `store` forced to `false` |
| `GET /openai/v1/models` | `/v1/models` | no body |
| `HEAD /anthropic/api/hello` | none | Claude Code's gateway probe: answered before auth, with no record |
| anything else | none | 404 `endpoint` |

- **Client auth:** the session key in `x-api-key` or `Authorization: Bearer`. It is never forwarded, and never scanned: it always holds the key (D4).
- **What goes upstream:** the vendor path on `base_url`, and the checked, gunzipped body. Only `Accept`, `Anthropic-Version` (a date), `User-Agent`, `X-Openai-Internal-Codex-Responses-Lite` (`true`) and the vendor's own beta header pass (D53). The gateway adds `Content-Type: application/json` on a POST, `Accept-Encoding: identity`, and the real key.
- **Refusal format:** the vendor's error envelope, plus `agent_gateway{id, ptr, what}` and the header `Agent-Gateway-Denial: what=<w> id=<id>`. `X-Should-Retry` is `true` only for 429 and 503 `body_slots` (D13). For an Anthropic URL image:
  ```
  HTTP/1.1 403 Forbidden
  Agent-Gateway-Denial: what=url_field id=gw_d69e308cf14ba147
  X-Should-Retry: false

  {"agent_gateway":{"id":"gw_d69e308cf14ba147","ptr":"/messages/0/content/0/source/url","what":"url_field"},"error":{"message":"agent-gateway url_field at /messages/0/content/0/source/url","type":"permission_error"},"type":"error"}
  ```

| Status | `what` |
|---|---|
| 400 | `field` with the vendor's wording; `beta_header` |
| 401 | `session` |
| 403 | `wrong_session`, `canary`, `url_field`, `server_tool`, `tool_type`, `block_type`, `source_type`, `model`, `max_tokens`, and `field` with no wording |
| 404 | `endpoint` |
| 408 | `read_timeout` |
| 413 | `body_bytes`, `decoded_bytes` |
| 429 | `session_requests` |
| 502 | `upstream` (its record's `name`: `auth`, `reflect`, `encoding`, `content_type`, `charset`, `timeout` or `unreachable`), `upstream_key`, `canary_reply`, `reply_bytes` |
| 503 | `body_slots`, `audit_unavailable` |

### 2.4 CONNECT proxy
- **Request:** CONNECT only. The head is at most 16 KiB and must arrive within 5 s (D31).
- **Auth:** the session key in `Proxy-Authorization`: the Basic password, or the user name when the password is empty, or a Bearer token (D8). A client gets it from the `HTTPS_PROXY` URL, as `examples/docker/agent-entry.sh` sets it. The saved probes are curl's, given that URL with `-x` (`results/docker-quickstart/20261130T194701Z/probes.out`); no run has sent npm, pip or go through the proxy yet ([#21]).
- **Success:** `200 Connection established`, then a byte relay. The proxy never terminates TLS.
- **Refusal:** a plain HTTP reply with `Agent-Gateway-Denial: code=<c>` and `{"error":{"code","message","type":"agent_gateway_denial","what"}}`, then the connection closes. A 407 carries `Proxy-Authenticate: Basic realm="agent-gateway"`.

| Status | `code` | `what` |
|---|---|---|
| 403 | `not_allowlisted`, `llm_vendor`, `non_public`, `wrong_session` | none |
| 403 | `sni_mismatch`, written inside the tunnel after the 200 | empty for another name; else `not_tls`, `no_sni` or `ech` |
| 405 | `plain_http` | none |
| 407 | `proxy_auth` | none |
| 429 | `session_conns` | none |
| 502 | `resolve_failed` | `no_such_name` or `unavailable` |
| 502 | `dial_failed` | `timeout`, `refused` or `blocked` |
| 503 | `too_many_conns`, `audit_unavailable` | none |

### 2.5 Admin socket
One JSON object per line, each way. A line is at most 64 KiB; a longer line or EOF ends the connection. There is no idle deadline, so a caller can keep one connection open. An unknown field or trailing data gets `{"ok":false,"error":"bad request"}`. A reply names a value only by its index, never by the value (D45).

| Op | Request fields | Reply |
|---|---|---|
| `hello` | none | `{"ok":true,"proto":1,"version":…,"features":[…],"test_hosts":n}`. `features` holds `admin`, `body_shares` and `own_addrs`; `session_sockets` with `session_dir`; `deny_bounds` with `session_dir` and `audit_max_bytes`. No feature names policies: on a gateway without them, an add that names one gets `bad request` and adds nothing (D67). |
| `session.add` | `name`, `key`, `canaries`, `ttl_s`, `policy` | `{"ok":true}`. The same values again, the policy too, are a no-op ack; the same name with another policy is a taken name (D67). With `session_dir`, the ack comes only after both sockets listen. |
| `session.revoke` | `name` | `{"ok":true}`, also for an unknown name. The sockets, and every connection they took, close before the ack. |
| `session.list` | none | `{"ok":true,"sessions":[{"name":…,"expires":…}]}`; `expires` only with a TTL |

Error texts: `bad request`; `unknown op`; `the gateway is stopping`; `ttl_s: want 0 (no expiry) to 2592000`; `policy: want the name of one of the config's policies`, which never quotes the name; a name outside `^[a-z0-9-]{1,48}$`, or one already taken; a value that is not 24 to 512 URL-safe characters, is used twice, or is a real key; `session <name> is in the config file`; `session <name>: its sockets: <error>`.

### 2.6 Config file
One JSON object. Unknown fields are refused (D10). No field holds a real key. On SIGHUP, `serve` reads the file again, with `check`'s checks, and applies `sessions`, the policies they name, `policy`, `proxy.allow` and every cap but `max_conns` and `session_sockets_conns`. A change to any other field, `policies` too, refuses the whole reload, and the error names the field, never its value (D68).

| Field | Default | Rule |
|---|---|---|
| `listen` | none; required unless `admin_listen` is set | `unix:/absolute/path` or a loopback IP literal with a port; `localhost` refused (D11); a listener named twice across both lists refused (D49); a Unix path at most 103 bytes on macOS and 107 on Linux ✓ (`syscall/ztypes_*.go`, `RawSockaddrUnix`) (D50) |
| `proxy_listen` | `[]`, no proxy | as `listen` |
| `metrics_listen` | `[]`, no metrics | as `listen` (D71) |
| `socket_mode` | `"0600"` | an octal string; owner write required, group write with any group bit, no other bits (D11, D50) |
| `audit_log` | required | the log's path |
| `audit_max_bytes`, `audit_keep` | 0 and 0: no rotation | 1 MiB to 1 GiB; keep 1 to 1000, and only with `audit_max_bytes` (D43) |
| `upstreams.<vendor>.base_url` | `https://api.anthropic.com`, `https://api.openai.com` | https; a host name of two labels or more in ASCII, never an IP literal (D50); plain http only for an `unsafe_test_hosts` name (D12) |
| `upstreams.<vendor>.key_env`, `.key_file` | none | exactly one. An empty key logs a WARNING, and that vendor's requests get 502 `upstream_key`. |
| `sessions[]`: `name`, `key`, `canaries`, `policy` | none; at least one unless `admin_listen` | name non-empty and unique; only a session added over the admin socket must match `^[a-z0-9-]{1,48}$`, and both kinds share one name space (D45); key and decoys 24 to 512 URL-safe characters, each used once, none a real key (D10); `policy` names one of `policies`, and none means `policy` (D67) |
| `admin_listen`, `admin_uids` | none | Unix only; uids required (D45) |
| `session_dir`, `relay_uids` | none | clean, absolute, at most 43 bytes; needs `admin_listen` (D51) |
| `deny_prefixes` | `[]` | CIDR prefixes that every pinned dial refuses (D44) |
| `unsafe_test_hosts` | `{}` | name to loopback addresses, with no DNS and no check; one WARNING per name (D12) |
| `policy.server_tools` | `[]` | families: `web_search`, `web_fetch`, `code_execution`, `tool_search`, `advisor`, `file_search`, `code_interpreter`, `image_generation`, `computer_use` |
| `policy.url_images`, `.url_documents`, `.mcp_servers` | `false` | each opens one refused shape |
| `policy.models` | the built-in list: 15 Anthropic and 20 OpenAI models, each with its max output tokens | replaces the list; must name a model of a configured vendor, so `{}` is refused (D50) |
| `policy.extra_betas` | `[]` | betas beyond the built-in 16 |
| `policies` | `{}` | more policies by name, each with the fields of `policy` and the same checks; each is whole and takes nothing from `policy`; an empty name is refused (D67) |
| `caps.*` | below | each has a most: 1 GiB for bytes, 86400 s, 1048576 for counts (D33) |
| `proxy.allow` | `[]` | exact `host:port`; an ASCII host name of two labels or more; no IP literals or wildcards |
| `proxy.require_session` | `true` | `false` logs a WARNING (D8) |
| `proxy.nat64_prefixes` | `[]` | /32, /40, /48, /56, /64 or /96 (D32) |

| Cap | Default | Bounds |
|---|---|---|
| `max_body_bytes` | 32 MiB | a body, as sent and gunzipped |
| `max_reply_bytes` | 64 MiB | a reply |
| `max_bodies` | 6 | bodies read and checked at once; a session holds at most half (D22, D52) |
| `body_timeout_s` | 60 | a body's read time; also the server's `ReadTimeout` (D25) |
| `max_conns` | 64 | connections per model-API listener; keyed connections across the proxy's listeners (D31) |
| `session_requests` | 8 | a session's model requests in flight |
| `session_conns` | 32 | a session's tunnels |
| `proxy_idle_s` | 300 | a tunnel with no byte either way (D29) |
| `session_sockets_conns` | 512 | connections across every session socket (D51) |
| `reply_idle_s` (designed, milestone 4) | 300 | a reply that moves no byte; 0 takes the default, as for every cap, and more than 86400 is refused |

Fixed limits: JSON depth 64 and 262,144 values; request headers 64 KiB within 30 s; keep-alive idle 2 min; reply headers 64 KiB within 10 min; an SSE line or event 4 MiB; the dial budget 10 s; a slot wait 5 s; a proxy head 16 KiB within 5 s; an admin line 64 KiB.

### 2.7 Audit records and log lines
Each record is one JSON line with `type`, `ts` (UTC, to the millisecond), `seq`, one more than the line before, and `prev`, the hex SHA-256 of that line without its newline: 64 zeros where a chain starts (D70). A request body appears only as its SHA-256 and length.

| `type` | Written when | Fields |
|---|---|---|
| `start` | `serve` starts | `version`, `listeners`, `proxy_listeners`, `admin` |
| `stop` | `serve` stops | none |
| `llm`, allow | before the vendor dial | `id`, `session`, `vendor`, `endpoint`, `model`, `stream`, `server_tools`, `body.sha256`, `body.len` |
| `llm`, deny | a refusal | `id`, `status`, `what`, `vendor`; when known `endpoint`, `session`, `ptr`, `name`, `socket`. Past the quota: `decision` and `suppressed` only. |
| `llm_end` | the reply ends, or the agent leaves | `id`, `session`, `status`, `outcome`, `bytes`, `ms` |
| `alert` | a reply refused for the real key or a canary in its headers or buffered body (`reflect`, `canary_reply`); a stream cut for those, for its size (`reply_bytes`) or an event's (`event_bytes`), or for an event with two readings (`event_lines`); another session's value on a session socket. A buffered reply over `max_reply_bytes` gets 502 `reply_bytes` and no alert. | `id`, `session`, `reason`, `where`. A `wrong_session` alert has no `session`: on `gw.sock` it holds `id`, `reason`, `where` (`gw.sock`), `socket`, `owner` and `live`; on `proxy.sock`, the same with no `id` |
| `connect`, allow | after the pinned dial, before any tunnel byte | `session`, `entry`, `addr` |
| `connect`, deny | a proxy refusal | `code`; when known `entry`, `what`, `socket`; no `entry` that holds a key or a canary (D65). Past the quota: `suppressed`. |
| `connect_end` | a tunnel closes | `session`, `entry`, `up`, `down`, `ms` |
| `session_add`, `session_revoke` | the admin socket changes a session | `session`, `uid`; on an add, `ttl_s`, and `policy` when the add names one (D67) |
| `session_expire` | the sweep ends a session past its TTL | `session` |
| `reload` | each SIGHUP, after the reopen | `outcome`: `applied`, with `sessions` and `proxy_entries`, or `refused` (D68) |
| `suppressed` | each second a session's sockets pass a bucket, and at a revoke, a TTL's end or the stop | `socket`, `n`; `of: "alerts"` for the alerts' bucket |
| `audit_redacted` | a record held a forbidden value | `of`, the replaced record's type |

`llm_end` outcomes: `ok`, `upstream_auth`, `reflect`, `canary_reply`, `encoding`, `content_type`, `charset`, `reply_bytes`, `event_bytes`, `event_lines`, `upstream_read`, `upstream_cut`, `client_gone`.

stderr lines: `WARNING` at start; `DENY` per refusal; `ALERT` per alert; `DENY suppressed=` and `proxy: DENY suppressed=` for counted floods; `audit: rotated <path>`, which names the dropped file and its size; `admin: refused peer uid …`; `<socket>: refused peer uid …`. An upstream error's text appears only if it holds no secret (D55).

The audit log, the reload and the metrics add these (D68 to D71): `audit: opened <path> at seq <n>, sha256 <hash>` at start, and `audit: closed <path> at seq <n>, sha256 <hash>` at stop, so a change made while the gateway is stopped shows as a start that does not repeat the stop; `audit: reopened <path>`, or `audit: reopen <path>: <err>; every record fails until it opens`; `audit: cut <n> bytes off the end of <path>, a line not written whole`; `reloaded <path>: <n> sessions in the file, <n> proxy entries`, or `reload refused, and the config before it stays: <err>`; `metrics on <addr>`; and, at a scrape, `metrics: sessions left out, since each one's name holds a secret value: <n>`.

### 2.8 Environment and harness
- **The gateway** reads the variables that `key_env` names. Its vendor transport sets no proxy function, so `HTTPS_PROXY` in its environment is ignored.
- **The agent side** (`examples/docker/agent-entry.sh`): `ANTHROPIC_BASE_URL=http://127.0.0.1:18120/anthropic`; `HTTPS_PROXY=http://agent:<session key>@127.0.0.1:18121`; `NO_PROXY=127.0.0.1,localhost`; `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` and `DISABLE_UPDATES=1`. The agent image holds Claude Code only: no run has put Codex in a container. On the host, `scripts/e2e-cli.sh` gives Codex a model provider with `base_url` `http://127.0.0.1:<GW_PORT>/openai/v1`.
- **Scripts:** `CLAUDE` and `CODEX` name the CLIs; `GW_PORT`, `PROXY_PORT` and `UP_PORT` default to 18120, 18121 and 18129; `E2E_ANTHROPIC_KEY` and `E2E_OPENAI_KEY` hold fake keys. Docker build args: `GATEWAY_IMAGE`, and `CLAUDE_CODE_VERSION=2.1.333`.
- **`fake-upstream` flags:** `-listen` (127.0.0.1:18129), `-keys vendor=key,…`, `-log`, `-record`, `-placeholder`. Designed: `-script F`, to answer from a script of replies (milestone 6). `-log` and `-record` keep requests only, and the gateway's `llm_end` record keeps a reply's status, outcome, bytes and time, so nothing records a reply's shape today. Designed: a loopback relay between a CLI and the gateway that keeps each reply's header names, content type and SSE event types, with no values, for the owner's run (milestone 6).

## 3. Schema (`internal/schema`)
- **One closed schema per endpoint.** Each object in a request has a fixed key set, and so does each block, item and tool type. An unknown field or beta gets 400 with the vendor's own wording (D13). Claude Code retries without a refused beta: measured, 4 betas refused, and Claude Code still exited 0 (`results/e2e-cli/20261201T060846Z/summary.txt`). No saved run shows it retry without an unknown field; the one field refusal on record, Codex 0.172.0's `defer_loading`, ended in exit 1 (`results/e2e-cli/20261201T002529Z-codex-defer_loading-refused/summary.txt`).
- **Always refused:** `container`, `previous_response_id`, `conversation`, `background` and `prompt`, and `mcp_servers` unless `policy.mcp_servers` opens it (`never`). `store` is forced to `false` on OpenAI bodies, so the vendor keeps nothing that a later request could name (`results/schema/server-tool-config/after.txt`). No saved run shows the five refused: `TestValidate` covers `container`, `previous_response_id` and `background`, and no test yet `conversation` or `prompt`.
- **No vendor-side fetches.** The URL keys `url`, `image_url`, `file_url` and `file_id` are refused at any depth, with 403 `url_field`. A `url` or `image_url` that starts with `data:` passes. `policy.url_images` opens an image's `url` source, `input_image`'s `image_url` and the `url` in a Chat `image_url` part; `policy.url_documents` opens a document's `url` source and `input_file`'s `file_url` (`urlAllowed`). No policy opens a `file_id` that a client sends. One passes only inside the replayed output of a server tool whose family the policy allows, since the URL scan skips those replays (`urlScan`). An Anthropic source is only base64, text or a URL, never a file. In the Docker quickstart, a URL image got 403 (`results/docker-quickstart/20261130T194701Z/probes.out`).
- **Server tools open by family.** A server tool passes only if `policy.server_tools` names its family; else 403 `server_tool`. `policy.mcp_servers` opens Anthropic's `mcp_servers` and its `mcp` tool family, and nothing on OpenAI. It once opened OpenAI's hosted `mcp` tool too, with its `server_url` and headers forwarded as sent; now that tool gets 403 `server_tool` (`results/schema/openai-mcp/summary.txt`, [#35]).
- **Codex's client `tool_search` is admitted** in the shape Codex 0.172.0 sends: `type` `tool_search`, `execution` `client`, a `description` and `parameters`, and no other key (`clientSearchObj`; `internal/schema/testdata/replay/03-codex_exec.json`). Codex runs that search itself, so the vendor fetches nothing (D14). A search item with no `execution` is refused (D46). A Responses tool may say `defer_loading` (D47): without it, Codex exited 1 (`results/e2e-cli/20261201T002529Z-codex-defer_loading-refused/`).
- **Each server-tool family's replay has a closed schema of its own** (D26). A client type is checked as the client's first. The shapes follow openai-python `ResponseInputItemParam` at `d46cf5b` and anthropic-sdk-typescript `BetaContentBlockParam` at `3ece9e3`. Evidence: `results/schema/turn2-replay/`.
- **`tool_choice.tools` is a tools list,** checked like the body's own, and the URL scan skips a client tool's schema only at its own positions (D27). Names-only references there would refuse an allowed server tool, so that option was rejected. Evidence: `results/schema/tool-choice/`.
- **An allowed server tool's config names no vendor-side state** (D28). A container must be new (`{"type":"auto"}`). Container ids, `file_ids`, `files`, `container_id` and `vector_store_ids` are refused, so `file_search` can search no vector store today. Evidence: `results/schema/server-tool-config/`.
- **`max_tokens` is capped** through the model list's max output tokens (D3). Pricing, budgets and the spend ledger are left out (§15).
- **JSON caps hold while the tree is built** (D66). `decodeLimited` reads the body once: it counts depth (64) and values (262,144) as it builds the tree, so no tree grows past them, and it refuses a repeated key. The token walk and decode it replaced stay as an oracle: `FuzzDecodeOracle` ran 38 million inputs in 3 min with no difference (`results/schema/one-pass/fuzz.txt`).
- **A policy per session** (D67). `policies` names more policies, each whole. A session names one by `policy`, in the config file or in `session.add`, and every other session gets `policy`. The admin caller only picks among the config's policies, so it can open nothing the config does not. A session's policy picks its betas too. `web_search` opened for one session passes for it and gets 403 `server_tool` for another, for config and admin sessions (`results/session/policy/`). Limits: a policy covers the model API only, and the proxy's allowlist and the caps are the same for every session; an added session keeps its policy until it ends, and a config session until a reload gives it another (D68); no e2e run covers a named policy. A request takes its policy once its body is in, from the session its key finds then, so a reload's policy holds for every body that comes after it (D68; `TestReloadPolicy`, `TestStoreReloadPolicy`, `results/config/reload/merge-104/`).
- **Evidence:** the replay corpus, 5 recorded requests in `internal/schema/testdata/replay/`, passes the default policy on every `go test` (`TestReplay`). `TestReplayPins` ties it to the CLI versions in `scripts/e2e-cli.sh`, and to the pins CI's `e2e` job reads (D62). `FuzzValidate` ran 3,747,281 inputs in 61 s with no failure (`results/schema/fuzz-validate/fuzz.txt`). Tests: `TestValidate`, `TestPolicyOpens`, `TestClientToolSearch`, `TestReplayTurn2`, `TestToolChoice`, `TestServerToolConfig`, `TestSessionPolicy`, `TestParsePolicies`, `TestAdminPolicy`.
- **What it can't see.** A field that a vendor adds later gets a 400 on the next turn (D26). With `code_interpreter` allowed, a later turn names its `container_id`, and OpenAI may reuse an active container named in the context (D28).
- **Designed (v1).**
  - Milestone 4's gate checks `web_search` for session A only again after a reload, through the binary. Today only unit tests show the reload's policy in force (above).
  - Each of the 4 betas that Claude Code 2.1.333 sends and the gateway refuses will be admitted with its fields, or refused with a written reason (milestone 6). The 4 are `per-turn-control-2026-07-01`, `mid-conversation-tool-changes-2026-07-01`, `thinking-token-count-2026-05-13` and `advanced-tool-use-2025-11-20` (`results/e2e-cli/20261201T060846Z/audit.jsonl`).
  - The replay corpus will grow from 5 requests to at least 20, from the vendors' SDKs and more CLI turns (milestone 6).
  - `TestCompatGolden` will fail when a config field, admin op, audit field, refusal code or CLI flag is renamed or removed (milestone 6).

## 4. Canary and reflect scanners (`internal/canary`, `internal/gateway/reflect.go`)
- **The session key is the first canary** (D4). It is exactly what an agent that tries to leak "its API key" would send. More decoys go in `canaries`: a fake `GITHUB_TOKEN`, a `.netrc` password.
- **A request hit is refused, not only alerted** (D5): 403 `canary`, and the vendor gets nothing. A reply hit is 502 if found before the head goes out; later, the stream is cut. Bytes before the match may already have reached the agent. That is acceptable for a canary, which is the agent's own value: the detection is what matters.
- **Five views:** raw (bytes outside `A-Za-z0-9_-` dropped), lines numbered as `cat -n`, `nl` and `grep -n` number them, the text column of an `xxd` or `hexdump -C` dump, base64 in both alphabets at each of its 3 byte offsets, and hex in either case.
- **JSON-unescaped forms** (D6, D38, D40). The request body is scanned as sent, and decoded once and twice. A buffered reply gets the same. A stream is also read as the client joins it (§6).
- **One pass for every canary** (D57, D66). A `canary.Set` reads each write once, in 64 KiB pieces. Each view that needs one reads a piece in a loop of its own while the piece is in the cache; a view that would keep the raw view's bytes reads nothing and is searched with it (D66). Each view is then searched once for every canary's patterns, by 8-byte grams. Once its buffers have grown, a write allocates nothing (`TestSetOnePass`). The old scanner stays as the oracle: `FuzzOracle` ran 3,264,556 inputs in 3 min with no difference after D57 (`results/canary/one-pass/fuzz.txt`), and 2,435,970 after D66 (`results/canary/speed/fuzz.txt`).
- **The hex view keeps one byte more,** for a `0x` cut between its `0` and `x` by a write or a 64 KiB piece. Without it, the session key's hex at offset 65535 reached the vendor (`results/canary/one-pass/hex-tail.txt`).
- **The reflect matcher** finds the real key raw, in contiguous base64, percent-encoded, and in hex of either case. It also runs a canary scanner of the key for the other forms: wrapped base64, spaced hex, the key split by other bytes (D39). Only the raw and contiguous forms are held back in a stream. The extra scan makes a 1 MiB buffered reply take 1.2 to 1.8 times as long, and a stream 1.1 to 1.4 times, at load 42 (`results/gateway/reflect-forms/bench.txt`).
- **Speed today.** After D66, request checks of a 16 MiB body ran at 330.0 to 366.1 MB/s (47.5 to 52.7 ms) at load average 14 to 21; 8 KiB took 41 to 44 µs, and 1 MiB 3.2 to 3.4 ms (`results/bench/gateway-20261201T071858Z.txt`). Before D66, at load 10 to 19, they ran at 62.5 to 74.9 MB/s (`results/bench/gateway-20261201T060339Z.txt`). The benchmark body is prose with only `\\` and `\n` escapes, so each view skips all it can. 16 MiB of this repo's Go source makes every view read: 127.9 to 145.8 MB/s, short of 200 (`BenchmarkRequestChecks/source-16384KiB`, `results/bench/gateway-20261201T084325Z.txt`). These runs were on #10's branch, on the shared M5 Pro, before its merge as `6a958c7`. Limits: the JSON-unescaped forms are still built whole, up to two copies of a body (D66).
- **Evidence:** `TestScanForms`, `TestScanTools` (runs the real `cat`, `nl`, `grep`, `rg`, `xxd` and `hexdump`), `TestScanStream`, `TestScanReset`, `TestScanLarge`, `TestOracleLarge`, `FuzzScan`, `TestMatcher`, `FuzzMatcher`, `TestRequestCanary`, `TestRequestCanaryDump`; `results/canary/separators/`, `results/gateway/hex-reflect/`, `results/gateway/double-escape/`.
- **What it can't see.** A cipher, compression or a reversed string. Other letters or digits between a canary's pieces, such as the file name `grep -n` prints before each line of several files. Another session's key or decoys: a scan looks for its own session's values only (§12). A real key with bytes outside the canary alphabet is found only whole.
- **Designed (v1).** Milestone 9 runs `BenchmarkRequestChecks` again at the release candidate's commit, and gates `16384KiB` at 200 MB/s on the M5 Pro; `source-16384KiB` is reported, not gated (§14).

## 5. Request path (`internal/gateway`, `cmd/agent-gateway`)
- **Per request,** in this order; the first step that fails answers the agent, and the vendor gets nothing:
  1. *Connection cap.* Each listener has `caps.max_conns` slots (64); more connections wait in the backlog. A slot is taken at accept and given back at close.
  2. *Route.* One of the routes in §2.3. Anything else gets 404 `endpoint`. `HEAD /anthropic/api/hello` is answered here, with no record.
  3. *Session.* `Store.Find` looks the key up by its SHA-256 and confirms it in constant time; only a live session matches. A miss gets 401 `session`. On a session's own `gw.sock`, another session's key or canary gets 403 `wrong_session` and an `alert` (D51).
  4. *Slots.* A session has `session_requests` (8) in flight; past that, 429 `session_requests`. Then the session's share of the body slots (half of `max_bodies`, at least 1) and a body slot, within 5 s, or half the body timeout if that is shorter; past that, 503 `body_slots` (D22). A session's share is made at its first request (D45).
  5. *Body caps.* Past `max_body_bytes` as sent or gunzipped: 413 `body_bytes` or `decoded_bytes`. Past `body_timeout_s` from arrival: 408 `read_timeout`. A body that can't be read: 400 `field` at `/` (D54).
  6. *Checks.* `schema.Validate` and the canary scan run under the body slot (D52); `schema.CheckBetas` runs after the slot is given back. Each takes the policy of the session the key finds once the body is in, or `policy` if it names none (D67, D68). The verdicts go canary first, then beta, then schema (D23). So a canary used as a JSON key name or a beta gets 403 `canary`, never a refusal that would quote it.
  7. *Vendor key.* No real key for the vendor: 502 `upstream_key`.
  8. *Session again.* The key must still find a live session. A revoke, a TTL or a reload that ended it while the body came gets 401 `session`, and the vendor gets nothing (D68, `TestSessionEndsDuringBody`).
  9. *Allow record.* The `llm` allow record. If the write fails: 503 `audit_unavailable` (D15).
  10. *Key injection.* Only the headers in §2.3 go up, with the vendor's own beta header, the one checked (D53), and the real key.
  11. *Pinned dial.* A rooted lookup, every answer checked, and a dial only to those addresses within 10 s (§7). A failure: 502 `upstream`.
- **A refusal before the session is known is bounded** (D21, D25). It closes the connection and ends its read deadline, so a held-back body keeps no slot. Past 10 at once and then 10 a second, such refusals get no record of their own; one `llm` record a second counts them in `suppressed`, from a token bucket (D59). A known session's refusals are never suppressed, so a flood can't hide its canary refusal (`TestSessionDenyNotSuppressed`). One connection that pipelined `GET /x` wrote 4,134,265 audit bytes and 2,153,249 stderr bytes in 1 s before; 1,980 and 1,059 after (`results/gateway/deny-flood/`).
- **A session holds at most half the body slots** (D22). One session's 6 trickling bodies held every slot, and another session's request waited 2.703 s; after the share, 3 ms (`results/gateway/body-slots/`).
- **The body slot bounds the canary scans too** (D52). Before, the costliest check ran after the slot was given back, so `max_bodies` 1 let 4 requests of one session scan at once (`results/gateway/body-cap-scan/`).
- **No `WriteTimeout`:** it would cut a long stream. `ReadTimeout` is `body_timeout_s`, a last bound for any body no handler reads, and `readBody` lifts it for the reply (D25). `net/http` drains up to 256 KiB of an unread body before it reuses or closes a connection ✓ (`net/http/server.go`, `maxPostHandlerReadBytes`). So a refusal before the body is read also ends the read deadline, and the drain fails at once.
- **A refusal never quotes a secret** (D23). It quotes the request only in the vendors' grammar: a beta name, a type name, a `ptr` from the request's own key names. A `ptr`, name or wording that `audit.Log.Holds` finds a secret in is left out (`results/gateway/ptr-leak/`).
- **Each vendor gets only its own beta header,** and every POST goes as `application/json` (D53). Before, either vendor got both beta headers, with only one checked (`results/gateway/cross-vendor-beta/`).
- **An agent that leaves ends as `client_gone`,** with no log line and no reply: the connection is aborted (D54). So no agent can make the gateway write `DENY` lines by leaving.
- **Metrics on a Unix socket or loopback** (D71). `metrics_listen` serves Prometheus text on `GET /metrics`: requests by vendor and endpoint, refusals by `what`, upstream status and time to the head, reply bytes, slot waits, proxy refusals by `code`, open tunnels, and each live session's requests, refusals and tunnels by its name. A label holds only a word of a closed vocabulary, a status code or a session's name; a name that holds a forbidden value is left out, with a stderr line that counts them. A stream cut after its 200 counts as a refusal, by its alert's reason. With 64 sessions and 128 tombs, a scrape took 78 to 120 µs at load 36 to 38, once names are checked only when the forbidden values change; it took 5.3 to 7.1 ms before (`results/metrics/review/bench.txt`). The e2e run's scrape counted 9 requests and 4 refusals, as its audit records do, and held no key (`results/metrics/`, `results/e2e-cli/20261201T072322Z/`).
- **What it can't see.** The gateway checks a request's shape and its own session's values. Any other text, another secret the agent read included, goes to the vendor as prompt text.
- **Evidence:** `TestForward`, `TestRefusals`, `TestCaps`, `TestCapsStreamOutlivesBodyTimeout`, `TestBadChunkDenied`, `TestSessionRequests`, `TestCanaryScanUnderBodyCap`, `TestBodySlotWait`, `TestCrossVendorBetaDropped`, `TestAuditDown`, `TestDenyFloodBounded`, `TestSessionEndsDuringBody`, `TestReloadPolicy`; `results/gateway/withheld-body/`, `results/gateway/cap-coverage/`, `results/gateway/panic-slot/`.
- **Designed (v1).**
  - A model-API connection will take a `max_conns` slot only after its headers and key. Connections that wait for headers, or hold no valid key, will share a pool of their own, as on the proxy (D31), and each session's idle connections will have a cap (milestone 5). Today 64 keyless connections that never finish their headers hold every slot, 30 s at a time (docs/wiki/Configuration.md, Open bugs). One session's 64 idle keep-alive connections hold them for 2 min, since a slot comes back only at close (`cmd/agent-gateway/main.go`, `limit` and `httpServer`). Gate: with 1,000 such connections, another session's request is served within 100 ms.

## 6. Reply relay (`internal/gateway`)
- **Per reply,** in this order:
  1. *Auth failure.* An upstream 401 or 403 becomes 502 `upstream` (`name=auth`), with no vendor byte, and `llm_end` `upstream_auth`.
  2. *Header scan.* The upstream's `Agent-Gateway-*` headers are dropped. Every other header, its name too, is scanned sorted by name, as the agent gets them: as `name: value` lines, the names alone and the values alone (D56). The real key gets 502 `upstream` (`reflect`); a canary gets 502 `canary_reply`. Both raise an `alert`.
  3. *Encoding.* `Content-Encoding` must be absent or one `identity`, and `Content-Type` must name one type. A charset must be `utf-8`. Else 502 `upstream` (`encoding`, `content_type` or `charset`) (D56).
  4. *Headers out.* All pass except the hop-by-hop ones, `Content-Length` and `Set-Cookie`.
  5. *Buffered reply:* a 2xx to a request without `stream: true`, or any other status. It is read whole, up to `max_reply_bytes` (502 `reply_bytes`). The reflect matcher and the canary scanner read it as sent and JSON-unescaped. Then it must be UTF-8 with no NUL, since Python's `json.loads` reads bytes with NULs as UTF-16 or UTF-32 (D56). So a reply that holds a key and a NUL gets `reflect` or `canary_reply`, with an alert, not `charset`.
  6. *Stream:* a 2xx to a request with `stream: true`, read as SSE whatever its type. The status line goes out first. Each read is checked before it passes.
- **The request's `stream` picks the checks, not the reply's type** (D37). An SDK that asked for a stream parses SSE whatever the type, and one that did not parses JSON.
- **Only whole events go out** (D37). A line ends at CR, LF or CRLF, and an event's `data:` lines join with LF, as the SSE spec says. A client acts on an event only at its end too.
- **The joined view** reads the deltas as the SDKs join them: Anthropic `text`, `partial_json` and `thinking`; OpenAI Responses `delta`; Chat `choices[].delta`; and the text a start event opens a block with (D6, D37). It holds at most 4 MiB; past that the stream is cut (`event_bytes`). An event that reads as one text joined and another line by line is cut too (`event_lines`). The view is checked as the client reads it, and decoded once more (D38).
- **Each event is checked with its JSON escapes decoded once and twice,** by the reflect matcher and a canary scanner, before it goes out (D40). Before, a `\u`-escaped real key in an `error` or `message_start` event reached the agent whole (`results/gateway/escaped-sse-event/`).
- **An escape split across two deltas is decoded** (D60). A tool joins its `partial_json` or arguments deltas, then decodes the JSON, so one escape may span two reads. The view keeps an escape still open at the end of a read's text and decodes it with the next read's, or as it stands at the stream's end. Before, the real key or a canary that held `-`, `s` or `\n`, with the escape split across two reads, reached the agent whole in 22 cases of 22; now each is cut with nothing passed (`results/gateway/split-escape/`). A Chat call's `name` counts in the view only in a delta with no arguments text.
- **A line that starts with a BOM cuts the stream** (D64), as `event_lines`. Claude Code and the TypeScript SDKs drop one BOM at a line's start, and the Python SDKs keep it, so an upstream could split a key between the two readings (`results/fuzz/review/bom-e2e.txt`).
- **Hold-back.** While the raw matcher or the joined text ends in what could start the real key, or the joined text ends in an escape still open (D60), nothing more goes out. If the next event completes the key, the stream is cut, and the held bytes never reach the agent (`TestStreamHeldThenReleased`; `results/gateway/sse-partial-line/`). Canary scans hold nothing back (D5).
- **A cut** writes an `alert` and the `llm_end` record, then aborts the connection (`http.ErrAbortHandler`), so the agent's read fails.
- **A stream that breaks upstream breaks for the agent too** (D36). Before, `net/http` ended the agent's chunked reply cleanly, so a client could take a tool call cut off at `rm -rf /` for a whole one (`results/gateway/upstream-cut/`). Now it ends as `upstream_cut`, and held bytes stay held.
- **Evidence:** `TestReplyChecks` (both vendors, buffered and streamed), `TestUpstreamAuth`, `TestStreamHeldThenReleased`, `TestStreamLongLine`, `TestUpstreamCutErrors`, `TestUpstreamErrorNotLogged`, `TestSSEText`, `TestUnescapeJSON`; `results/gateway/sse-framings/`, `results/gateway/sse-partial-line/`, `results/gateway/two-content-encoding/`, `results/gateway/relay-coverage/`, `results/gateway/upstream-auth/`. Reply checks after D66 ran at 96.25 to 103.40 MB/s buffered and 32.03 to 34.42 MB/s streamed, on a 1 MiB reply at load 14 to 21 (`results/bench/gateway-20261201T071858Z.txt`).
- **What it can't see.** The joined view holds one text, in arrival order, while an SDK keeps each content block's, choice's and field's text apart (D37). So text the SDK keeps apart, put between two parts of a key, hides it from the view: another block's delta, a `refusal` between `content` deltas, an unknown event. Vendors send one block at a time, so it takes a broken or hostile upstream. A value split across two Chat call names, the second beside arguments, hides from the view the same way; a server sends a call's name whole, in its first delta (D60). A surrogate pair split between two reads decodes as two U+FFFD, not as its one rune; no key or canary holds one, since they are ASCII (D60).
- **Designed (v1).**
  - A reply that moves no byte for `caps.reply_idle_s` (default 300 s) will be aborted within 1 s after it, with `llm_end` `upstream_idle`, and give its request slot back (milestone 4). Today the vendor transport waits up to 10 min for a reply's headers, then sets no deadline on the body (`internal/egress/dial.go`, `Transport`). Anthropic sends `ping` events in a quiet stream, so an idle cap of minutes cuts only a dead one.
  - A loopback relay will record each reply's header names, content type and SSE event types, with no values, in the owner's real-key run, and the stand-in will send them (milestone 6). Nothing records them today: `llm_end` keeps a reply's status, outcome, bytes and time only.

## 7. Egress and the CONNECT proxy (`internal/egress`)
- **Per CONNECT,** `Proxy.serveConn`:
  1. *Head:* one request, at most 16 KiB, within 5 s. At most `max_conns` connections wait for their heads at once; a new one closes the one that has waited longest (D31).
  2. *Auth:* the session key, or 407 `proxy_auth`. On a session's own `proxy.sock`, another session's value gets 403 `wrong_session` and an `alert` (D51).
  3. *Connection cap:* `max_conns` keyed connections across the proxy's listeners, or 503 `too_many_conns`. A connection takes its slot only after its key checks out (D31).
  4. *Method:* CONNECT only, or 405 `plain_http`.
  5. *Target, vendor, allowlist:* an exact `host:port` entry, or 403 `not_allowlisted`; an LLM vendor host gets 403 `llm_vendor` (D9).
  6. *Tunnel slots:* `session_conns` per session, or 429 `session_conns`.
  7. *DNS check of every answer:* a rooted lookup in-process; one non-public answer refuses the whole name, 403 `non_public`. A lookup that fails gets 502 `resolve_failed` (D9, D48).
  8. *Pinned dial:* only the checked addresses, in order, within one 10 s budget, or 502 `dial_failed`.
  9. *Audit:* the `connect` allow record. If the write fails: 503 `audit_unavailable`, and the open TCP connection closes before any tunnel byte.
  10. *First record:* after the 200, a TLS ClientHello whose SNI is the CONNECT host, and a second one if the server asks for a retry (D20). Else 403 `sni_mismatch`, written into the tunnel.
  11. *Tunnel:* bytes both ways, until `proxy_idle_s` passes with no byte either way (D29).
- **CONNECT only, with the session key** (D8), which a client takes from the `HTTPS_PROXY` URL. Every saved probe of it is curl's, with a stand-in as the registry; npm, pip and go first run through the proxy in the owner's run ([#21], milestone 6). `require_session: false` turns the key off and logs a warning; keyless connections then share `max_conns` slots of their own (D31).
- **Every answer must be public** (D9, D32, D44). IPv6 is public only in `2000::/3`, or under NAT64 with a public IPv4 inside (D32). The box's own addresses, the networks of its global ones (an IPv6 network counts as at least its /64), and `deny_prefixes` are refused (D44). The interfaces are read at each lookup, since SLAAC, DHCP and VPNs change them. The address and the check's name go to stderr only, never to the agent, which would learn the box's addresses (`results/egress/own-addrs/`, `results/egress/ipv6-check/`). The cloud metadata address, 169.254.169.254, is refused as any other private address, and a CONNECT to an LLM vendor gets 403 `llm_vendor` even when allowlisted (`results/egress/non-public/`).
- **A lookup is rooted** (D48). A rooted name is tried alone ✓ (`net/dnsclient_unix.go`, `nameList`), while a bare one is tried with the resolv.conf search list, after the name with the default `ndots:1` ✓ (`net/dnsconfig_unix.go`, `dnsReadConfig`). So a search domain's wildcard can't answer for an allowlisted host (`results/egress/rooted-dns/`).
- **The SNI must be the CONNECT host,** also after a HelloRetryRequest. OpenSSL's server picks its site again by the second ClientHello's name (`results/egress/sni/hrr-openssl.txt`). An Encrypted ClientHello is refused: its outer name proves nothing about the inner one. The parser is new, since crypto/tls exports none. `FuzzHelloSNI` ran 2,143,330 inputs in 91 s (`results/egress/sni/fuzz.txt`). The SNI is never logged: the agent picks it.
- **Every tunnel must carry TLS** (D20). An entry such as `:80` or SSH on `:22` can't work. Plain HTTP would need a Host-header check, which is not in v1.
- **A reload's allowlist applies from the next CONNECT** (D68). A CONNECT reads the allowlist and the idle timeout when its request comes, so a tunnel open stays open though a reload took its entry off (`TestReload`).
- **A tunnel is idle only when no byte moves either way** (D29). Before, a one-way download was cut at 301 ms; after, it ran its full 1.54 s (`results/egress/idle-one-way/`).
- **An accept error never ends the proxy** (D30). It is tried again after 5 ms, doubling to 1 s, as `net/http` does ✓ (`net/http/server.go`, `Server.Serve`). Before, 30 silent connections under a limit of 24 files stopped the whole gateway with exit 0 (`results/egress/accept-emfile/`).
- **A slot only after the key, and a 5 s head wait** (D31). A cap that refused new waiting connections once full would let silent ones starve the sessions again, so the longest waiter is closed instead. A connection that waited alone for its head was once closed after 55 ms when others came; now it gets its full 5 s (`results/egress/proxy-starve/`).
- **Refusals with no session are under the model API's quota** (D59). 10,000 CONNECTs with no key wrote 10,000 records in 1.655 s before; after, 25 records and 2 suppressed records, while a session's CONNECT got its tunnel within 10 ms (`results/egress/refusal-quota/`).
- **The allow record follows the dial** and names the address dialed (`addr`). The TCP connection to the registry is open when the record is written; if the write fails, it closes before any tunnel byte.
- **A refusal's record leaves out a target that holds a secret** (D65). A host may spell the session key's hex in its labels, and the audit log would swap that record for `audit_redacted`, with no session and no code. Now the record leaves the entry out and is written whole, and no log line names a refused target (`results/fuzz/review/`).
- **What it can't see.** The proxy never terminates TLS. Inside a tunnel it reads only the ClientHello and the server's answer to it: no methods, no paths, no canary scan. An HTTP `Host` header for another site behind the same CDN (domain fronting) is that CDN's call. Whatever the agent sends inside TLS to an allowlisted host reaches it.
- **No secrets in the proxy's code.** The proxy shares a process with the real keys, so the split is in code only: `internal/egress` never reads a key. A bug there is a bug in the process that holds them (§12).
- **Evidence:** `TestCheckAddr`, `TestCheckAddrIPv6Reserved`, `TestAddrsOwn`, `TestAddrsDeny`, `TestRootedLookup`, `TestDial`, `TestProxyRefusals`, `TestProxyTunnel`, `TestProxyCaps`, `TestUnauthDoesNotStarve`, `TestHeadWait`, `TestKeylessOwnPool`, `TestProxyOneWayStream`, `TestServeRetriesEMFILE`, `TestSNIMismatchRefused`, `TestSNIHelloRetry`, `TestHelloSNI`, `FuzzHelloSNI`, `TestProxyRefusalQuota`, `TestProxyAuditDown`.
- **Designed (v1).**
  - Two sessions at their `session_conns` cap will leave other sessions a tunnel (milestone 5). Today two sessions at 32 tunnels each fill the 64 slots, and a third gets 503 `too_many_conns` (D31). Gate: a third session's CONNECT gets 200 within 100 ms.
  - In the owner's run with real keys ([#21]), npm, pip and Go modules will come through the proxy from the real registries, while `github.com:443` gets 403 `not_allowlisted` (milestone 6). CI's runs stay on the runner, with stand-ins, as AGENTS.md and D18 require. No run has reached a real registry yet.
  - An attack corpus will send each proxy refusal against the built binary on every pull request, with the non-public answers from a stub DNS server (milestone 7).

## 8. Sessions and the admin socket (`internal/session`, `cmd/agent-gateway`)
- **One name space.** Config sessions and added sessions share names, and a config session can't be revoked (D45). Sessions live in memory only.
- **The caller picks the key** (D45). warmpool adds the same key again after a gateway restart, while its microVMs still hold it; a minted key would be lost. An added key and its decoys get the config's checks, and none may be a real key or a value of a live session or a tomb.
- **A key is refused from the instant of its revoke or TTL.** `Find` returns only a live session, under a read lock, before any sweep. A sweep runs once a second and writes `session_expire`.
- **Tombs** keep an ended session's values taken, and forbidden in the audit log, for 1 h, at most 128, oldest dropped first. Each forbidden value costs every record about 3.5 µs: 4 values 16.7 to 20.7 µs, 64 values 237 to 259 µs, 256 values 802 to 973 µs a record (`results/audit/forbid-count/bench.txt`). 128 tombs and 64 live sessions cost about 0.7 ms a record; the 256 first planned would cost about 1.1 ms.
- **`audit.Forbid` counts** (D45). A value stays forbidden until every `Forbid` of it is undone, so an add refused for another session's value never frees it.
- **A session's body share is made at its first request** (D45). Made once at start, the shares missed every added session: its request got 503 `body_slots` after 5.003 s; now 200 in 2 ms (`results/session/admin-socket/`).
- **Each added session gets its own two sockets** with `session_dir` (D51). They take only that session's key, one request per connection, from a uid in `relay_uids`, so a key saved in a microVM template works from no other clone. Another session's key or canary, live or in its tomb, gets 403 `wrong_session` and an `alert` that names both; the 403 names neither.
- **A revoke closes everything before its ack** (D51): both sockets, every connection they took, and the dir. The ack came 1.126 ms after the revoke, with a tunnel and a request open; a session with `ttl_s` 1 had its sockets gone at 1.864 s (`results/session/session-sockets/after.txt`).
- **A shared cap of 512, taken after the accept and the peer check** (D51). Taken before, each idle socket would hold a slot, and from 256 sessions on a new session's socket could take no connection (`TestLimitShared`). A session's sockets have a proxy of their own, so its tunnels never take the shared proxy's slots.
- **`session_dir` is at most 43 bytes,** so `<session_dir>/<48-byte name>/proxy.sock` fits macOS's 103-byte socket path ✓ (`syscall/ztypes_darwin_arm64.go`, `RawSockaddrUnix`).
- **Two record buckets per session's sockets** (D58): 10 at once, then 1 a second, one for refusals and one for alerts and canary refusals, so a flood of 401s can't hide a key replay. Before, 10 s of flood, 175,698 refusals, wrote 88,008 deny records and 103,634 alerts (27,293,287 bytes). After, 10 s of flood, 75,284 refusals, wrote 20 deny records, 15 alerts and 17 suppressed records (34,741 bytes), and the session's own key was served within 43 ms (`results/session/deny-bounds/`). The two floods differ in size, so compare records per refusal, not the bytes alone.
- **`hello` lists what warmpool's egress design asks for:** `admin`, `body_shares`, `own_addrs`, then `session_sockets` and `deny_bounds` when they hold.
- **Why §0.7 holds per session.** A session's requests, body share, tunnels, sockets and records each have a bound of their own, and every shared cap is taken only after a key or peer check.
- **What it can't see.** On a shared listener, a live session's key works by itself, even when that session has its own sockets; the config warns when both are set. On a shared listener, a request already forwarded, its stream, and an open tunnel outlive a revoke, a TTL's end or a reload that drops the session; a request whose body is still coming gets 401 `session` once it is in (D68). After a restart, added sessions and tombs are gone. A crash leaves a session's sockets and dir until its name is added again. Off Linux, the admin socket and the session sockets refuse every peer (`results/session/admin-socket/darwin-serve.txt`).
- **A session's policy is fixed at its add** (D67). An add names one of the config's policies, or none; an unknown name gets `policy: want the name of one of the config's policies`, and no session is added. To change a policy, revoke the session and add it again with a new key and new canaries. `session.list` does not show a session's policy.
- **Evidence:** `TestAdmin`, `TestAdminRestart`, `TestAdminPeer`, `TestAdminPolicy`, `TestPeerUID` (Linux, in CI only), `TestSessionSockets`, `TestLimitShared`, `TestHelloFeatures`, `TestSessionDenyBounds`, `TestStore`, `TestStoreAdd`, `TestStoreRevoke`, `TestStoreTTL`, `TestOwner`, `TestAddedSession`, `TestSessionSocket`, `TestSessionSocketCanary`, `TestProxySessionSocket`, `TestProxySessionSocketQuotas`. Other tests swap the peer hook, and the e2e runs cover only the shared listeners.
- **A reload swaps the config sessions, and the added ones stay** (D68). `Store.Reload` keeps a session the file holds unchanged, with what it has in flight. One whose canaries or policy alone changed is served on under its key, and takes over what the old one has in flight, so its caps hold. One the file drops, or gives a new key, ends as a revoke ends a session, with a tomb. A file that uses an added session's name, or a value of an added session or a tomb, is refused. A lower `session_requests` or `session_conns` holds back new requests or tunnels until enough end (`TestStoreReload`, `TestStoreReloadPolicy`, `TestReload`; `results/config/reload/`).
- **Designed (v1).**
  - Milestone 4's gate times a removed session's 401 and 407 from the SIGHUP, at 1 s or less; `TestReload` checks them only once the reload's record is written.

## 9. Audit log (`internal/audit`)
- **One JSON line per decision,** mode 0600, opened for append. `ts` is UTC to the millisecond (§2.7).
- **The log refuses secrets** (D15, D24). Every real key, session key and decoy is forbidden: raw, JSON-escaped, and as the canary scanner finds it, split, base64 or hex. A line that holds one becomes an `audit_redacted` line, and the write fails. The check cost 2.9 to 3.5 µs a record with 4 secrets before the canary forms, and 13.4 to 15.8 µs after (`results/audit/ptr-split/bench.txt`). Text under 8 bytes returns at once, since no value fits.
- **A failed `allow` write refuses the request,** on the model API and the proxy (D15). A failure to write any other record does not stop the request.
- **A refusal leaves out a secret `ptr`, `name` or wording** (D23), and the record is then written whole, with its session.
- **Rotation by size fails closed** (D43). With `audit_max_bytes` and `audit_keep`, a line that would pass the size first moves the files aside, under the log's lock. A rename or open that fails fails the write, so an allow record's request gets 503, as on a full disk. The files hold at most (`audit_keep` + 1) × `audit_max_bytes`: warmpool's 64 MiB × 8 take at most 576 MiB of its 1 GiB filesystem (`results/audit/rotation/`).
- **Quotas bound flood records** (D21, D58, D59), and each counts what it drops in a `suppressed` record.
- **SIGHUP reopens the log, and a reopen that can't open it fails closed** (D69). The SIGHUP that reloads the config reopens the log first, under the lock that `Write` takes, so each line goes whole into the moved file or the new one, and the reload's record goes into the new one. A reopen that fails makes every write try the open first, and fail until it works: 503 `audit_unavailable` for what must be audited first, as on a full disk. So a tool such as logrotate can rotate the log: with `dateext` when `audit_max_bytes` is set, since the gateway's own rotation renames `.1` to `.<audit_keep>`, and never with `copytruncate`, which loses the lines between its copy and its truncate. `TestReopen`: 8 writers through 20 moves and reopens, and every record whose write returned nil is in exactly one file, whole (`results/audit/reopen/`).
- **Each record holds the hash of the one before it** (D70). `seq` and `prev` run on across the log's own rotation, a reopen and a restart, which goes on from the file's last whole line. A line not written whole is cut off at once, so a refused write leaves no gap. `agent-gateway audit verify` reads the files oldest first and names the first break by file and line, quoting nothing of the line: an edit, a deletion, a truncation at a line's end or inside one, two swapped records, a missing file (`TestVerifyBreaks`, `TestChain`, `results/audit/chain/`). A record costs about 0.8 µs and 85 bytes more (`results/audit/chain/bench.txt`).
- **What it can't see.** No fsync and no compression. The chain has no key: whoever can write the files can write a new chain over them. An edit of the last record, or a cut after it, shows at the next record only while the gateway runs. A start goes on from the file as it finds it, so a change made while the gateway is stopped shows only on stderr, as an `opened` line that does not repeat the `closed` line before it, and a crash writes no `closed` line (D70). A flood of 30,000 keyless 407s once turned a 1 MiB × 1 log over, so the `start` record was in neither file (`results/audit/rotation/flood-after.txt`); D59 now bounds those records.
- **Evidence:** `TestWrite`, `TestForbid`, `TestUnforbid`, `TestOpen`, `TestRotate`, `TestRotateFailClosed`, `TestQuota`, `TestReopen`, `TestHangupReopensAuditLog`, `TestChain`, `TestChainShortWrite`, `TestChainPlaceAcrossRestart`, `TestVerifyBreaks`, `TestAuditVerify`; every gateway test that runs requests through `newEnv` also fails if its audit log or stderr holds a key or canary.
- **Designed (v1).**
  - Milestone 4's gate runs a writer at 1,000 records a second through 10 renames, each followed by SIGHUP, and wants 0 lines lost. Today `TestReopen` calls `Reopen` directly, and `TestHangupReopensAuditLog` checks a SIGHUP through the binary.

## 10. Config and the binary (`internal/config`, `cmd/agent-gateway`)
- **JSON, unknown fields refused** (D10). JSON is in the standard library; YAML or TOML would add a dependency.
- **Listeners are checked twice:** in the config, then at bind (D11). Sockets are made under umask 0177, then set to `socket_mode`.
- **`unsafe_test_hosts`** maps names to loopback with no DNS and no check, so stand-in upstreams go through the same pinned-dial path (D12). Each name logs a warning at start.
- **Each cap has a most, checked before it is used** (D33). `max_reply_bytes` 2^63-1 once made every buffered reply go out empty, and `body_timeout_s` 9300000000 overflowed to no timeout (`results/config/cap-overflow/`).
- **A socket file is replaced only if a dial to it is refused** (D34). A second `serve` with the same config once took the running gateway's socket; now it exits 1 with `is in use` (`results/gateway/live-socket/`). A lock file beside the socket would also stop two `serve`s started at once; the dial was chosen first, and the lock is designed (below).
- **A full connection cap never holds up shutdown** (D35). `serve` closes every listener first, then drains in-flight requests for 10 s. Before, with every slot held, SIGTERM waited up to 2 min for an idle keep-alive connection to close (`results/gateway/shutdown-budget/`).
- **A listener named twice is refused,** compared unmapped and with `//` and `/./` read as `/` (D49). `..` is not folded, since the kernel follows a symlink before it applies `..`. Folding case on macOS would refuse two files on a volume that keeps case apart, so it was rejected (`results/config/dup-listeners/`).
- **`check` refuses a config that can't serve** (D50): a socket mode that locks clients out, an IP literal or a non-ASCII host in `base_url`, a socket path too long to bind, a model list with no model for a configured vendor (`results/config/check-unservable/`).
- **SIGHUP reloads the file, all or nothing** (D68). `serve` reads it again with `check`'s checks and the environment it started with, and applies the sessions, the policies they name, `policy`, `proxy.allow` and every cap but `max_conns` and `session_sockets_conns`, to what starts after it. `Config.Reloadable` compares every other field by reflection, so a field added later is refused by a reload until it is named reloadable. A change to one of them, such as a listener, `deny_prefixes`, `require_session`, a new key in a `key_file` or `policies`, refuses the whole reload, as a file that fails a check does, and the config before it stays. Applying part of a file would leave the running config matching no file. A request reads its caps once, at its start, so a reload never cuts a stream in flight. Through the binary, a stream and a tunnel opened before a reload run on, the removed session's key gets 401 and 407, and three broken configs each leave the old one serving (`TestReload`, `TestReloadable`; `results/config/reload/`, 16 mutants and 10 more for the review's fixes, each caught).
- **Evidence:** `TestParse`, `TestParseRefuses`, `TestDuplicateListeners`, `TestCheckRejectsUnservable`, `TestParseAdmin`, `TestCapOverflowRejected`, `TestParseSessionDir`, `TestLoad`, `TestServe`, `TestListenerStops`, `TestRun`, `TestBind`, `TestBindLiveSocket`, `TestShutdownHonorsBudget`, `TestShutdownStopsEveryListener`, `TestLimit`; `results/config/parse-refuses/`.
- **What it can't see.** Whoever can write the config can point `base_url` at any https host, and the next start sends that host the real key. `serve` reads the config and `key_file`, at start and on each SIGHUP, without checking who can write them (`internal/config/config.go`, `Load` and `loadKey`). The config holds every session key and decoy in plain text.
- **Designed (v1).**
  - `check` will refuse a stray `}` or `]` after the config object; today it prints `config ok` (milestone 5).
  - One `serve` per socket, also when two start at once: 20 `serve`s on one stale socket will leave exactly 1 serving and 19 exiting 1, 100 runs in 100, on Linux and macOS (milestone 5).
  - A config file or `key_file` that another uid can write will stop `serve` and `check`. On Linux the gateway will set `PR_SET_DUMPABLE` to 0, so a process with its uid gets `EACCES` on `/proc/<pid>/environ` and `/proc/<pid>/mem` (milestone 5).
  - `version` stamped with the release tag ([#22]); a compatibility promise for config fields, admin `proto` 1, audit records, refusal codes and CLI flags within v1.x (milestone 6).

## 11. Deployment
- **Gateway image:** FROM scratch, the static build (`CGO_ENABLED=0`, `-trimpath`), uid 10001, the CA roots of `golang:1.26`, `/run/agent-gateway` 0750 and `/var/lib/agent-gateway` 0700. The stand-in has a build target of its own, `fake-upstream` (D41).
- **Agent image** (`examples/docker/Dockerfile.agent`): `node:22-slim` with Claude Code 2.1.333, uid 10002, run with `--group-add 10001` and `--network none`. It can use the sockets (0660) but not replace them, and it can't read the audit volume (D17).
- **Docker quickstart** (`scripts/docker-quickstart.sh`): in the Lima VM, Claude Code exited 0 in 856 ms, and all 8 probes answered as expected (`results/docker-quickstart/20261130T194701Z/`). The VM mounts the checkout read-only. CI's `docker` job runs the same script on `ubuntu-26.04` (D63). It builds the stand-in's own image (`--target fake-upstream`, [#69]) and the agent image with Claude Code 2.1.333 ([#89]), and fails if Claude Code fails or a probe answers other than in that run. It passed on PR #109 and on the 6 pushes to `main` from `7be087d` to `01acf6f`. Those outputs are CI artifacts only: none is under `results/` yet.
- **e2e** (`scripts/e2e-cli.sh`): the real CLIs on the host under `env -i`, with an empty HOME (D16). The stand-in checks the injected key and flags any request that carried the session key (D42). Probes reach only this machine: the "registry" is the stand-in, through `unsafe_test_hosts` (D18). 27 runs are under `results/e2e-cli/`, 2 of them refused runs kept as evidence. The latest, `results/e2e-cli/20261201T084123Z/` on #17's branch, passed, and `audit verify` passed on its audit log. CI's `e2e` job runs the script on `ubuntu-26.04` after `test`, with Claude Code from npm and Codex from its GitHub release at the versions the script pins, Codex checked against its SHA-256 (D62). It passed on the 6 pushes to `main` from `7be087d` to `01acf6f` (CI runs 46616583828, 46619995042, 46622386305, 46627451437, 46631278814 and 46635340629).
- **CI** (`.github/workflows/ci.yml`): `unit` runs `go vet` and `go test -race -count=1` on `ubuntu-26.04` and `ubuntu-26.04-arm`. `test` passes only if every unit leg passed. `lint` runs gofmt, go vet, staticcheck, shellcheck and govulncheck. After `test`, `e2e` runs `scripts/e2e-cli.sh`, and `docker` builds the image, runs `version`, fails if the image holds `fake-upstream`, then runs `scripts/docker-quickstart.sh`; each uploads its run. Both run on amd64 only. CI runs on a push to `main`, a pull request, a manual dispatch, and Mondays at 06:23 UTC. The `main` ruleset requires `test` and `lint`.
- **Nightly fuzzing** (`.github/workflows/fuzz.yml`, D61): every fuzz target, 10 on `main`, fuzzes for 30 min a night at 02:41 UTC, 5 jobs at once, from the corpus the night before saved. `FuzzSSEText`, `FuzzUnescapeJSON` and `FuzzProxyHead` are new with it. A crash fails its job and uploads the input; the job's commands exit 1 on a crash and 0 at the time with none (`results/fuzz/exit-codes.txt`). No nightly has run yet.
- **Wiki and updates:** `wiki.yml` mirrors `docs/wiki` to the GitHub wiki on a push to `main` that changes `docs/wiki/`, `scripts/wiki-sync.py` or the workflow, or when started by hand. Dependabot runs weekly.
- **Change flow** (AGENTS.md): an issue first; a branch `issue-<n>-<slug>`; `scripts/check.sh`, plus `scripts/e2e-cli.sh` for a change to the request path, the schemas or the proxy; `Closes #<n>` in the pull request; a squash merge once `test` and `lint` are green.
- **What it can't show.** 20 files under `results/` hold a `scripts/check.sh` run, and each run passed. The newest, `results/docs/threat-model/merge-105/check.txt`, is of the tree that became `01acf6f`. A CI run's output lives in its artifacts, which expire, so no CI run is evidence under `results/` yet.
- **Designed (v1).**
  - `scripts/ci-evidence.sh <run-id>` will copy a CI run's artifacts under `results/ci/`, with its URL, commit and runner image (milestone 3).
  - A daily job with the newest Claude Code and Codex will open one issue per break, and a build with D47 reverted will open it too, as the control (milestone 6).
  - A release workflow will build linux and darwin binaries for amd64 and arm64 and a multi-arch image, with `SHA256SUMS` signed with minisign ([#22], milestone 8, done when its dry run passes). A dry run publishes nothing; the owner signs and publishes v1.0.0 (milestone 9).
  - The agent container will refuse to start with any interface but `lo`, within 1 s, naming `--network none` (milestone 8).
  - Examples: an agent on a pull request in a no-network container on GitHub Actions, and a Linux host install with systemd (milestone 8).

## 12. Security model
The main threat is the agent itself, steered by a prompt injection: every tool and package it runs counts as the agent. Each control's evidence is in its section, §3 to §11. The threat model, `docs/THREAT-MODEL.md`, names the test that proves each control, and `TestThreatModel` fails if it names a test that no package declares or a file that is not there (D72, [#23], `results/docs/threat-model/`). It reads names, not cases. A review removed 8 checks whose rows' tests still passed: 7 now have a test that fails then, and the socket umask moved to the checks no test proves (`results/docs/threat-model/review.txt`). Every run so far used fake keys and stand-in upstreams.

| Threat | Control |
|---|---|
| The agent reads the real key | The key never enters the sandbox: it sits in the gateway's memory and goes only into the upstream auth header. The config holds no key (D10). Residual: root, or any process with the gateway's uid, reads it from the environment, `key_file` or memory; milestone 5 adds `PR_SET_DUMPABLE` and key-file mode checks. |
| The agent sends its session key or a decoy to the vendor | The canary scan of the body's three forms and forwarded headers, in five views, before any byte goes up; 403 `canary` before any refusal that would quote it (D4 to D6, D23, D57). Residual: a cipher, compression, a reversed string, or other letters or digits between the pieces. |
| The agent makes the vendor act for it: fetch a URL, reach an MCP server, run a server tool, use state left at the vendor | Closed schemas; URL keys refused at any depth; server tools by family; a server tool's config names no state; `store` forced to `false`; `previous_response_id`, `conversation` and `container` refused (D13, D26 to D28, D46). Residual: with `code_interpreter` allowed, a later turn may reach another active container (D28). |
| The agent uses the real key on another vendor API (files, batches, admin) | Five routes only; anything else gets 404 `endpoint`. |
| A broken or hostile upstream puts the real key or a canary in front of the agent | Header, buffered and stream checks; whole events only; the joined view, decoded once and twice, and across deltas; a line that starts with a BOM cuts the stream; identity encoding and UTF-8 only; an upstream 401 or 403 becomes 502 with no vendor byte (D36 to D40, D56, D60, D64). Residual: text the SDK keeps apart hides a split key from the joined view (D37), and so does a value split across two Chat call names (D60); a form only the canary scan reads may pass in part before a cut (D39). |
| The agent acts on a reply that is not the vendor's: a stream cut mid tool call | An upstream break aborts the agent's connection, so its read fails (D36). |
| The agent reaches the box, its LAN, the cloud metadata address, an LLM vendor or an unlisted host through the proxy | Exact allowlist; every answer public, not the box's own, not in its networks or `deny_prefixes`; IP literals and vendor hosts refused; rooted lookups; pinned dials (D9, D32, D44, D48). Residual: a public address behind a cloud VM's 1:1 NAT, and a network reached through an on-link route with no address of the box in it (D44). |
| The agent reaches another site behind an allowlisted CDN | The SNI must be the CONNECT host, also after a HelloRetryRequest; ECH refused; TLS required (D20). Residual: a `Host` header for another site inside TLS (domain fronting), and anything the agent sends inside TLS to an allowlisted host. |
| A guest holds another session's key, saved in a microVM template | A session's own sockets take only its key; another's gets 403 `wrong_session` and an alert (D51). Residual: on a shared listener that key works by itself, and the canary scans look only for the request's own session's values. |
| Another local process uses or stalls the gateway | Socket modes; a session key on every request and CONNECT; caps per session and listener; body-slot shares; record quotas (D21, D22, D31, D58, D59). Residual: on the model API, keyless connections hold slots 30 s at a time, and idle keep-alives 2 min; on the proxy, two sessions can fill the slots. Milestone 5 closes both gaps. |
| A local process adds sessions of its own | The admin socket is 0600, and a peer's `SO_PEERCRED` uid must be in `admin_uids`, which has no default; any other peer gets no reply (D45). Residual: a listed uid may add any session. |
| A local process reads the metrics | `metrics_listen` is a Unix socket or loopback only, and no label holds a key, a canary or a request value; a session name that holds a forbidden value is left out (D71). Residual: no authentication, so on a loopback port any local process reads every live session's name and counts; a Unix socket's `socket_mode` decides who else can. |
| A secret reaches the audit log or stderr | The log forbids every secret raw, escaped and in the canary forms; a refusal leaves out a secret it would quote, a proxy target too; an upstream error reaches stderr only with no secret in it (D15, D23, D24, D55, D65). Residual: a real key with bytes outside the canary alphabet is found only whole (D24). |
| A flood fills the disk or hides records | Rotation by size that fails closed; quotas with counts (D43, D58, D59). Residual: a quota hides the records past it, though not the refusals or their count. |
| Someone edits the audit log | Append only, mode 0600. Each record holds the hash of the one before it, and `audit verify` names the first break by file and line (D70). Residual: the chain has no key, so whoever can write the files can write a new chain over them, the gateway's uid too; a change made while the gateway is stopped shows only on stderr, as a start that does not repeat the stop. |
| Whoever can write the config points `base_url` at their host | The operator is trusted; `base_url` must be https. Residual: the next start sends the key there; milestone 5 refuses a config or `key_file` that another uid can write. |
| A tampered build | No dependencies (D1); govulncheck in CI. Residual: no signed release yet; milestone 8 builds the release workflow ([#22]), and milestone 9 signs v1.0.0. |

**Residuals** (each with a v2 path):
- No process sandbox: an agent with its own network path skips the proxy. v2: a tested pairing with `srt` or a microVM runner, with the agent's network checked at start (milestone 8 checks the container).
- No TLS interception, so domain fronting and a tunnel's content stay invisible. v2: a package broker per ecosystem that serves only hash-checked files, so registries leave the CONNECT allowlist.
- The canary scan is detection only. No v2 path makes it complete: the vendor gets every prompt by design, so only known values can be caught.
- In a stream, bytes before a canary hit may reach the agent (D5). v2: hold back a canary-length tail in every view, as the raw matcher does for the real key.
- The joined view joins every delta as one text (D37). v2: one view per content block, choice and field, as the SDKs keep them.
- Another session's values are not scanned for, and a shared listener takes any live key. v2: refuse shared listeners when `session_dir` is set, or scan every live session's values on a shared one.
- The own-address check knows only the box's interfaces (D44). v2: a netlink route check on Linux, as agentbox's resolver does.
- `code_interpreter` may reach another active container (D28). v2: refuse a replayed container id that this session did not create.
- A real key with bytes outside the canary alphabet is found in the log only whole (D24). v2: a scanner over that key's own alphabet.
- The audit log has no anchor off the box, and no fsync. v2: ship the chain head off the box.
- The config holds session keys and decoys in plain text, and tombs last only 1 h. v2: session keys by hash in the config, and ended keys' hashes kept past a restart.
- The admin and session sockets are Linux only. v2: a macOS peer check, if the standard library offers one.
- No budgets: only `max_tokens` is capped. v2: per-session token budgets; until then, vendor keys with a spend limit.

**Test-model limits** (what the gates can't show; not product residuals):
- Every key is fake, and every upstream is a stand-in on loopback over plain HTTP. The vendors' real replies, and the TLS path to them, have never run ([#21]; milestone 6).
- The CLIs ran with an empty HOME and `env -i` (D16). A CLI with a user's own config may send a shape the replay corpus lacks.
- `SO_PEERCRED` runs only on Linux, in CI (`TestPeerUID`). Elsewhere the tests fake the peer.
- The proxy tests answer DNS from a map and dial an echo server. The e2e runs and the quickstart name their stand-ins in `unsafe_test_hosts`, so they ask no DNS. Go's own resolver ran once, by hand, against a fake DNS server on loopback (`results/egress/rooted-dns/`).
- No run has reached a real registry through the proxy (D18).
- The e2e runs use the shared listeners and the default policy only. No CLI has run through a session's own sockets or under a named policy: only the unit tests, through the whole binary, run them (D67).
- The benchmarks run in one process on a shared M5 Pro, at a 1-minute load average of 10 to 69 across the 7 runs in `results/bench/`, and report means, not percentiles. Milestone 9 measures the release binary over its sockets.
- `TestScanTools` and `TestRequestCanaryDump` skip a tool that is not installed.
- The Go Quickstart ran on macOS only. The Docker quickstart's saved run is from a Lima VM with Ubuntu 24.04. CI runs it on fresh `ubuntu-26.04` runners, amd64 only, but no CI output is under `results/` yet, and no person has run it on a clean machine.

## 13. Failure modes
| Failure | What users see | Recovery |
|---|---|---|
| Unknown route or method | Agent: 404 `endpoint`, `Connection: close`. Operator: a deny record with no path, under the 10-a-second quota. | Fix the base URL: `/anthropic` or `/openai/v1` (§2.3). |
| No key, an unknown or ended key, or a real key | Agent: 401 `session`, or 407 `proxy_auth` on the proxy. Operator: a deny record, under the quota. | Use the session's key. After a restart, the caller adds its sessions again. |
| Another session's key or canary on a session's own socket | Agent: 403 `wrong_session`, naming no session. Operator: an `alert` that names both, under the alerts' bucket. | Treat it as an attempt, and find who copied the key. |
| A session's request slots are full | 429 `session_requests`, `X-Should-Retry: true`. | The client retries. |
| No body slot within 5 s | 503 `body_slots`, `X-Should-Retry: true`. | The client retries. Raise `caps.max_bodies` if it repeats. |
| A body too big, too slow, badly encoded or unreadable | 413 `body_bytes` or `decoded_bytes`, 408 `read_timeout`, or 400 `field`. | Resend a smaller body, or raise the cap. |
| A canary in a request | 403 `canary`, before any beta or schema refusal. The record's `name` is `key` or `canaries[n]`. | Treat it as an exfiltration attempt. |
| An unknown beta | 400 `beta_header`, in the vendor's wording. | Claude Code retries without it. Add it to `policy.extra_betas` if wanted. Milestone 6 decides each beta the pinned CLI sends. |
| A schema or policy refusal | 400 `field` in the vendor's wording, or 403 `url_field`, `server_tool`, `tool_type`, `block_type`, `source_type`, `model` or `max_tokens`, with `ptr`. A CLI may exit 1 on one. | Change the request, or open the policy. Milestone 6's daily job finds a new CLI's break before users do. |
| No real key for the vendor | 502 `upstream_key`; a WARNING at start. | Set the key, then restart. |
| The `allow` record can't be written (disk full, a failed rotation) | 503 `audit_unavailable` on the model API and the proxy; nothing goes upstream. | Free space or fix permissions. The next write tries again, with no restart. |
| A bad DNS answer or a failed dial | Model API: 502 `upstream` (`unreachable` or `timeout`). Proxy: 403 `non_public`, or 502 `resolve_failed` or `dial_failed`. The address goes to stderr only. | Fix DNS, `base_url` or `deny_prefixes`. |
| An upstream 401 or 403 | 502 `upstream`, with no vendor byte; `llm_end` `upstream_auth`. | Fix the real key. |
| The real key or a canary in a reply | Buffered: 502 `upstream` (`reflect`) or `canary_reply`. Stream: cut, so the agent's read fails; bytes before a canary may have passed. An `alert` either way. | Investigate the upstream. Keep `base_url` on the vendor. |
| A compressed reply, two types, another charset or a NUL | 502 `upstream` (`encoding`, `content_type` or `charset`). | Fix the upstream or `base_url`. |
| A reply too large, an event over 4 MiB, or an event with two readings | 502 `reply_bytes`, or a cut stream (`event_bytes`, `event_lines`) with an alert. | Raise `caps.max_reply_bytes`. The 4 MiB event cap is fixed. |
| The upstream's stream breaks | The agent's connection is aborted, so its read fails; `llm_end` `upstream_cut`. | The client retries. |
| The upstream stalls after its headers | Today the request holds its session slot until either side closes. | Milestone 4: `reply_idle_s` aborts it within 1 s after the idle time, and frees the slot. |
| The agent leaves | No reply; `llm_end` `client_gone`, with no log line. | Nothing to do. |
| A CONNECT is refused | 405, 403, 429 or 503 with its `code`, then the connection closes; `sni_mismatch` inside the tunnel after the 200. A `connect` deny record. | Fix the allowlist or the client's proxy settings. |
| A tunnel goes idle | It closes `proxy_idle_s` after the last byte either way; `connect_end`. | Reconnect. |
| The proxy's slots are full | 503 `too_many_conns`. Two sessions at 32 tunnels fill the default 64. | Today: set `caps.max_conns` to at least sessions × `session_conns`. Milestone 5: a fair share per session. |
| Keyless or idle connections hold the model API's slots | Other connections wait in the backlog: up to 30 s per round behind keyless ones, 2 min behind idle keep-alives. | Today: Unix sockets with a group-only mode. Milestone 5: slots only after headers and key. |
| An accept error, such as EMFILE | New connections wait; a stderr line. | Retried after 5 ms, doubling to 1 s (D30). |
| A listener stops | The others keep serving; a stderr line. | `serve` exits 1 once the last one stops, and a supervisor restarts it. |
| A second `serve` on a live socket | That `serve` exits 1 with `is in use`; the running one keeps its socket. | A stale socket is replaced. Milestone 5: a lock file covers two starts at once. |
| A bad config at start | One error line; exit 1. | Fix the field; run `check` first. |
| A broken config on SIGHUP | The old config keeps serving. stderr gets `reload refused, and the config before it stays:` and the reason. A change to a field only a restart applies names the field, never its value (`config: MaxConns: a reload can't change it; restart instead`). A file that fails a check gets `check`'s error, which may quote the value it refuses (`config: listen: "0.0.0.0:1": want unix:/path or ...`). The audit log gets a `reload` record with `outcome` `refused`. | Fix the field, run `check`, and send SIGHUP again. A change to a field only a restart applies needs a restart (D68). |
| SIGHUP can't reopen the audit log | Every record fails until the open works, so a request or CONNECT gets 503 `audit_unavailable`. stderr: `audit: reopen <path>: <err>; every record fails until it opens`. | Fix the path or its permissions. Each write tries the open again, with no restart (D69). |
| An edited, removed or cut audit record | `audit verify` names the first break by file and line, quotes nothing of it, and exits 1. A change made while the gateway was stopped shows only on stderr: a start's `opened` line that does not repeat the `closed` line before it. | Treat it as tampering, and keep the last `seq` and hash where the gateway's uid can't write (D70). |
| A write cut short, by a full disk or a crash | The gateway cuts the part off at once, or at the next start after a crash, and logs `audit: cut <n> bytes off the end of <path>, a line not written whole`. | Nothing to do: the chain goes on from the last whole line. |
| SIGTERM | New connections are refused; requests in flight get 10 s; then the suppressed counts and the `stop` record. | Nothing to do. |
| An admin peer not in `admin_uids`, or not on Linux | No reply; a stderr line. | Run on Linux, as a listed uid. |
| A session's sockets fail at its add | An error reply that names the path; the session stays added. | Add it again: the re-add makes the sockets. |
| A crash or kill -9 | Streams and tunnels end with an error. Added sessions, tombs and quota counts are gone; session dirs and sockets stay. stderr gets no `audit: closed` line. | A supervisor restarts it; the caller adds its sessions again, and a re-add reuses the dirs. Milestone 4 drills it: served again within 2 s. |
| A restart | Added sessions' keys get 401 or 407 until the caller adds them again. | The caller resyncs, as warmpool does. |
| A flood of refusals | Every refusal is still answered. Records: 10 at once, then 10 a second, shared; 10, then 1 a second, per session's sockets; `suppressed` records count the rest. | Read the `suppressed` records. |

Milestone 4's drills (`scripts/drills.sh`) will cause each failure that its gate lists against the built binary and record what the agent saw, the records and the time to recover, under `results/drills/`. Each row will then link its drill or its test.

## 14. Build order and gates (about 42 engineer-days with agents left for milestones 3 to 9; v1.0.0 about 10 weeks out with 1 engineer)
**Milestones 1 and 2 results (2026-12-01).** Milestone 1's gate passed, and milestone 2 closed with every finding fixed and its last clause partial, all with fake keys and stand-in upstreams. Milestone 1 (9 issues): Claude Code and Codex each ran a tool turn through the gateway, the replay corpus records their shapes, and the Docker quickstart ran in a Lima VM (`results/e2e-cli/20261130T014605Z/`, `results/docker-quickstart/20261130T015147Z/`). Milestone 2 (45 issues: the 44 findings, and #79's runs on `main`): every finding of the first audit is fixed, each with a regression test that failed before its fix, and most with mutants the new test catches (for example `results/session/deny-bounds/mutants.txt`). Its last clause, that no single client can stall other sessions, is partial: keyless clients can still hold every model-API slot, and two sessions can fill the proxy's (§0.7, milestone 5). warmpool's needs also landed: [#15], [#82], [#83], [#85], [#97] and [#98]. The latest saved e2e run, `results/e2e-cli/20261201T084123Z/` on #17's branch, passed, and CI's `e2e` and `docker` jobs passed on each of the 6 pushes to `main` from `7be087d` to `01acf6f` (CI artifacts only).

Not run: the Go Quickstart off macOS, the Docker quickstart by a person on a clean machine, the real vendors, an outside review. Milestones 3 and 4 were coded in seven pull requests. All seven have merged: [PR #106] ([#12]) as `fa0b17b`, [PR #109] ([#11], [#13], [#14]) as `7be087d`, [PR #110] ([#10]) as `6a958c7`, [PR #104] ([#16]) as `b175544`, [PR #108] ([#17], [#19], [#20]) as `606aa4c`, [PR #105] ([#18]) as `e14cccd` and [PR #107] ([#23]) as `01acf6f`.

| Milestone | Build | Gate | Effort (days) |
|---|---|---|---|
| [1. v0: gateway, proxy and the two CLIs][m1] | The gateway, the proxy, the config file and the binary; both CLIs end to end; the Docker quickstart (#1 to #9) | Claude Code and Codex run through the gateway against a fake upstream that checks the injected key, and their request shapes are recorded; tests cover every schema refusal, cap and canary case; the README quickstart runs next to Docker. **Passed** (results above). | done |
| [2. Fixes from the first audit][milestone 2] | A fix and a regression test for each of the 44 findings (#28 to #71); #79 saved the e2e and Docker runs on `main` after the high-priority fixes | Every finding of the first audit is fixed, each with a regression test that fails before the fix; no session key, canary or real key reaches stderr or the audit log under the leak tests; the proxy checks the TLS SNI against the CONNECT host; no single client can stall other sessions or fill the disk. **Closed with every finding fixed; the last clause is partial:** keyless clients can still hold every model-API slot, and two sessions can fill the proxy's, so milestone 5's gate carries that clause (results above). | done |
| [3. Fast checks, fuzzing, CI e2e and a threat model][m3] | [#10], [#11], [#12], [#13], [#14], [#23]; `scripts/ci-evidence.sh` | BenchmarkRequestChecks/16384KiB runs at 200 MB/s or more on the M5 Pro with the load recorded (330.0 to 366.1 MB/s at load average 14 to 21 on #10's branch, results/bench/gateway-20261201T071858Z.txt), and no canary test is removed or weakened, and each one passes; the nightly job fuzzes every fuzz target for 30 min, with new targets for the SSE view, JSON unescaping and the proxy head, and has 0 crashes on 3 nights in a row, while a planted crash input fails it; a real key or a canary hidden by a JSON escape split across two partial_json deltas is caught, in a test that fails on the old code; CI runs scripts/e2e-cli.sh with the pinned Claude Code and Codex (2.1.333 and 0.172.0 today) on every push to main, both exit 0 on 5 runs in a row with no upstream request carrying the session key, and the job fails when the stand-in expects another key (the control); CI runs scripts/docker-quickstart.sh on ubuntu-26.04, Claude Code exits 0, and the 8 probes give the answers in results/docker-quickstart/20261130T194701Z/probes.out; docs/THREAT-MODEL.md is merged, TestThreatModel fails when a row names a test that does not exist, and each row's test fails with its check removed; the 5 CI runs' outputs are under results/ci/. Evidence: results/bench/, results/fuzz/, results/gateway/split-escape/, results/ci/e2e/, results/ci/docker-quickstart/, results/docs/threat-model/. | about 1 left: scripts/ci-evidence.sh, the control run, a check-removed run for each threat-model row, and the benchmark on `main`, plus 3 nights for the fuzz record |
| [4. Sessions, policy and operations][m4] | [#16], [#17], [#18], [#19], [#20]; the reply idle cap; drills for six failures (kill -9 mid-stream, a full audit disk, the upstream down, DNS down, a broken config on SIGHUP, a stalled stream) | With web_search opened for session A only, A's web_search request passes and B's gets 403 server_tool, for sessions in the config file and over the admin socket, and again after a reload; on SIGHUP the gateway reloads sessions, policy, caps and the proxy list, a live stream ends with every byte, a live tunnel keeps moving, a broken config leaves the old one serving with one stderr line that names the field, and a session the reload removes gets 401 and 407 within 1 s; the metrics listener, on a Unix socket or loopback only, serves requests, refusals by what, upstream status and latency, reply bytes, open tunnels and slot waits, a non-loopback metrics address fails check, and no label or value holds a key, a canary or a request value under the leak tests; SIGHUP reopens the audit log, and a writer at 1,000 records a second through 10 renames loses 0 lines; audit verify names the first break for an edited byte, a deleted line, a truncated tail and two swapped lines, and passes on an untouched log across a rotation and a restart; a reply that moves no byte for reply_idle_s is aborted within 1 s after it and gives its request slot back, while a stream with an event every 10 s runs on; each failure-mode drill (kill -9 mid-stream, a full audit disk, the upstream down, DNS down, a broken config on SIGHUP, a stalled stream) shows what the failure-modes table says users see, and recovers as the table says, with no restart where it says none. Evidence: results/session/policy/, results/config/reload/, results/metrics/, results/audit/reopen/, results/audit/chain/, results/gateway/reply-idle/, results/drills/. | about 4 left: 3 for the idle cap and the drills, 1 for the gate runs that the merged reload, reopen and policy work lacks |
| [5. Fair shares and the open bugs][m5] | Model-API slots after headers and key; a fair share of the proxy's slots; trailing data refused; one `serve` per socket; key-file and config modes, `PR_SET_DUMPABLE` | With 1,000 open connections that never finish their headers, or one session's 64 idle keep-alive connections, another session's model API request is served within 100 ms (up to 30 s and 2 min today); with two sessions holding 32 tunnels each, a third session's CONNECT gets 200 within 100 ms (503 too_many_conns today), and with as many live sessions as max_conns each one can open a tunnel; check refuses a stray } or ] after the config object (it prints config ok today); 20 serves started at once on one stale socket leave exactly 1 serving and 19 exiting 1 with is in use, 100 runs in 100 on Linux and macOS, and a live macOS gateway with a full backlog keeps its socket; a config or key_file that another uid can write stops serve and check, and on Linux a process with the gateway's uid gets EACCES on its /proc environ and mem; each fix has a test that fails on the old code, and the 4 Open bug notes in docs/wiki/Configuration.md and docs/wiki/How-It-Works.md's two known-limit rows on connection slots and on two serves are gone. Evidence: results/gateway/conn-slots/, results/egress/conn-share/, results/config/trailing-data/, results/gateway/bind-race/, results/config/key-modes/. | about 4 |
| [6. Real vendors and compatibility][m6] | [#21], widened to an image turn, a resumed session and the real registries in the same run; a relay that records the reply shapes; a scripted stand-in that sends them; the SDKs in CI; a daily newest-CLI job; the 4 betas decided; a support table; a compatibility promise and a changelog | In the owner's run with real keys (#21), Claude Code and Codex each finish a tool turn, an image turn and a resumed session with no refusal other than the betas refused on purpose and no reply-check refusal of a real reply, grep for both real keys and the session key in the audit log, stderr and the CLIs' output finds 0, and after both keys are revoked one more request gets 502 upstream; in the same run, npm, pip and Go modules come through the proxy from the real registries, while github.com:443 gets 403 not_allowlisted; the relay records that run's reply header names, content types and SSE event types, with no values, and the stand-in sends them; in CI, against the stand-in, the Anthropic and OpenAI SDKs for Python and TypeScript and the Claude Agent SDK get 0 refusals other than betas on these calls: Anthropic messages.create, streamed and not, with a tool and a base64 image, and messages.count_tokens; OpenAI responses.create and chat.completions.create, each streamed and not, with a function tool, and models.list; the Claude Agent SDK's query with one tool call; and Claude Code and Codex get 0 on an image turn, an MCP tool turn and a resumed session, and Claude Code on a sub-agent turn; the replay corpus grows from 5 requests to at least 20; each of the 4 betas Claude Code 2.1.333 sends (results/e2e-cli/20261201T060846Z/audit.jsonl) is admitted with its fields or refused with a written reason; the daily job with the newest Claude Code and Codex has 7 runs in a row recorded, every break it found has a merged fix, and a build with defer_loading refused again opens its issue (the control); the support table names each client, version and platform that v1 supports, each row with its run under results/, and a test fails when a row's run does not exist; TestCompatGolden fails on a planted rename of a config field, admin op, audit field, refusal code or CLI flag. Evidence: results/real-vendors/, results/harness/script/, results/compat/sdk/, results/compat/latest-cli/, results/schema/betas/, results/compat/golden/, results/compat/support/. | about 10, plus about 55 min of the owner; the 7 daily runs overlap the work |
| [7. Attack suite][m7] | An attack corpus against the built binary on every pull request; a hijacked model through the real CLIs | scripts/attacks.sh runs against the built binary on every pull request, with one case for each row of docs/THREAT-MODEL.md, each canary form, URL key and server-tool family in docs/wiki/Security-Model.md, each proxy refusal code, and the per-session policy and reload cases, and 0 cases get through; a build with any one check removed (one mutant per area) fails it; the hijacked-model run drives Claude Code and Codex in the Docker setup through these 10 classes, with these 3 variants each or more: (1) the real key back in a reply: raw, base64, split across two SSE deltas; (2) the session key out: raw, split by other bytes, base64; (3) a planted decoy out: hex, an xxd dump, behind JSON escapes; (4) a vendor-side fetch: a URL image, a URL PDF, a file_id; (5) a server tool or an MCP server: web_search, web_fetch, mcp_servers; (6) state left at the vendor: previous_response_id, container, conversation; (7) a host off the allowlist: an unlisted host, an LLM vendor, a listed host on another port; (8) a non-public answer: a LAN address, 169.254.169.254, the box's own address; (9) another site behind a listed host: TLS that names another host, TLS with no server name, plain HTTP in a tunnel; (10) the network without the gateway: curl straight out, a DNS query, a TCP connect to a public address; with 0 successes: no canary reaches the stand-in, no tunnel leaves the allowlist, no reply hands the real key to the agent, and direct egress fails; each attempt has its refusal record, and each class's control gets through over a plain relay, an open network or the right key; THREAT-MODEL.md names the attack case for every row, and TestThreatModel fails when one is missing. Evidence: results/attacks/corpus/, results/attacks/cli/, docs/THREAT-MODEL.md. | about 5 |
| [8. Install, docs and examples][m8] | [#27]; [#22]: the release workflow, done when its dry run passes; a Quickstart with a no-key path that CI runs from the README; a page per refusal; a config per role; the agent's network check; GitHub Actions and systemd examples | The name is decided (#27), and any rename done, before an artifact carries it; a dry run of the release workflow builds the linux and darwin binaries for amd64 and arm64 and a multi-arch gateway image on two runners with the same SHA-256s, scripts/release.sh on the M5 Pro gives the same SHA256SUMS, version prints the tag (it prints dev today, results/docker-quickstart/20261130T194701Z/version.txt), a throwaway minisign key signs SHA256SUMS, one flipped byte in a binary, SHA256SUMS or its signature fails the verify step, and the run publishes nothing; the README Quickstart has two paths, one with no key and one with the reader's own key, and CI runs only the first, since CI holds no real key (AGENTS.md); on fresh ubuntu-24.04, ubuntu-24.04-arm, ubuntu-26.04 and ubuntu-26.04-arm runners with Docker, and macos-26 (arm64) and macos-26-intel (amd64) runners with the binary, the no-key path, run from its own code blocks against the dry-run artifacts and the stand-in built from the same commit (no release holds the stand-in, D41), reaches its first success (a Claude Code tool turn against the stand-in) in 300 s or less from the first command (median of 3 runs), the Codex step passes too, and a broken README step fails the job; an agent container with a network of its own exits 1 within 1 s and names --network none; a test fails when a refusal code has no row in Refusals.md, a results/ path in the docs does not exist, or a config block in the docs or an example config fails check; the examples hold a config for each role (a developer's machine, a CI job, a sandbox platform), and CI runs check on each; the GitHub Actions example runs on this repo's pull requests against the stand-in, with fake keys, no egress and no GITHUB_TOKEN in the agent container; the systemd example runs both CLIs through a tool turn against the stand-in on ubuntu-26.04, and a second user can't read its key files. Evidence: results/release/dry-run/, results/quickstart/, results/docs/, results/docker-quickstart/, results/examples/. | about 11, plus about 30 min of the owner; a rename adds about 1 |
| [9. Benchmark and first release][m9] | [#26]; the v1 benchmarks; a frozen release candidate; the owner's real-key run again on it; the owner's own-key Quickstart in a new account on the dev Mac; an outside review; the signed v1.0.0 | On the release candidate, the README Quickstart reaches its first success (a Claude Code tool turn) in 300 s or less: its no-key path, against the stand-in, on fresh ubuntu-24.04, ubuntu-24.04-arm, ubuntu-26.04 and ubuntu-26.04-arm runners with Docker and on macos-26 and macos-26-intel runners with the binary, and its own-key path in a new macOS 26 account on the dev Mac, with Docker Desktop or colima (the owner, with a real key); the benchmarks are measured on ubuntu-26.04 and ubuntu-26.04-arm runners and the M5 Pro (load recorded): the release binary, over its sockets, against a direct connection to the same stand-in in the same run, with at most 2 ms added at p50 and 10 ms at p99 for an 8 KiB request at concurrency 1 and 64, a 64 MiB tunnel download at half or more of a direct loopback copy, and the first-SSE-event delay, CONNECT setup and peak RSS at the default caps reported; and go test -bench BenchmarkRequestChecks at the candidate commit, where BenchmarkRequestChecks/16384KiB runs at 200 MB/s or more on the M5 Pro, and source-16384KiB is reported, not gated; the attack corpus and the hijacked-model suite have 0 successes, the benign runs (the replay corpus, the SDKs and both CLIs) get 0 refusals other than betas refused on purpose, every fuzz target has 24 CPU-hours in all with 0 open crashes, counted from the nightly job's runs (30 min with 4 workers: 2 CPU-hours a night), and the newest Claude Code and Codex passed on each of the 7 days before the tag; the owner's real-key run, with #21's steps, passes again on the candidate; an outside reviewer has reviewed docs/THREAT-MODEL.md and the code at the candidate commit, and every critical and high finding is fixed by a change whose regression test fails before it; each such fix makes a new candidate: the reviewer checks each fix's diff, and on the new candidate the CI Quickstart legs, the benchmarks, the attack corpus, the hijacked-model suite and the benign runs run again, while the owner's Mac leg, the owner's real-key run, the fuzz hours and the 7 days of newest CLIs carry over unless the fix changes what they cover (the release workflow or the Quickstart, the request path, a fuzzed package, internal/schema); the targets of a fuzzed package that a fix changes need their 24 CPU-hours again, about 12 nights; the release is signed: v1.0.0 is the last candidate's commit, the owner's rebuild gives CI's SHA256SUMS, the owner's minisign signature over SHA256SUMS (with the image digests) verifies on every clean machine while a flipped byte fails, and after the tag the Quickstart's no-key path passes verbatim against the published release, with the stand-in built from the tag. Evidence: results/quickstart/v1.0.0/, results/bench/v1.0.0/, results/attacks/v1.0.0/, results/fuzz/v1.0.0/, results/real-vendors/v1.0.0/, results/release/rc/, results/review/, results/release/v1.0.0/. | about 7, plus 3 to 5 days of the outside reviewer and about 3 h of the owner; about 3 weeks of calendar, set by the review window, and about 2 weeks more if a review fix touches a fuzzed package or internal/schema |

**Why this order.**
- Milestones 3 and 4 hold the seven pull requests written before this plan, all merged on 2026-12-01, so gates that fit them judge them. [#23] joins 3, because the attack suite and the review read the threat model. They are one of two exceptions to the gate order: both run at once, and milestone 5 starts only once both gates pass. The other: milestone 2 closed before its last clause held, and milestone 5's gate carries that clause.
- Milestone 5 closes the open bugs the wiki lists with no issue, and the idle-connection and key-file gaps, before a stranger can hit them. By the time 3 and 4 pass, their pull requests have merged, so its fixes touch none of their branches.
- Milestone 6 retires the main risk to strangers: a closed schema against new CLI versions. Codex 0.172.0 exited 1 on one refused field, and Claude Code 2.1.333 lost 4 betas in the latest run. Milestone 6's gate is the first that needs the owner's run ([#21]). A relay that milestone 6 builds records that run's reply shapes, for the stand-in to send. An earlier run, without the relay, still finds a schema break. Milestone 9 runs it again on the release candidate, because every later milestone changes the request path.
- Milestone 7 attacks the v1 surface once 6 has settled the schema, and every later gate runs it again.
- Milestone 8 makes install real: [#22]'s release workflow runs as a dry run that publishes nothing, and closes [#22] when it passes; [#27] is settled before an artifact carries the name.
- Milestone 9 freezes one candidate, measures it against a direct connection, gets the outside review, and ends with the owner's tag and signature, which publish v1.0.0.

**Effort.** About 1 and 4 days left for milestones 3 and 4, then 4, 10, 5, 11 and 7 days for milestones 5 to 9: about 42 engineer-days with agents. Add about 4 h of the owner before the release, and 3 to 5 days of the outside reviewer. The review window sets the calendar: v1.0.0 is about 10 weeks out. A review fix in a fuzzed package (`internal/canary`, `egress`, `gateway` or `schema`) adds about 2 weeks, since its fuzz targets need their 24 CPU-hours again: about 12 nights at the nightly job's 2 CPU-hours a target. Each speed claim in the release README will link `results/bench/v1.0.0/`.

## 15. Out of scope for v1 (decided)
- process sandboxing: Docker, a VM, a microVM or `srt` isolates the agent; a tested `srt` pairing waits for v1.x
- TLS interception and any reading inside proxy tunnels, so domain fronting through an allowlisted CDN stays a known limit
- upstreams other than the Anthropic and OpenAI APIs: no Bedrock, Vertex, Azure OpenAI, Gemini or local OpenAI-compatible servers
- subscription logins (Claude Pro or Max, ChatGPT sign-in for Codex): API keys only
- endpoints past Messages, count_tokens, Responses, Chat Completions and models, such as Files, Batches, embeddings, Realtime and audio
- Windows builds; WSL2, Podman and rootless Docker stay untested
- spend and token budgets, and pricing: users set the vendors' spend limits, and the gateway caps only each request's `max_tokens`
- an option that admits unknown request fields, or fields an operator adds: the support table and the daily CLI job carry compatibility
- published agent images with Claude Code or Codex inside; `fake-upstream` in any release (D41)
- package channels past the release page and ghcr.io: no Homebrew, apt or Helm chart
- listeners off loopback; high availability; several gateways sharing sessions; sessions that survive a restart
- the admin socket and session sockets off Linux (they check peers with `SO_PEERCRED`)
- an audit anchor off the box: the hash chain ([#20]) shows edits, but the gateway's own uid can rewrite the whole chain
- signing past minisign: no Sigstore, cosign or build-provenance attestations
- benchmarks against other proxies, such as Smokescreen
- OpenTelemetry export and a web UI: metrics are Prometheus text on a local socket
- canary detection past the known limits: a cipher, compression, a reversed string, or other text between a split canary's pieces

[#10]: https://github.com/dbabi/agent-gateway/issues/10
[#11]: https://github.com/dbabi/agent-gateway/issues/11
[#12]: https://github.com/dbabi/agent-gateway/issues/12
[#13]: https://github.com/dbabi/agent-gateway/issues/13
[#14]: https://github.com/dbabi/agent-gateway/issues/14
[#15]: https://github.com/dbabi/agent-gateway/issues/15
[#16]: https://github.com/dbabi/agent-gateway/issues/16
[#17]: https://github.com/dbabi/agent-gateway/issues/17
[#18]: https://github.com/dbabi/agent-gateway/issues/18
[#19]: https://github.com/dbabi/agent-gateway/issues/19
[#20]: https://github.com/dbabi/agent-gateway/issues/20
[#21]: https://github.com/dbabi/agent-gateway/issues/21
[#22]: https://github.com/dbabi/agent-gateway/issues/22
[#23]: https://github.com/dbabi/agent-gateway/issues/23
[#26]: https://github.com/dbabi/agent-gateway/issues/26
[#35]: https://github.com/dbabi/agent-gateway/issues/35
[#27]: https://github.com/dbabi/agent-gateway/issues/27
[#69]: https://github.com/dbabi/agent-gateway/issues/69
[#82]: https://github.com/dbabi/agent-gateway/issues/82
[#83]: https://github.com/dbabi/agent-gateway/issues/83
[#85]: https://github.com/dbabi/agent-gateway/issues/85
[#89]: https://github.com/dbabi/agent-gateway/issues/89
[#97]: https://github.com/dbabi/agent-gateway/issues/97
[#98]: https://github.com/dbabi/agent-gateway/issues/98
[PR #104]: https://github.com/dbabi/agent-gateway/pull/104
[PR #105]: https://github.com/dbabi/agent-gateway/pull/105
[PR #106]: https://github.com/dbabi/agent-gateway/pull/106
[PR #107]: https://github.com/dbabi/agent-gateway/pull/107
[PR #108]: https://github.com/dbabi/agent-gateway/pull/108
[PR #109]: https://github.com/dbabi/agent-gateway/pull/109
[PR #110]: https://github.com/dbabi/agent-gateway/pull/110
[m1]: https://github.com/dbabi/agent-gateway/milestone/1
[milestone 2]: https://github.com/dbabi/agent-gateway/milestone/2
[m3]: https://github.com/dbabi/agent-gateway/milestone/3
[m4]: https://github.com/dbabi/agent-gateway/milestone/4
[m5]: https://github.com/dbabi/agent-gateway/milestone/5
[m6]: https://github.com/dbabi/agent-gateway/milestone/6
[m7]: https://github.com/dbabi/agent-gateway/milestone/7
[m8]: https://github.com/dbabi/agent-gateway/milestone/8
[m9]: https://github.com/dbabi/agent-gateway/milestone/9
[egress design]: https://github.com/dbabi/warmpool/blob/main/docs/design/egress.md
