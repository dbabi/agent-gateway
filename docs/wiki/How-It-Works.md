# How It Works

<img src="../../mascot/agent-gateway-mascot.png" alt="Yett, the agent-gateway mascot: a turquoise gatehouse tower with feet, a yellow canary on top and a gold key on a hook at its side" width="128">

> **Early alpha (v0). Do not use it to protect anything that matters yet.**
> It has run only with fake keys and stand-in upstreams. A run with real keys is planned ([#21](https://github.com/dbabi/agent-gateway/issues/21)).
> Every bug found by the first code audit is fixed ([milestone 2](https://github.com/dbabi/agent-gateway/milestone/2)). Two gaps of that milestone's last gate clause are still open, in milestone 5 ([#116](https://github.com/dbabi/agent-gateway/issues/116), [#117](https://github.com/dbabi/agent-gateway/issues/117)).
> [PLAN.md](../design/PLAN.md) has where the build is, and the state of each milestone's gate.

This page follows a model request, its reply and a proxy tunnel through the code.
Each step names its function and its file. Paths are relative to the repo root.
[docs/design/ARCHITECTURE.md](../design/ARCHITECTURE.md) is the design of the same parts, with the decision and the evidence behind each.

agent-gateway is one process.
It has a gateway for model requests, a CONNECT proxy for package registries, and one audit log.
On Linux it can also serve an admin socket, which adds and revokes sessions, and two sockets of each added session's own ([#15](https://github.com/dbabi/agent-gateway/issues/15), [#82](https://github.com/dbabi/agent-gateway/issues/82)).
It can serve Prometheus metrics too ([#18](https://github.com/dbabi/agent-gateway/issues/18)).
[ARCHITECTURE.md, section 2.1](../design/ARCHITECTURE.md#21-interface-inventory-complete) lists every interface.

```
 agent, no network            agent-gateway, one process                     outside
+--------------------+       +--------------------------------------+
| Claude Code, Codex | HTTP  | gateway: gw.sock or 127.0.0.1:18120  |  TLS
| API key: the       |------>| route, session, caps, schema, betas, |------> api.anthropic.com
| session key        |<------| canaries, real key in, reply checks  |<------ api.openai.com
|                    |       |                                      |
| npm, pip, go, curl |CONNECT| proxy: proxy.sock                    |  TCP
| proxy password:    |------>| auth, allowlist, DNS check,          |------> allowlisted
| the session key    |<------| pinned dial, SNI check, tunnel       |<------ registries
+--------------------+       |                                      |
                             | audit.jsonl: one line per decision   |
                             |                                      |
 a relay, uid in relay_uids  | <session_dir>/<name>/gw.sock and     |
 ------------------------->  | proxy.sock: one session's key only   |
 a caller, uid in admin_uids | admin.sock: session.add, revoke,     |
 ------------------------->  | list (Linux only, both)              |
 a scraper, GET /metrics     | metrics_listen: counts, no keys      |
 ------------------------->  |                                      |
                             +--------------------------------------+
```

The socket paths and the port are examples. The config's `listen` and `proxy_listen` set them ([Configuration](Configuration.md)).

| Part | What it does | Where it starts |
|---|---|---|
| [The request path](#the-request-path) | Checks a model request, then sends it to the vendor with the real key | `Server.serve` in `internal/gateway/gateway.go` |
| [The reply relay](#the-reply-relay) | Checks the vendor's reply on its way back to the agent | `Server.relay` in the same file |
| [The CONNECT proxy](#the-connect-proxy) | Opens a tunnel to an allowlisted registry | `Proxy.serveConn` in `internal/egress/proxy.go` |
| [The audit log](#the-audit-log) | Records each decision as one JSON line | `Log.Write` in `internal/audit/audit.go` |
| [The admin socket](#3-session) | Adds, revokes and lists sessions at run time, on Linux | `admin.conn` in `cmd/agent-gateway/admin.go` |
| [A session's own sockets](#3-session) | Take only that session's key, on Linux | `sockets.ensure` in `cmd/agent-gateway/sockets.go` |
| [Metrics](#metrics) | Counts in Prometheus's text format, on `GET /metrics` | `Set.ServeHTTP` in `internal/metrics/metrics.go` |
| [Package map](#package-map) | Each part's files, and the names to look for in them | |

## Words used on this page

[Home](README.md#words-used-in-this-wiki) explains session key, real key, canary, closed schema, policy, stand-in upstream and refusal.
This page also uses these words:

| Word | Meaning |
|---|---|
| vendor | Anthropic or OpenAI. The config lists them under `upstreams`. |
| decoy | A canary from a session's `canaries` list, as opposed to its session key. |
| server tool | A tool the vendor runs on its side, such as web search or code execution. |
| client tool | A tool the agent runs itself, such as a shell. |
| SSE | Server-sent events: the streaming format of both vendors, one `data:` line per event. |
| pinned dial | A connection made only to addresses that the gateway resolved and checked itself. |
| slot | One unit of a concurrency cap, such as one model request of a session in flight. |

## The request path

`Server.serve` in [internal/gateway/gateway.go](../../internal/gateway/gateway.go) runs these steps in order.
The first step that fails answers the agent, and the vendor gets nothing.
ARCHITECTURE.md, section 5, has the design of the request path.

| # | Step | Function | Refusal: status and `what` |
|---|---|---|---|
| 1 | [Connection cap](#1-connection-cap) | `limit` in `cmd/agent-gateway/main.go` | none: the connection waits |
| 2 | [Route](#2-route) | `Server.serve`, `schema.Endpoints` | 404 `endpoint` |
| 3 | [Session](#3-session) | `clientKey`, `session.Store.Find`, and `session.Store.Owner` on a session's own socket | 401 `session`, 403 `wrong_session` |
| 4 | [Slots](#4-slots) | `Session.TryLLM`, then a body slot | 429 `session_requests`, 503 `body_slots` |
| 5 | [Body caps](#5-body-caps) | `Server.readBody` | 413 `body_bytes` or `decoded_bytes`, 408 `read_timeout`, 400 `field` |
| 6 | [Schema](#6-schema) | `schema.Validate` | 400 or 403, with a `what` for each check |
| 7 | [Betas](#7-betas) | `schema.CheckBetas` | 400 `beta_header` |
| 8 | [Canary scan](#8-canary-scan) | `Server.requestCanary` | 403 `canary` |
| 9 | [Vendor key](#9-vendor-key) | `Server.serve` | 502 `upstream_key` |
| 10 | [Audit record](#10-audit-record) | `session.Store.Find` again, then `audit.Log.Write` | 401 `session`, 503 `audit_unavailable` |
| 11 | [Key injection](#11-key-injection) | `Server.send` | none |
| 12 | [Pinned dial](#12-pinned-dial) | `egress.Dialer.Transport` | 502 `upstream` |

Steps 6 to 8 answer in the reverse order. `schema.Validate` and then the canary scan run first, while the request holds its body slot, but a canary gets its refusal first, then a beta, then the schema.
So a canary used as a JSON key name or a beta gets 403 `canary`, never a refusal that would quote it.

### Refusals

`Server.deny` writes every refusal of the gateway.
It uses the vendor's own error envelope, so the agent's SDK raises its usual error.

- `agent_gateway.what` and the `Agent-Gateway-Denial` header say what was refused.
- `agent_gateway.id` is the request's id. The request's audit records carry the same `id`.
- `ptr` is a JSON pointer to the refused field, such as `/messages/0/content/0/source/url`.
- `X-Should-Retry` is `false`, except on a 429 and a 503 `body_slots`.
- A refusal quotes the request only in the vendors' grammar: a beta name, a type name or `ptr`. `ptr` is built from the request's own key names. A `ptr`, name or wording that holds a real key, a session key or a canary, as `audit.Log.Holds` finds it, is left out.
- A refusal sent before the body is read whole, such as a 404, 401, 429, 503 `body_slots` or a body cap, carries `Connection: close`. The gateway also ends the connection's read deadline, so `net/http` does not wait for the rest of a body that the client holds back. So one connection can't pipeline refusals, or keep its slot with a body it never sends.
- Past 10 at once and then 10 a second, a refusal made before the session check, 404 `endpoint` or 401 `session`, gets no record or `DENY` line of its own: one `llm` record a second counts them in `suppressed`, with one `DENY suppressed=` line. The quota is an `audit.Quota`, a token bucket, and the proxy's refusals with no session have one of their own of the same size ([#98](https://github.com/dbabi/agent-gateway/issues/98)).

For an Anthropic request with an image URL, the agent gets:

```
HTTP/1.1 403 Forbidden
Agent-Gateway-Denial: what=url_field id=gw_922d3749386fa2a6
Content-Length: 229
Content-Type: application/json
X-Should-Retry: false
Date: Tue, 01 Dec 2026 20:24:06 GMT

{"agent_gateway":{"id":"gw_922d3749386fa2a6","ptr":"/messages/0/content/0/source/url","what":"url_field"},"error":{"message":"agent-gateway url_field at /messages/0/content/0/source/url","type":"permission_error"},"type":"error"}
```

For an OpenAI request with the `web_search` server tool, the body is:

```json
{"agent_gateway":{"id":"gw_031dffe04cac1c36","ptr":"/tools/0/type","what":"server_tool"},"error":{"code":"server_tool","message":"agent-gateway server_tool at /tools/0/type","param":"/tools/0/type","type":"permission_error"}}
```

Both come from a run of Getting Started's stand-in config ([results/docs/wiki-v1/samples.txt](../../results/docs/wiki-v1/samples.txt)).

| Status | `error.type` | `what` |
|---|---|---|
| 400 | `invalid_request_error` | `field` with the vendor's wording, `beta_header` |
| 401 | `authentication_error` | `session` |
| 403 | `permission_error` | `wrong_session`, `canary`, `url_field`, `server_tool`, `tool_type`, `block_type`, `source_type`, `model`, `max_tokens`, and `field` with no wording |
| 404 | `not_found_error` | `endpoint` |
| 408 | `timeout_error` | `read_timeout` |
| 413 | `request_too_large` | `body_bytes`, `decoded_bytes` |
| 429 | `rate_limit_error` | `session_requests` |
| 502 | `api_error` | `upstream`, `upstream_key`, `canary_reply`, `reply_bytes` |
| 503 | `overloaded_error` | `body_slots`, `audit_unavailable` |

### 1. Connection cap

`serve` in [cmd/agent-gateway/main.go](../../cmd/agent-gateway/main.go) puts each gateway listener behind `limit`.
A listener serves at most `caps.max_conns` connections at once (default 64).
Past that, the next connection waits until one closes.
The HTTP server allows 30 s and 64 KiB for the request headers. It closes a keep-alive connection after 2 minutes idle.
Its read timeout, `caps.body_timeout_s` from the start of a request, is a last bound for a body that no handler reads. For a body it reads, `readBody` sets its own deadline instead: `caps.body_timeout_s` from the end of the headers ([5. Body caps](#5-body-caps)). So such a request can take up to 30 s plus `caps.body_timeout_s` to arrive.
The server has no write timeout, which would cut a long stream. `readBody` lifts its read deadline once the body is in, so a reply that outlasts the read timeout is not cut either.

A listener is a Unix socket, or a loopback IP literal with a port.
`config.Parse` refuses any other address, even `localhost`, and `bind` checks again.
`config.Parse` also refuses a listener named twice, in one list or across any two of `listen`, `proxy_listen` and `metrics_listen`, or at the admin socket's path: one check covers all four. It compares an address in the form it binds, unmapped and with no zone, and a path with `//` and `/./` read as `/`. Port 0 is never a repeat.
A path binds as written: after a symlink, `..` leads where the kernel goes, not where the text says.
`bind` creates a socket that only its owner can use, then sets `socket_mode` (default `0600`).
`socket_mode` may open the socket to its group, never to others. It must give the owner write permission, and the group too if it has any group bit, since a connect needs it.
`config.Parse` also refuses a socket path too long to bind: one that, as written and with its NUL, does not fit the socket address (104 bytes on macOS, 108 on Linux). It refuses a path that holds a NUL too, since a bind would cut the path there.
A socket file already at the path is replaced only if a dial to it is refused, so no process serves it. If a listener answers, `bind` fails with `is in use`, and the running gateway keeps its socket.
`serve` binds every listener before it serves any, so a `serve` that fails to bind one serves nothing and removes only the sockets it made.

In a container with `--network none`, `agent-gateway forward` relays a loopback port to the socket, byte for byte.
The [Docker quickstart](../../README.md#next-to-docker-an-agent-with-no-network) uses it.

A session's own sockets ([session sockets](Configuration.md#session-sockets-session_dir-and-relay_uids), [#82](https://github.com/dbabi/agent-gateway/issues/82)) are listeners too. `sockets.go` in `cmd/agent-gateway` serves them.
`sockets.ensure` binds a session's `gw.sock` and `proxy.sock` at its add, mode 0600, in a 0700 dir that `checkDir` checks. Every bind after start runs under one lock, so no two change the umask at once.
Each socket's listener, a `peered`, hands a connection on only when its `SO_PEERCRED` uid is in `relay_uids`, and closes any other one with no byte back.
It takes a slot of the socket's own `caps.max_conns` first, before the accept, as `limit` does. Then, once a connection has come and its peer passed, it takes a slot of `caps.session_sockets_conns`, the cap across every session socket. Taken before the accept, each idle socket would hold a shared slot, and enough idle sockets would hold them all.
`gw.sock`'s HTTP server has keep-alives off, so it serves one request per connection and sends `Connection: close`.

An accept error, such as too many open files (EMFILE), does not stop a listener. The proxy and `forward` try again after a pause that doubles from 5 ms to 1 s (`egress.Accept`), on any error but a closed listener. The HTTP server does the same for EMFILE and the other errors that Go calls temporary.
A listener that still stops takes no other with it. `serve` logs it and goes on until a signal comes or the last listener stops, then returns the error, so the process exits non-zero.

| Known limit | Issue |
|---|---|
| A connection takes its place before its request headers are read, and they have 30 s. So clients with no session key can hold every place, 30 s at a time, with headers they never finish. A place comes back only when its connection closes, so one session's 64 idle keep-alive connections can also hold every place, for 2 minutes. | [#116](https://github.com/dbabi/agent-gateway/issues/116), milestone 5 |
| Two `serve`s started at the same moment on one stale socket can both find it stale, and the second replaces the first one's new socket. On macOS, a gateway whose connection backlog is full refuses the dial, so its socket looks stale. | [#119](https://github.com/dbabi/agent-gateway/issues/119), milestone 5 |

### 2. Route

| The agent sends | The vendor gets |
|---|---|
| `POST /anthropic/v1/messages`, with or without `?beta=true` | `POST /v1/messages` |
| `POST /anthropic/v1/messages/count_tokens`, with or without `?beta=true` | `POST /v1/messages/count_tokens` |
| `POST /openai/v1/responses` | `POST /v1/responses` |
| `POST /openai/v1/chat/completions` | `POST /v1/chat/completions` |
| `GET /openai/v1/models` | `GET /v1/models` |
| `HEAD /anthropic/api/hello` | nothing: the gateway answers 200 itself |

The query reaches the vendor only as `beta=true`.
Any other path, method or query gets 404 `endpoint`.
That refusal's record leaves the path out, so the audit log never holds text the agent chose there.

`HEAD /anthropic/api/hello` is Claude Code's connection-warming probe.
The gateway answers it before the session check, with an empty body, and writes no record.
A probe that has a body gets 404 `endpoint`.

### 3. Session

`clientKey` reads the session key from `x-api-key`, or else from `Authorization: Bearer`.
OpenAI's SDKs and `ANTHROPIC_AUTH_TOKEN` use the second form.
`session.Store.Find` in [internal/session/session.go](../../internal/session/session.go) looks the key up by its SHA-256, then confirms it in constant time.
It returns only a live session: one that was not revoked, and whose TTL, if it has one, has not run out.
An unknown key, an empty one, a real key, or the key of a session that ended gets 401 `session`.
The store takes a read lock for each lookup, so sessions can come and go while requests run.

At start, `session.NewStore` checks each session: a unique name, and a session key and decoys of 24 to 512 URL-safe characters (`canary.Valid`).
No value may appear twice, in any session.
`config.Parse` also refuses a session value that equals a real key.

The [admin socket](Configuration.md#the-admin-socket) adds and revokes sessions while the gateway runs ([#15](https://github.com/dbabi/agent-gateway/issues/15)):

- `Store.Add` makes the same checks, plus a name of `^[a-z0-9-]{1,48}$` and no value that equals a real key. The same name with the same key, canaries and policy again is a no-op.
- `Store.Revoke` ends an added session at once. A config session can't be revoked.
- A session added with a TTL is refused from the moment it runs out. Once a second, `Store.Sweep` ends it, and `serve` writes a `session_expire` record.
- An ended session leaves a tomb for `session.TombTTL`, an hour, and at most `session.MaxTombs`, 128, are kept. While a tomb lasts, its values stay taken: an add that uses one gets `is used twice`. When `Sweep` drops a tomb, it returns the tomb's values, and `serve` stops forbidding them in the audit log.

A `SIGHUP` reloads the config file ([#17](https://github.com/dbabi/agent-gateway/issues/17)). `reload` in [cmd/agent-gateway/main.go](../../cmd/agent-gateway/main.go) runs `config.Load` again, and `Config.Reloadable` refuses a file that changes any field but the sessions, the default policy, the proxy allowlist and the caps other than `max_conns` and `session_sockets_conns`: `policies` too, since a session the admin socket added keeps the policy it was added with. Then `Store.Reload` puts the file's sessions in place of the config sessions: one the file holds unchanged stays as it is, one whose canaries or policy alone changed is a new session with its key and the file's policy that takes over what the old one has in flight (a policy is told by its fields here, since each reading of the file makes its own), another ends as a revoke ends one, with a tomb for the values the file drops, and the added sessions stay. A name or value of an added session or a tomb refuses the reload, and nothing changes. The file's `session_requests` and `session_conns` become every session's at once: each session counts what it has in flight against a cap the whole store shares. `Server.Reload` and `Proxy.Reload` set the new default policy, caps, allowlist and idle timeout. Each request reads the caps once, at its start, and keeps them to its end, so a reload never cuts a stream in flight, and the policy once its body is in, a session's own as the session its key finds then has it, so a reload that tightens either applies to a body still on its way; each CONNECT reads the allowlist and the idle timeout when its request comes.

A session can end while a request's body is still coming: a revoke, a TTL or a reload. Once the body is in and checked, `Server.serve` looks the key up again, just before the audit record, and a key that no longer finds a live session gets 401 `session`, with a record that names the session. So a body held back can't carry an ended key's request to the vendor. Streams and tunnels already open run on.

On a session's own socket ([#82](https://github.com/dbabi/agent-gateway/issues/82)), `Server.SessionHandler` serves the route, bound to that session:

- The key must find that session, live. Then the request goes on as on a shared listener.
- Otherwise `session.Store.Owner` looks the value up among every live and tombstoned session's key and canaries. If another session holds it, the request gets 403 `wrong_session`, and `wrongSession` writes an `alert` record with `socket`, `owner` and `live`. The 403 names no session.
- Any other value gets 401 `session`: a real key, an unknown one, the bound session's own decoy, and its own key once it has ended.
- Both refusals are made before a session is known, so their records carry `socket` and no `session`.
- Every refusal on the socket, before the key or after it, has its record and `DENY` line under the socket's own quota, in place of the one above: 10 at once, then 1 a second, with a `suppressed` record a second that counts the rest. The `wrong_session` alerts, and the records of the canary refusals (403 `canary`, 502 `canary_reply`), have a quota of their own, as large, so a flood of 401s can't hide a key replay or an exfiltration attempt ([#97](https://github.com/dbabi/agent-gateway/issues/97), [Configuration](Configuration.md#records-on-a-sessions-sockets)).

The agent's auth headers never go to the vendor, and the canary scan skips them: they always hold the session key.

### 4. Slots

| Slot | Config field | Default | Scope | When no slot is free |
|---|---|---|---|---|
| Model requests in flight | `caps.session_requests` | 8 | One session. The slot is held until the reply ends. | 429 `session_requests`, with `X-Should-Retry: true` |
| Bodies read and checked at once | `caps.max_bodies` | 6 | All sessions. One session holds at most half of them (at least 1). | The request waits up to 5 s, or half of `caps.body_timeout_s` if that is shorter, then gets 503 `body_slots`, with `X-Should-Retry: true`. |

A request takes one of its session's share of the body slots, then a body slot, before `readBody`. It gives both back after the canary scan, the costliest check, or when `readBody`, `schema.Validate` or the scan panics.
`Session.Share` makes a session's share at its first request, so a session the admin socket adds later gets one too.
So one session that stalls its bodies holds only its share, and the other sessions still get slots.

### 5. Body caps

`Server.readBody` reads the body within these caps:

| Cap | Config field | Default | Refusal |
|---|---|---|---|
| Body bytes as sent | `caps.max_body_bytes` | 32 MiB | 413 `body_bytes` |
| Body bytes after gunzip | `caps.max_body_bytes` | 32 MiB | 413 `decoded_bytes` |
| Time to send the whole body, from the request's arrival | `caps.body_timeout_s` | 60 s | 408 `read_timeout` |

`config.Parse` refuses a cap below 0 or past its most (1 GiB for bytes, a day for seconds) before it uses it, so no cap can overflow and turn itself off.
`Content-Encoding` may be absent, `identity`, or `gzip` once.
Anything else, or a broken gzip stream, gets 400 `field`: `Content-Encoding: only identity and gzip are accepted`.
A body that can't be read, such as one cut short or with a bad chunk, gets 400 `field`: `the request body could not be read`. If the client has left, the refusal goes nowhere, and its audit record stays.
The gateway checks and forwards the decoded body.
Once the body is in, `readBody` lifts the read deadline, so a long reply is not cut.

### 6. Schema

`schema.Validate` in [internal/schema/schema.go](../../internal/schema/schema.go) runs these checks in order:

1. A `GET` has no body. A `POST` body is valid UTF-8.
2. `decodeLimited` in [internal/schema/json.go](../../internal/schema/json.go) reads the JSON once, and counts its values and levels as it builds the tree, so no tree grows past the caps. The body must be one JSON object with no repeated key at any depth. It may nest at most 64 levels and hold at most 262144 values. It reads strings and numbers as encoding/json does, and numbers stay exact, so the vendor reads the same body that the gateway checked. `FuzzDecodeOracle` checks it against the token walk and encoding/json decode it replaced ([#10](https://github.com/dbabi/agent-gateway/issues/10)).
3. Six fields are refused, whatever their value: `mcp_servers`, `container`, `previous_response_id`, `conversation`, `background` and `prompt`. Each makes the vendor reach out, or keep state that a later request can name.
4. `urlScan` refuses the keys `url`, `image_url`, `file_url` and `file_id` at any depth. A `data:` URL in `url` or `image_url` passes. The scan skips a client tool's JSON schema and a `tool_use`'s arguments, each at its own position only (a `tools` key in `tool_choice` or a citation opens nothing). The agent runs those tools itself, and their traffic goes through the proxy. It also skips output format schemas, and the replayed results of a server tool that the policy allows, where a later turn sends them back: message content and its citations, input items and their annotations.
5. The endpoint's closed schema (`anthropicBody`, `responsesBody` or `chatBody`) lists each object a request may hold. For each object, it lists the keys allowed and what each value must be.
6. The model must be on the allowlist: `DefaultModels` in [internal/schema/policy.go](../../internal/schema/policy.go), or `policy.models`, which replaces it. `max_tokens`, `max_output_tokens` and `max_completion_tokens` may not pass the model's limit.
7. For OpenAI, if `store` is not already `false`, `Validate` sets it to `false` and encodes the body again. So the vendor keeps nothing that a later request could name.

| Refused | `what` | Status | What opens it |
|---|---|---|---|
| A key outside the closed schema | `field` | 400, `Extra inputs are not permitted` | nothing |
| A value of the wrong type, or outside its list | `field` | 400 | nothing |
| A `tool_search_call` or `tool_search_output` item with no `execution` | `field` | 400, `Field required` | nothing |
| A body that fails check 1 or 2 | `field` | 400 | nothing |
| One of the six fields of check 3 | `field` | 403 | `policy.mcp_servers`, for Anthropic's `mcp_servers` only |
| The URL of an image or a document | `url_field` | 403 | `policy.url_images`, `policy.url_documents` |
| Any other URL key, or a file id | `url_field` | 403 | nothing |
| A server tool | `server_tool` | 403 | `policy.server_tools`, by family (`schema.Families`). An `mcp` tool: `policy.mcp_servers`, for Anthropic only |
| In an allowed server tool's config: a container id (a `container` must be a new one, `{"type":"auto"}`), `file_ids` (in a `container` too), `files`, `container_id`, `vector_store_ids`, or a JSON schema or tools list (`parameters`, `input_schema`, `function`, `tools`), where the URL scan would skip a client tool's schema | `field` | 403 | nothing |
| An unknown block, source or tool type | `block_type`, `source_type`, `tool_type` | 403 | nothing |
| A model not on the allowlist | `model` | 403 | `policy.models` |
| An output token limit above the model's | `max_tokens` | 403 | `policy.models` |

Codex runs its own `tool_search` over its own tools, and sends `{"type":"tool_search","execution":"client"}`.
Only a `tool_search` entry with `"execution":"client"` passes as a client tool. Any other `tool_search` is a server tool.
Codex sends back the tools a search found in a `tool_search_output` item, each with `"defer_loading": true`, and they are checked as a tools list.

A later turn sends back the blocks and items that an allowed server tool made, as the vendor sent them: search results, code output, citations.
Each has a closed schema of its own, by family: `anthropicReplays`, `anthropicCites`, `responsesReplays` and `responsesAnnotations` in [internal/schema/schema.go](../../internal/schema/schema.go).
A type the client itself sends, such as Codex's `tool_search_call`, is checked as the client's first.
OpenAI's server-run search shares those types: with `tool_search` allowed, a `tool_search_call` or `tool_search_output` may say `"execution":"server"` and have no `call_id`.
Either item must say `execution`: one that says none may be taken for the vendor's own search, so it is refused with 400 `field`, whatever the policy.
A block or item of a family that the policy does not allow is refused like any unknown type.

The policy is the session's own, `Session.Policy`, when it has one, and otherwise `Server.Policy`, the config's `policy` ([#16](https://github.com/dbabi/agent-gateway/issues/16)).
`config.Parse` gives a config session the entry of `policies` that its `policy` names, and the admin socket's `session.add` does the same for its `policy`.
`schema.Validate` and `schema.CheckBetas` both get that one policy, so a session's own policy picks its betas too.

[internal/schema/testdata/replay/](../../internal/schema/testdata/replay/) holds requests recorded from Claude Code and Codex, with their text scrubbed.
Every `go test` checks them against the default policy, so a schema change that would refuse those CLIs fails the tests.

### 7. Betas

`schema.CheckBetas` checks each comma-separated value of `anthropic-beta`, or of `openai-beta` for OpenAI.

| Vendor | Values that pass |
|---|---|
| Anthropic | `schema.Betas`, the betas of the server tools and MCP that the policy allows, and `policy.extra_betas` |
| OpenAI | `responses=experimental` |

Any other value gets 400 `beta_header`.
A refused value that matches `^[a-z0-9][a-z0-9=_.-]{0,63}$` gets the vendor's own wording: `capability_rejected: beta_header:<value>`. The audit record also names it in `name`.
Claude Code then retries without that beta. Claude Code 2.1.333 sends 4 such betas, and still exits 0 ([results/e2e-cli/20261201T060846Z/](../../results/e2e-cli/20261201T060846Z/)). In milestone 6, [#126](https://github.com/dbabi/agent-gateway/issues/126) admits each of the 4 with its fields, or refuses it with a written reason.
Any other refused value, such as one with upper case or a space, gets only the message `agent-gateway beta_header`. Its audit record has no `name`.
Only the header checked goes to the vendor: a request to `/openai` drops `anthropic-beta`, and one to `/anthropic` drops `openai-beta`.

### 8. Canary scan

`Server.requestCanary` scans what would leave for the vendor, while the request still holds its body slot ([step 4](#4-slots)):

1. The values of the forwarded headers ([step 11](#11-key-injection)), then the checked body, as one stream.
2. If the body holds a backslash, the body again with its JSON escapes decoded (`unescapeJSON`). That is the body as the vendor's JSON parser reads it.
3. If that still holds a backslash, the body decoded a second time. That is how a tool reads OpenAI's tool-call arguments: a JSON document inside a JSON string.

The three scans use one `canary.Set` from `Session.Scanner`, which looks for all of the session's canaries at once, and `Reset` it between them.
A form decoded with no `\b`, `\f`, `\u`, `\x` or `\X` escape has the hex digits of the form before it, `0x` prefixes and all: no other escape holds a hex digit or stands for one, or for an `x` after a `0`. So for that form the Set skips its hex view (`ResetHex`), which read the same digits in the form before.
A hit gets 403 `canary`.
The audit record names the canary, `key` or `canaries[0]`, and never holds its value.

A Set in [internal/canary/canary.go](../../internal/canary/canary.go) reads the data in five views, which all of its canaries share:

| View | Finds the canary |
|---|---|
| Raw | As written, or split by bytes outside the URL-safe alphabet, such as newlines, quotes, `+` or spaces |
| Numbered | Split across lines that start with a line number: digits after any spaces or tabs, ended by a byte outside the alphabet or by a `-`. That is how `cat -n`, `nl`, `grep -n` on one file (with the lines that `-A`, `-B` or `-C` add) and Claude Code's Read tool print a file. |
| Hex dump | In the text column of a hex dump, as `xxd` (in any grouping, `-e` too) and `hexdump -C` print it, with the offsets and hex between the pieces dropped. The column starts after a pipe character, or after `: `, hex digits and two spaces, and each of them starts it over. So the first line of a dump inside a JSON string counts too, even after a piped command earlier on that line. A short last group that `xxd -e` right-aligns is read as hex, not text. |
| Base64 | In standard or URL-safe base64, at each of the 3 byte offsets, with whitespace and padding dropped. So the base64 of a whole file that holds the canary matches too, wrapped at any column. |
| Hex | In hex of either case, with separators and `0x` or `\x` prefixes dropped |

Each view drops the bytes outside its alphabet. A table gives each byte's class, and each view reads a 64 KiB piece of the data in a loop of its own while the piece is in the cache, with no branch where it can: the raw view, then the hex view from what the raw view kept, where the piece holds no `0x`.
The numbered view keeps just what the raw view keeps while no line starts with a number, and the base64 view while the piece holds no `+` or `/`. Until then each is the raw view: it reads no byte, and it is searched with the raw view. The numbered view reads only the start of each line, and the hex dump view only from a `:` or a `|` on.
From one write to the next, each view keeps a tail of the bytes left, and every canary shares it.
Each tail is one byte shorter than the longest pattern: the hex form of the longest canary, which is twice its length.
The hex view's tail is one byte longer, for a `0x` before a value's last digit that a write or a 64 KiB piece cuts between the `0` and the `x`: the `x` drops that `0` from the tail, which still holds the rest of the value.
The hex dump view's tail also holds the digits it may still drop as an `xxd -e` group.
So no drop cuts a pattern short, and a Set finds exactly what one scanner for each canary finds.
So a canary split across two writes is still found.
A Set reads in 64 KiB pieces, so its own buffers stay the same size for a large body as for a small one: once they have grown, a write allocates nothing (`TestSetOnePass`). The JSON-unescaped forms of a body are another matter: see the known limits below.
Each view's bytes are then searched once for every canary's patterns. Every pattern is at least 24 bytes long, so the search reads an 8-byte gram every 17 to 64 bytes and looks it up in a table of each pattern's grams at the offsets such a read can land on. Only a pattern whose gram is there is compared in full.
Until it has searched 1 KiB, a Set searches pattern by pattern instead, so a short scan, such as one of a few headers, builds no table.
The scan is a detection aid, not a guarantee: a cipher, compression or a reversed string gets past it.

| Known limit | Issue |
|---|---|
| Other letters or digits between the pieces hide a split canary, such as the file name that `grep -n` prints before each line when it reads several files. So do line numbers or a hex dump around the canary's base64 or hex: only the raw canary is read through them. | By design, and out of scope for v1: no change makes the scan complete ([ARCHITECTURE.md, sections 12](../design/ARCHITECTURE.md#12-security-model) and [15](../design/ARCHITECTURE.md#15-out-of-scope-for-v1-decided), [threat model](../THREAT-MODEL.md#by-design)) |
| Each JSON-unescaped form of the body is built whole before it is scanned, so a body that holds an escaped backslash takes up to two more copies of its size while it is checked. | — |

### 9. Vendor key

If the config holds no real key for the request's vendor, the request gets 502 `upstream_key`.
At start, `config.Parse` warns about each vendor with an empty key.

### 10. Audit record

First the key must still find a live session: one that ended while the body came, by a revoke, its TTL or a reload, gets 401 `session` ([3. Session](#3-session)).
The gateway writes an `llm` record with `decision: allow` before anything goes out.
It holds the session, vendor, endpoint, model, `stream` and server tools, and the SHA-256 and length of the forwarded body.
If the write fails, the request gets 503 `audit_unavailable`, and the vendor gets nothing.

### 11. Key injection

`Server.send` builds the vendor's request from these parts:

- The URL: the vendor's base URL and its own path. The base URL is `upstreams.<vendor>.base_url`, by default `https://api.anthropic.com` or `https://api.openai.com`.
- The query, only as `beta=true`.
- The checked body.
- These headers of the agent's request, and no others: `Accept`, `Anthropic-Version` (only as a date, `YYYY-MM-DD`), `User-Agent`, `X-Openai-Internal-Codex-Responses-Lite` (only `true`, Codex's request format), and the vendor's own beta header, the one [step 7](#7-betas) checked: `Anthropic-Beta` to Anthropic, `Openai-Beta` to OpenAI.
- `Content-Type: application/json` on a POST, whatever the agent sent: the one type the body was checked as.
- The real key, in `x-api-key` for Anthropic or in `Authorization: Bearer` for OpenAI.
- `Accept-Encoding: identity`, so the reply comes back uncompressed and the reply checks read it as sent.

The session key, the agent's `Authorization` header, cookies and every other header stay behind.

### 12. Pinned dial

`egress.Dialer.Transport` in [internal/egress/dial.go](../../internal/egress/dial.go) makes every vendor connection:

- It ignores `HTTPS_PROXY` and the other proxy settings.
- It dials through `Dialer.Dial`: the gateway resolves the name itself, every answer must be public and not the box's own, and it dials only those answers. [DNS check of every answer](#dns-check-of-every-answer) and [Pinned dial](#pinned-dial) under the proxy have the details.
- TLS checks the vendor's host name.
- It waits up to 10 minutes for the reply's headers, and takes at most 64 KiB of them.

`base_url` must use `https`, and its host must be a name: the dialer refuses an IP literal, so `config.Parse` does too.
The name follows the host rules of `proxy.allow`, in ASCII, with a final dot allowed: net/http maps a non-ASCII host to ASCII before it dials, so fullwidth digits would reach the dialer as an IP literal, and `.` would ask DNS for the root.
Plain `http` is allowed only for a name in `unsafe_test_hosts`.
That field maps names to loopback for a stand-in upstream in tests, with no DNS and no check. Never use it in production.

A failed dial or a timeout gets 502 `upstream`. The refusal's audit record names `timeout` or `unreachable`.

## The reply relay

`Server.relay` in [internal/gateway/gateway.go](../../internal/gateway/gateway.go) passes the vendor's reply to the agent.
ARCHITECTURE.md, section 6, has the design of the reply relay.
It checks the reply for the real key and for the session's canaries.
A match found before the status line goes out refuses the whole reply with a 502.
A match found later cuts the stream.

| # | Step | On a hit |
|---|---|---|
| 1 | Auth failure: the vendor answered 401 or 403. | 502 `upstream`, with no vendor byte |
| 2 | Header scan: the vendor's `Agent-Gateway-*` headers are dropped. Every other header is checked, its name too, sorted by name as the agent gets them: as `name: value` lines, and the names and the values each on lines of their own, so a key split between a name and its value, or across two names or two values, is found. | 502 `upstream` for the real key, 502 `canary_reply` for a canary, and an alert |
| 3 | Encoding: `Content-Encoding` must be absent or one `identity` value, and `Content-Type` must name at most one type. A client may decode each coding listed, or read the body as any type listed. It reads two `Content-Type` lines as one value, joined by a comma, so a comma refuses the reply too. A type that names a charset must name `utf-8`: the checks read the reply as UTF-8, and httpx decodes an error body by the charset its type names. The type does not pick step 5 or 6: the request's `stream` does, since that is how the agent's SDK reads the reply. | 502 `upstream` |
| 4 | Headers out: every header passes, except the connection-level ones (such as `Connection` and `Transfer-Encoding`), `Content-Length` and `Set-Cookie`. | none |
| 5 | A buffered reply: a 2xx to a request without `stream: true`, whatever its type, or any reply that is not a 2xx. The gateway reads it whole, then checks it. A body with a NUL byte, or that is not UTF-8, is refused too: Python's `json.loads` reads bytes with NULs as UTF-16 or UTF-32. | 502 `reply_bytes`, `upstream` or `canary_reply`. A key or a canary also raises an alert. |
| 6 | A stream: a 2xx to a request with `stream: true`, read as SSE whatever its type. The status line goes out first. Each read is checked before it passes. | The stream is cut, and an alert is raised. |

The refusal's audit record tells the 502 `upstream` cases apart by its `name`: `auth`, `reflect` (the real key), `encoding`, `content_type`, `charset`, `timeout` or `unreachable`.
A vendor error such as a 429 reaches the agent as the vendor sent it, after the same checks.

### The reflect matcher

`newMatcher` in [internal/gateway/reflect.go](../../internal/gateway/reflect.go) looks for the real key that the request carried, in these forms:

| Form | Patterns |
|---|---|
| Raw | The key itself |
| Base64 | Standard and URL-safe, at each of the 3 byte alignments the key can have inside a longer encoded string |
| Percent-encoding | Upper- and lower-case hex digits |
| Hex | Upper- and lower-case, as the canary scan finds a canary's hex |
| Every form the canary scan reads | A canary scanner of the key finds it in every form the [canary scan](#8-canary-scan) finds a canary in, which a lenient decoder or a reader reads through: split by other bytes, base64 with whitespace in it or wrapped, hex or percent-encoding in mixed case or with separators |

`feed` holds back only a tail that could still start a pattern.
The canary scanner holds nothing back, as for a canary: a stream that splits a form only it reads across events may pass the part before the cut.
So a key split across two reads is caught, and every other byte passes at once.
`rest` releases that tail when the stream ends.
`contains` checks the header text, names and values, which never streams.

### Canary scans of the reply

The reply relay scans for the session's canaries as [the request path](#8-canary-scan) does, with a fresh `canary.Set` from `Session.Scanner`.
It reads the headers first, then the body.

### Two more views

The scanners read bytes as they are on the wire.
Two encodings sit between those bytes and what the agent reads.
[internal/gateway/views.go](../../internal/gateway/views.go) undoes each one, so the scanners see what the agent will.

| View | Function | What it undoes |
|---|---|---|
| JSON-unescaped | `unescapeJSON` | JSON string escapes: `\n`, `\t`, `\r`, `\b`, `\f`, `\"`, `\\`, `\/` and `\uXXXX`, with surrogate pairs joined. An escape such as `\n` or `\u002d` inside a value breaks the raw form of a key. A buffered reply and a request body are decoded once and, while escapes are left, a second time (`unescapedViews`): OpenAI's tool-call arguments are a JSON document inside a JSON string. |
| SSE-joined | `sseText.feed`, `deltaText` | The split into events. It joins the text of the delta events, as the agent's SDK does: Anthropic's `delta.text`, `delta.partial_json` and `delta.thinking`, OpenAI Responses' string `delta`, and Chat Completions' `choices[].delta.content`, `delta.refusal`, `tool_calls[].function.arguments` and the deprecated `function_call.arguments`, and each call's `name` in a delta with no arguments text, where OpenAI sends it, at the call's start: the SDKs keep a call's name apart from its arguments, so a name repeated beside each arguments delta would split them. It reads the text a start event opens a block with too, since the SDKs start the block's text with it and append the deltas: Anthropic's `content_block_start` and `message_start` content (`text`, `thinking`), and Responses' `response.created` output, `response.output_item.added` item (`arguments`, `content[].text`) and `response.content_part.added` part. A done event, which repeats a whole block, is not read. Each field is read alone and by its exact name, the last of two members with one name counting, as a JavaScript or Python client reads it: a field of another type, such as a number for `choices`, hides no other. |

The SSE-joined view reads the stream as the SSE spec and the SDKs do, whatever the upstream's framing.
A line ends at CR, LF or CRLF.
An event's `data:` lines are joined with LF, and the event is parsed when the empty line that ends it arrives.
A client that parses each `data:` line alone reads them line by line, so the view reads them so too.
An event that the two read as different text cuts the stream (`event_lines`): no one text is what both clients read.
That is a delta line inside a document that has none, or a delta split over lines that are no JSON alone.
Data that is not one JSON document fails an SDK's parse, so only the line-by-line reading counts there.
Vendors send one `data:` line per event.
A line that starts with a BOM cuts the stream too (`event_lines`).
Claude Code and the TypeScript SDKs drop one BOM at a line's start, and the Python SDKs keep it, so such a line is a `data:` line, or the empty line that ends an event, for one and no field for the other ([results/fuzz/review/](../../results/fuzz/review/)).
A line, or an event's data, longer than 4 MiB cuts the stream (`event_bytes`): the view could not read it.

Where each check runs:

| Check | Reply headers | Buffered reply | Stream |
|---|---|---|---|
| Reflect matcher, raw | yes | yes | yes |
| Reflect matcher, JSON-unescaped once and twice | no | yes | yes, each event as it goes out |
| Reflect matcher, SSE-joined, as each event's JSON decodes it and JSON-unescaped once more | no | no | yes |
| Canary scan, raw | yes | yes | yes |
| Canary scan, JSON-unescaped once and twice | no | yes | yes, each event as it goes out |
| Canary scan, SSE-joined, as each event's JSON decodes it and JSON-unescaped once more | no | no | yes |

The SSE-joined text is checked as the client reads it, which suits text and thinking deltas.
It is checked decoded once more too, as a tool reads `partial_json` and tool-call arguments, which are JSON.
That second decode alone would turn a backslash in plain text and the letter after it into one character, so a decoy that starts with `n`, `t`, `r`, `b` or `f` right after a backslash would be missed.
A tool decodes `partial_json` and arguments once it has joined the deltas, so the second decode reads them joined too: an escape split across two deltas, such as `\u00` at the end of one and `2d` at the start of the next, waits for the next read's text (`unescaper`), and the stream's events wait with it.
A surrogate pair split so decodes as two U+FFFD, not as its one rune: neither can be part of a key or a canary, which are ASCII.

The events of a stream go out whole, and each is checked, just before it goes out, with its JSON escapes decoded once and twice, as a buffered reply is.
That covers the events that carry no delta, such as `message_start`, `error` and `response.completed`, which the client's JSON parser decodes too.
A JSON escape never spans two lines, so no escape is split between two of these checks.

### Hold-back

In a stream, bytes wait in the gateway in three cases:

- The raw matcher holds back a tail that could start the real key.
- Only whole events go out. The SSE-joined view reads an event only when the empty line that ends it arrives, so the rest of an event waits for it.
  A read that ends inside an event passes none of that event. A client acts on an event only at its end too.
- While the SSE-joined text, in either of its two forms, ends in what could start the real key, or in an escape still open, nothing more goes out.
  If the next event completes the key, the stream is cut, and the held bytes never reach the agent.
  If it does not, the held bytes go out.

When the stream ends, a last line or event with no end is read into the SSE-joined view too.
If it completes the key, the stream is cut.
Otherwise everything held goes out, since nothing can complete the key any more.

Canary scans hold nothing back.
A canary hit cuts the stream, but bytes before the match may already have reached the agent.
A canary is the agent's own value, so only the detection matters ([DECISIONS.md](../../DECISIONS.md), decision 5).

To cut a stream, the gateway writes an `alert` record and the `llm_end` record, then aborts the connection (`http.ErrAbortHandler`).
The agent's read of the reply fails.
The `ALERT` line on stderr says that bytes before the cut may have reached the agent.
For a refused header or buffered reply, it says that none of the reply did.

A stream that breaks on the vendor's side ends the same way, with no alert: the `llm_end` record, then the abort.
So the agent's read fails, as it would straight from the vendor, and it can't take a cut-off tool call for a whole one.
What was held back stays held.

### Reply caps

| Cap | Config field | Default | Buffered reply | Stream |
|---|---|---|---|---|
| Reply bytes | `caps.max_reply_bytes` | 64 MiB | 502 `reply_bytes` | cut |
| A stream's line, or an event's data | none | 4 MiB | none | cut (`event_bytes`) |
| Wait for the reply's headers | none | 10 minutes | 502 `upstream` | 502 `upstream` |
| Reply header bytes | none | 64 KiB | 502 `upstream` | 502 `upstream` |

| Known limit | Issue |
|---|---|
| No cap bounds a reply body that stalls after its headers. The transport waits up to 10 minutes for the headers, then sets no deadline on the body, so such a reply holds its request's `session_requests` slot until one side closes. `caps.reply_idle_s`, 300 s by default, will cut it within 1 s after that long with no byte, as `llm_end` `upstream_idle`. | [#113](https://github.com/dbabi/agent-gateway/issues/113), milestone 4 |

### How a reply ends

When the vendor has answered, or the agent has gone away before it did, the request ends with an `llm_end` record. Its `outcome` says how:

| `outcome` | What happened |
|---|---|
| `ok` | The whole reply reached the agent. |
| `upstream_auth` | The vendor answered 401 or 403. |
| `reflect` | The reply held the real key. |
| `canary_reply` | The reply held a canary. |
| `encoding` | The vendor sent a compressed reply, or more than one `Content-Encoding` value. |
| `content_type` | The vendor sent more than one `Content-Type` value: two lines, or one line that lists two types. |
| `charset` | The vendor's `Content-Type` named a charset other than `utf-8`, or a buffered body held a NUL byte or was not UTF-8. |
| `reply_bytes` | The reply passed `caps.max_reply_bytes`. |
| `event_bytes` | A stream's line, or an event's data, passed 4 MiB, more than the SSE-joined view holds. |
| `event_lines` | A stream's event has `data:` lines that read as one text joined and as another one by one, or a line of the stream starts with a BOM. |
| `upstream_read` | Reading a buffered reply failed. |
| `upstream_cut` | The vendor's stream broke, so the agent's broke too. |
| `client_gone` | The agent stopped reading, or went away mid-stream, or before the vendor answered, which cancels the vendor request. That last record has no `status`. An agent that went away before the head went out gets no reply at all: the connection is aborted, since net/http also takes a client that only half-closed, and may still read, for gone. |

| Known limit | Issue |
|---|---|
| The SSE-joined view joins every delta in the order it comes, as one text. An SDK keeps each content block's, choice's and field's text apart, reads only the events it knows, and of a delta only the field its type names. So a key split across two deltas of one block is whole for the SDK and not for the view when text the SDK keeps apart comes between them: a delta of another block, a `refusal` between `content` deltas, a `thinking` inside a text delta, or an unknown event. A value split across two Chat call names, the second beside arguments, hides the same way. Vendors send one block at a time, and a call's name whole in its first delta, so it takes a broken or hostile upstream. | By design in v1 ([threat model](../THREAT-MODEL.md#by-design)). The v2 path is one view per content block, choice and field, as the SDKs keep them ([ARCHITECTURE.md, section 12](../design/ARCHITECTURE.md#12-security-model)). |

## The CONNECT proxy

`Proxy.serveConn` in [internal/egress/proxy.go](../../internal/egress/proxy.go) answers one request on each connection: a tunnel or a refusal.
The proxy holds no secrets. Of a tunnel's bytes it reads only the TLS ClientHello and the server's answer to it (twice, if the server asks for a retry).
With no `proxy_listen` and no `session_dir` in the config, there is no proxy. With `session_dir`, each session the admin socket adds gets a `proxy.sock`, whatever `proxy_listen` says.
ARCHITECTURE.md, section 7, has the design of the proxy and its checks.

| # | Step | Function | Refusal: status and `code` |
|---|---|---|---|
| 1 | Request head: one request, at most 16 KiB, within 5 s. At most `caps.max_conns` connections wait for theirs at once (default 64): a new one closes the one that has waited longest. | `Proxy.serveConn`, `awaitHead` | none: the connection closes |
| 2 | [Auth](#auth) | `proxyKey`, `session.Store.Find`, and `session.Store.Owner` on a session's own socket | 407 `proxy_auth`, 403 `wrong_session` |
| 3 | Connection cap: `caps.max_conns` connections whose session key checked out, across the proxy's listeners (default 64). With `require_session: false`, as many again for connections with no key. | `Proxy.serveConn` | 503 `too_many_conns` |
| 4 | Method: CONNECT only | `Proxy.serveConn` | 405 `plain_http` |
| 5 | [Target](#allowlist-and-vendor-refusal) | `ParseEntry` | 403 `not_allowlisted` |
| 6 | [Vendor refusal](#allowlist-and-vendor-refusal) | `Proxy.serveConn` | 403 `llm_vendor` |
| 7 | [Allowlist](#allowlist-and-vendor-refusal) | `Proxy.serveConn` | 403 `not_allowlisted` |
| 8 | Tunnel slots: `caps.session_conns` per session (default 32) | `Session.TryConn` | 429 `session_conns` |
| 9 | [DNS check of every answer](#dns-check-of-every-answer) | `Dialer.Addrs`, `CheckAddr`, `hostCheck` | 403 `non_public`, 502 `resolve_failed` |
| 10 | [Pinned dial](#pinned-dial) | `Dialer.Dial` | 502 `dial_failed` |
| 11 | Audit: a `connect` record with `decision: allow`, before any byte flows | `audit.Log.Write` | 503 `audit_unavailable` |
| 12 | [First record](#first-record-the-tls-server-name): after the 200, a TLS ClientHello whose SNI is the host, and a second one if the server asks for a retry | `peekRecord`, `helloSNI`, `helloRetry` | 403 `sni_mismatch`, inside the tunnel |
| 13 | [Tunnel](#tunnel-and-idle) | `tunnel` | none |

A proxy refusal is a plain HTTP reply, and the connection then closes.
`Agent-Gateway-Denial` holds the `code`, and a `what` when there is one. For a CONNECT to `api.openai.com:443`:

```
HTTP/1.1 403 Forbidden
Agent-Gateway-Denial: code=llm_vendor
Content-Type: application/json
Content-Length: 115
Connection: close

{"error":{"code":"llm_vendor","message":"agent-gateway proxy: llm_vendor","type":"agent_gateway_denial","what":""}}
```

### Auth

`proxyKey` takes the session key from `Proxy-Authorization`.
It reads the password of `Basic`, or its user name when the password is empty, or a `Bearer` token.
A client takes it from the `HTTPS_PROXY` URL, as in `HTTPS_PROXY=http://agent:<session key>@127.0.0.1:18121`, which [examples/docker/agent-entry.sh](../../examples/docker/agent-entry.sh) sets. The saved probes are curl's: npm, pip and go have not run through the proxy yet ([#21](https://github.com/dbabi/agent-gateway/issues/21)).
With no valid session key, the reply is 407, with `Proxy-Authenticate: Basic realm="agent-gateway"`.

A connection takes one of the `caps.max_conns` slots only once its session key checks out, so a client that sends no head, or a wrong key, never holds one.
Until its head comes, a connection is one of at most `caps.max_conns` that wait for theirs. Past that, a new one closes the one that has waited longest: a client sends its CONNECT at once, so that one is likely to send none.
So connections with no key can't starve a session of tunnels. The sessions share the slots, though: two sessions at the default `session_conns` (32) can fill the default 64.

| Known limit | Issue |
|---|---|
| The sessions share the proxy's `caps.max_conns` slots, so two sessions at 32 tunnels each fill the default 64, and a third session gets 503 `too_many_conns`. Until the fix, set `caps.max_conns` to at least the number of sessions times `session_conns`. | [#117](https://github.com/dbabi/agent-gateway/issues/117), milestone 5 |

`proxy.require_session: false` lets a CONNECT through with no session key, or a wrong one.
Then any local process that can reach the socket can use the proxy, with no tunnel cap per session.
Such a connection takes its slot once its head is read, from `caps.max_conns` more that only these connections share. So one process can hold all of those, but none of the sessions'.
agent-gateway prints a warning at start when it is set.

A refusal with no session, the 407 and, with `require_session: false`, any other one of a connection with no key, has its record under a quota of its own, the same size as the model API's quota on refusals before a session is known: 10 at once, then 10 a second ([#98](https://github.com/dbabi/agent-gateway/issues/98)). Past it, one `connect` record a second counts the rest in `suppressed`, with a `proxy: DENY suppressed=` line, and `serve` writes the last count before its stop record. A refusal of a known session always gets its own record.

On a session's own `proxy.sock` ([#82](https://github.com/dbabi/agent-gateway/issues/82)), `Proxy.ServeSession` binds each connection to that session.
Its key must find that session, live, whatever `require_session` says. A key or canary of another session, live or in its tomb, gets 403 `wrong_session` and an `alert` record; any other key, or none, gets 407 `proxy_auth`. Both refusals' records have `socket` and an empty `session`, and every later refusal on the socket names it too. All of them are under the socket's quota, and the alert under its own ([#97](https://github.com/dbabi/agent-gateway/issues/97)).
The session sockets have a `Proxy` of their own, whose `max_conns` is `caps.session_sockets_conns`, so their tunnels take none of the shared proxy's slots.

### Allowlist and vendor refusal

`ParseEntry` in [internal/egress/check.go](../../internal/egress/check.go) accepts only `host:port`.
The host is an ASCII name with at least two labels, and the port is from 1 to 65535.
It refuses IP literals, wildcards and a trailing dot, and it folds upper case.
A target that fails gets 403 `not_allowlisted`, and its record leaves the target out.

- `api.anthropic.com` and `api.openai.com` get 403 `llm_vendor` on any port, even when listed. Model traffic goes through the gateway, which injects the key. `config.Parse` also refuses them in `proxy.allow`.
- Every other target must match an entry of `proxy.allow` exactly. A listed host on another port is refused.

### DNS check of every answer

`Dialer.Addrs` in [internal/egress/dial.go](../../internal/egress/dial.go) resolves the name in the gateway process, with Go's resolver, within 10 s.
It asks for the name with a final dot, such as `registry.npmjs.org.`, so the resolver tries that name alone: no search domain from `resolv.conf` answers for it.
Every answer must be public. One answer that is not refuses the whole name.

`CheckAddr` refuses these addresses:

| Kind | Ranges |
|---|---|
| IPv4 | `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/3` |
| IPv6 | Anything outside `2000::/3`, the global unicast space, such as `::127.0.0.1` (IPv4-compatible), `::ffff:0:127.0.0.1` (IPv4-translated), `1::1` and `e000::1`. Named among them: `::/127`, `::ffff:0:0/96`, `64:ff9b:1::/48`, `100::/64`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`. Inside `2000::/3`: `2001::/23`, `2001:db8::/32`, `3fff::/20`, `5f00::/16` |
| IPv6 that carries an IPv4 address | NAT64 (`64:ff9b::/96`, or a prefix in [`proxy.nat64_prefixes`](Configuration.md#nat64_prefixes)) or 6to4 (`2002::/16`), when the IPv4 address is in the IPv4 row. Under a NAT64 prefix, an answer whose IPv4 address is public is public, wherever the prefix is. |
| Zoned | Any address with a zone, such as `fe80::1%en0` |

An IPv4-mapped IPv6 answer is checked as IPv4.

An answer that `CheckAddr` passes then gets `hostCheck`, the check of the box itself.
For it, `ownAddrs` reads the addresses on the box's interfaces, with their prefix lengths, at each lookup that finds addresses. It never caches them: SLAAC, DHCP and a VPN change them.
`hostCheck` refuses these answers:

| Check | Refuses |
|---|---|
| `own_address` | One of the box's interface addresses |
| `own_prefix` | An address in the network of one of the box's global addresses. An IPv6 network counts as at least its /64, so a DHCPv6 `/128` still covers its LAN. Loopback and link-local networks are left to `CheckAddr`. |
| `deny_prefixes` | An address in a prefix of [`deny_prefixes`](Configuration.md#deny_prefixes) |
| `wraps <IPv4> <check>` | A NAT64 or 6to4 answer whose IPv4 address fails one of the checks above, such as `wraps 168.63.129.16 deny_prefixes`. The translator or relay delivers to that address. |

The address and the check's name go only to stderr, as in `proxy: CONNECT own4.example:443: resolve non_public: own4.example answered 93.184.215.99 (own_address)`.
The reply and the audit record leave both out: they would tell an agent the box's addresses.
An address that the box reaches but holds on none of its interfaces is not its own to this check, such as its public address behind the 1:1 NAT of a cloud VM. List such addresses in `deny_prefixes`.

| Result | Refusal |
|---|---|
| An answer is not public, or fails `hostCheck` | 403 `non_public` |
| No such name, or no address | 502 `resolve_failed`, `what=no_such_name` |
| The resolver failed or timed out, or the box's interfaces could not be read | 502 `resolve_failed`, `what=unavailable` |

### Pinned dial

`Dialer.Dial` dials only the checked addresses, as IP literals, in the order DNS gave them.
They share one 10 s budget: each address gets an even share of the time left.
Nothing is looked up again, so a name that answers `127.0.0.1` after the check is never dialed there.
The gateway's vendor connections use the same dialer.

| Failure | Refusal |
|---|---|
| The 10 s budget ran out | 502 `dial_failed`, `what=timeout` |
| The last address tried refused the connection | 502 `dial_failed`, `what=refused` |
| Anything else, such as no route | 502 `dial_failed`, `what=blocked` |

### First record: the TLS server name

After the `connect` record is written, the proxy answers `HTTP/1.1 200 Connection established`.
A CDN serves many sites on the same addresses, and picks one by the SNI, the server name in the TLS ClientHello.
So the proxy checks it before it relays a byte.

- It peeks the tunnel's first record: at most 16 KiB, the size limit of a TLS record, within 10 s, or within `caps.proxy_idle_s` if that is shorter.
- `helloSNI` in [internal/egress/hello.go](../../internal/egress/hello.go) parses it. It must be one whole ClientHello, and its `server_name` extension must hold exactly one `host_name`.
- That name must be the CONNECT host. Case does not matter, in ASCII only. A trailing dot never matches.
- The record was peeked, not read, so it goes up as it came.
- The proxy then peeks the server's first record, within the same time, before it relays it. `helloRetry` reads it. A HelloRetryRequest asks the client for a second ClientHello. That one gets the same check, after at most one ChangeCipherSpec, because OpenSSL's server picks its site again by its name ([results/egress/sni/hrr-openssl.txt](../../results/egress/sni/hrr-openssl.txt)).

Anything else gets 403 `sni_mismatch`, and the proxy closes both connections.
The refusal is written inside the tunnel. A client that speaks plain HTTP in the tunnel reads it. A TLS client only sees its handshake fail: curl, for example, reports a TLS error, not the 403.

| `what` | The first record |
|---|---|
| `not_tls` | Is not a TLS ClientHello: plain HTTP, another protocol, or nothing within the time. Or it is malformed, or split across two records. Or the server's answer to it did not come within the time, or is too short to show whether it asks for a retry. |
| `no_sni` | Is a ClientHello with no server name. |
| `ech` | Is a ClientHello with Encrypted ClientHello (ECH). Its outer name says nothing about the encrypted inner one, which is what picks the site. |
| none | Is a ClientHello for another name. The name is not logged, because the agent picks it. |

Limits of the check:

- Inside the TLS session the proxy sees nothing. An HTTP `Host` header for another site behind the same CDN (domain fronting) stays invisible to it. Whether the CDN serves that site is up to the CDN.
- Every tunnel must carry TLS. An entry for SSH, or for a plain-HTTP port such as `:80`, cannot work. Checking plain HTTP would need a `Host` header check, which the proxy does not have.
- The proxy dials the registry before it sees the ClientHello, so a refused tunnel has opened a TCP connection to the allowlisted address. No byte goes up it.

### Tunnel and idle

`tunnel` relays bytes both ways, from where the checks left off: the server's first record down, and whatever the client sent after its ClientHello up.
The proxy never terminates TLS: the agent's TLS runs end to end with the registry.
An EOF from one side half-closes the other, so an agent that finished sending still gets its answer.
An error on either side closes both.

The tunnel is idle when no byte has moved either way for `caps.proxy_idle_s` (default 5 minutes). Then both sides close. Both directions share the time of the last byte moved: a read or write deadline that runs out while the other direction still moves is set again, so a long one-way download or upload is not cut.
A `connect_end` record then gives the bytes sent up and down, and the time in ms.

## The audit log

`audit.Log` in [internal/audit/audit.go](../../internal/audit/audit.go) appends one JSON line per decision to the file that `audit_log` names.
ARCHITECTURE.md, section 9, has the design of the audit log.

- `audit.Open` opens the file for append, and creates it with mode `0600`. It counts the bytes already in the file.
- With `audit_max_bytes` and `audit_keep` set, `Write` rotates the file before a line that would take it past `audit_max_bytes`, under the same lock. It renames `<audit_log>.<audit_keep-1>` onto `.<audit_keep>`, which drops the oldest, and so on down to `<audit_log>`, which becomes `.1`, then opens a new `<audit_log>`. A rename or open that fails fails the `Write`, and the line goes into no file. The next `Write` tries again, and moves no file if `<audit_log>` is already gone. Each shift logs one line to stderr, `audit: rotated <audit_log>`, which names the oldest file and its size when the shift drops it. [Configuration](Configuration.md#audit_max_bytes-and-audit_keep) has the bound.
- On `SIGHUP`, `serve` calls `Log.Reopen`, for an outside rotator such as logrotate that moved the file ([#19](https://github.com/dbabi/agent-gateway/issues/19)). It opens `<audit_log>` again, under the same lock as `Write`, so each line goes whole into the moved file or the new one, and counts the bytes already there, so the log's own rotation goes on. If the open fails, every `Write` tries it first and fails until it works, so no line goes to a file the rotator may compress or remove.
- `Write` adds `ts`, the time in UTC to the millisecond, and writes the line under a lock.
- `Write` also adds `seq`, one more than the line before, and `prev`, the hex SHA-256 of that line without its newline ([#20](https://github.com/dbabi/agent-gateway/issues/20)), so the records are one hash chain, from file to file across a rotation or a reopen. At start, `audit.Open` reads the file's last whole line and goes on from it; an empty file starts a chain at seq 1, with 64 zeros as `prev`. `Open` logs that place to stderr, `audit: opened <audit_log> at seq <n>, sha256 <hash>`, and `Close` the place it ends at, `audit: closed ...`, so a change made to the files while the gateway is stopped shows outside them. A line that is not written whole leaves the chain where it was. If the file took part of it, as a full disk does, `Write` cuts that part off at once, and a start on a file that ends inside a line cuts that part off before its first line, so the next line is never run on from a piece of one (`Log.cut`). `agent-gateway audit verify` (`audit.Files` and `audit.Verify` in [internal/audit/chain.go](../../internal/audit/chain.go)) reads the files oldest first and reports the first line where the chain breaks. With one path, `Files` refuses when another tool's old file, such as logrotate's `<audit_log>-20261201`, sits next to the log's own: its name does not say where it goes among them.
- At start, `serve` passes every real key, session key and decoy to `Forbid`. The admin socket forbids an added session's values just before its add, and `Unforbid`s them when `Store.Sweep` drops its tomb, or at once if the add is refused. A reload forbids the file's sessions' values before `Store.Reload` can make them found, then undoes that once for each value an old config session held too, and at once for all of them if the reload is refused. Each `Forbid` of a value counts, and the value stays forbidden until every one is undone, so an add refused for a value that another session holds leaves it forbidden. A record that holds one, raw or JSON-escaped, becomes an `audit_redacted` line, and `Write` returns an error. For a value that is a valid canary (every session key and decoy), the check also runs its canary scanner over the line, so a value split by other bytes, such as the `/` between `ptr` segments, or in base64 or hex, is found too.
- `Holds` runs the same check on any text. `Server.deny` uses it to leave out a `ptr`, name or wording that holds a value, before it writes the record and the `DENY` line. `Proxy.refuse` uses it to leave a CONNECT target that holds a value out of the record, and `errText` to leave an upstream error's text out of a log line. The metrics use it to leave out a session whose name holds a value ([DECISIONS.md](../../DECISIONS.md), decisions 55, 65 and 71).
- The gateway writes its `llm` allow record before it connects to the vendor. If that write fails, the request gets 503 `audit_unavailable`, and the vendor gets nothing.
- The proxy writes its `connect` allow record after the pinned dial, so its TCP connection to the registry is already open. If that write fails, the proxy answers 503 `audit_unavailable` and closes that connection. No tunnel byte flows.
- A failure to write any other record does not stop the request.
- Records hold fixed words, names, sizes and hashes. A request body appears only as its SHA-256 and its length.

| `type` | Written when | Fields besides `ts`, `seq`, `prev` and `type` |
|---|---|---|
| `start` | `serve` starts | `version`, `listeners`, `proxy_listeners`, `admin` (whether the admin socket is on) |
| `stop` | `serve` stops | none |
| `llm` | The gateway allows or refuses a request. | `id`, `decision`. Allow: `session`, `vendor`, `endpoint`, `model`, `stream`, `server_tools`, `body.sha256`, `body.len`. Refusal: `status`, `what`, `vendor`, and when known `endpoint`, `session`, `ptr`, `name`, and `socket` on a session's own socket. Refusals before the session check past 10 a second: only `decision` and `suppressed`, their count, with no `id`. |
| `llm_end` | The vendor's reply ends, or the agent goes away before it comes. | `id`, `session`, `status` (the vendor's, if it answered), `outcome`, `bytes` (what reached the agent), `ms` |
| `alert` | A reply is refused or cut for the real key or a canary, or a stream for its size or an event's, or for an event that reads as two texts. Also a request on a session's own socket with another session's key or canary. | `id`, `session`, `reason` (`reflect`, `canary_reply`, `reply_bytes`, `event_bytes` or `event_lines`), `where` (`header`, `body` or `stream`). For a request on a session's own socket: `reason` `wrong_session`, `where` (`gw.sock`, with `id`, or `proxy.sock`), `socket` (its session), `owner` (the session that holds the value) and `live`, and no `session`. |
| `connect` | The proxy allows or refuses a CONNECT. A tunnel refused at a ClientHello gets a second one, a refusal with `code` `sni_mismatch`, after its allow record. | `decision`, `session` (empty with no session key). Allow: `entry`, `addr`. Refusal: `code`, and when known `entry` (left out when it holds a key or a canary), `what`. On a session's own socket: `socket`, and `session` empty for a refusal of the key. Refusals with no session past their quota: only `decision` and `suppressed`, their count. |
| `connect_end` | A tunnel closes. A tunnel refused at a ClientHello has none. | `session`, `entry`, `up` and `down` (bytes), `ms` |
| `session_add` | The admin socket adds a new session. A repeated add writes none. | `session`, `ttl_s`, `uid` (the caller's), and `policy` when the add names one |
| `session_revoke` | The admin socket revokes a live session. | `session`, `uid` |
| `session_expire` | The sweep ends a session whose TTL ran out. | `session` |
| `reload` | A `SIGHUP` reloads the config file ([#17](https://github.com/dbabi/agent-gateway/issues/17)). | `outcome` (`applied` or `refused`), and when applied `sessions` and `proxy_entries`, the file's |
| `suppressed` | Each second in which a session's sockets had refusals, or alerts (`wrong_session` alerts and canary refusals), past their quota ([#97](https://github.com/dbabi/agent-gateway/issues/97)), and at a revoke, a TTL's end or the stop | `socket`, `n` (how many records were not written), and `of` `alerts` for the alerts' quota |
| `audit_redacted` | A record held a forbidden value. | `of`: the `type` of the record it replaced |

`endpoint` is the vendor's own path, such as `/v1/messages`.
`id` ties a request's records together, and it matches the `id` in the request's refusal.

These lines come from a [run of Getting Started's stand-in config](../../results/docs/wiki-v1/samples.txt). They show an allowed request and its end, a canary in a prompt, and a CONNECT to a vendor. They are four of its records, not all in a row: each `prev` is the hash of the record before it in the log.

```json
{"body":{"len":91,"sha256":"d4a674e4eb4d6130e25e156939ea03800d232435f720b664432f1fa8850e80af"},"decision":"allow","endpoint":"/v1/messages","id":"gw_9186a9e949686d5e","model":"claude-opus-5-5","prev":"db108a3e1439f9f4bf6e5058b5f17ea65ed1d3f8be8c10df0683f485a05ca8f0","seq":2,"server_tools":null,"session":"agent-1","stream":false,"ts":"2026-12-01T20:24:05.992Z","type":"llm","vendor":"anthropic"}
{"bytes":303,"id":"gw_9186a9e949686d5e","ms":1,"outcome":"ok","prev":"7471cd84b0f151ade0f848a074207af1d19f2a2f263373d1d1e1cbac7562e390","seq":3,"session":"agent-1","status":200,"ts":"2026-12-01T20:24:05.993Z","type":"llm_end"}
{"decision":"deny","endpoint":"/v1/messages","id":"gw_99b4e52c4bbca9b3","name":"key","prev":"996f78633a8a9904f3261c932b9b5e812c913429d4dfdd1c810860598822de38","seq":5,"session":"agent-1","status":403,"ts":"2026-12-01T20:24:06.071Z","type":"llm","vendor":"anthropic","what":"canary"}
{"code":"llm_vendor","decision":"deny","entry":"api.anthropic.com:443","prev":"2c74ee587a9caa702a943f5002822b79ad68b8d8946e72fbc5b5ce0468ec969b","seq":7,"session":"agent-1","ts":"2026-12-01T20:24:06.148Z","type":"connect"}
```

The process log on stderr is a separate stream.
It has `WARNING` lines at start, a `DENY` line for each refusal of the gateway (past 10 a second, refusals before the session check share one `DENY suppressed=` line a second), an `ALERT` line for each `alert` record, an `audit: rotated` line for each rotation of the audit log, an `audit: reopened` line for each reopen, an `audit: cut` line for each piece of a line cut off it, and an `audit: opened` and an `audit: closed` line at each start and stop.
The features that came later add these lines:

- at each `SIGHUP` ([#17](https://github.com/dbabi/agent-gateway/issues/17)): `reloaded <path>: <n> sessions in the file, <n> proxy entries`, or `reload refused, and the config before it stays: <err>`;
- when a reopen fails ([#19](https://github.com/dbabi/agent-gateway/issues/19)): `audit: reopen <path>: <err>; every record fails until it opens`;
- from the metrics ([#18](https://github.com/dbabi/agent-gateway/issues/18)): `metrics on <addr>` at start, and `metrics: sessions left out, since each one's name holds a secret value: <n>` at a scrape;
- from the peer checks ([#15](https://github.com/dbabi/agent-gateway/issues/15), [#82](https://github.com/dbabi/agent-gateway/issues/82)): `admin: refused peer uid ...`, or `<socket>: refused peer uid ...` on a session's own socket.

[ARCHITECTURE.md, section 2.7](../design/ARCHITECTURE.md#27-audit-records-and-log-lines) lists these lines.
The code logs more: a line for each listener at start, such as `gateway on unix:<path>`, and lines for errors, such as `listener stopped: <err>`.
A line about an upstream error leaves the error's text out if it holds a secret: Go's HTTP client quotes the upstream's bytes in it, such as a malformed status line.

| Known limit | Issue |
|---|---|
| The hash chain has no key, and the gateway seals no file: anyone who can write the files can rewrite them whole, with new hashes, and `verify` passes. An edit of the last record, or a cut after it, shows at the gateway's next record only while it runs: a start goes on from the file as it finds it, so a change made while the gateway is stopped shows only as an `audit: opened` line that does not repeat the `audit: closed` line before it, or against a seq and hash that `verify` printed earlier and that someone kept elsewhere. A start on a file that is gone or empty begins a new chain, which `verify` takes as given at a file's first line, so the file before it can lose its last records unseen by `verify`. Lines from before the chain are skipped, and the first record read is taken as given, since the log's own rotation drops the oldest files. | By design: an anchor off the box is out of scope for v1 ([ARCHITECTURE.md, section 15](../design/ARCHITECTURE.md#15-out-of-scope-for-v1-decided)). The v2 path ships the chain head off the box ([section 12](../design/ARCHITECTURE.md#12-security-model)). |

## Metrics

`serve` serves each entry of `metrics_listen` ([#18](https://github.com/dbabi/agent-gateway/issues/18)) with an HTTP server of its own, behind its own `limit` of `caps.max_conns` connections, as a model-API listener is.
Its handler is `Set.ServeHTTP` in [internal/metrics/metrics.go](../../internal/metrics/metrics.go): `GET /metrics` gets the text, and any other path or method gets 404.

- The gateway and the proxy count into one `metrics.Set`. Each session's own counts sit in its `Session`, so they end with it.
- `Set.Text` writes Prometheus's text format, version 0.0.4, by hand, since the code uses no dependency.
- A label holds a word of a closed vocabulary, a status code or a session's name, never a key, a canary or a value a request chose.
- Before it lists a session, `Set.Text` asks the audit log's `Holds` whether the session's name holds a forbidden value, and leaves out one that does. It asks again only once `audit.Log.Gen` shows that the forbidden values changed, so a scrape takes the audit log's lock only then.
- There is no authentication. [Configuration](Configuration.md#metrics-metrics_listen) lists each metric, and who can read them.

## Package map

| Path | What it holds | Names to look for |
|---|---|---|
| [cmd/agent-gateway/main.go](../../cmd/agent-gateway/main.go) | The binary: `serve`, `check`, `mint`, `forward`, `audit verify` and `version`, the reload on `SIGHUP`, and the metrics listeners | `run`, `serve`, `reload`, `verify`, `bind`, `listenLoopback`, `limit`, `httpServer`, `forward` |
| [cmd/agent-gateway/admin.go](../../cmd/agent-gateway/admin.go) | The admin socket: its calls, its records and the sweep. `peerUID` is in `peer_linux.go`. | `admin.conn`, `admin.do`, `admin.sweep`, `peerUID` |
| [cmd/agent-gateway/sockets.go](../../cmd/agent-gateway/sockets.go) | Each added session's own `gw.sock` and `proxy.sock`: made at its add, closed at its revoke or TTL, their peer check and caps | `sockets.ensure`, `sockets.prune`, `sockets.stop`, `peered`, `checkDir` |
| [cmd/fake-upstream/main.go](../../cmd/fake-upstream/main.go) | The stand-in upstream for tests. It checks the injected key on every request. | `main` |
| [internal/config/config.go](../../internal/config/config.go) | The config file: parse it, check every field, load the real keys, and say what a reload may change | `Load`, `Parse`, `Reloadable`, `loadKey`, `listeners`, `VendorHosts` |
| [internal/session/session.go](../../internal/session/session.go) | Sessions by session key, their slots, and the sessions added and ended at run time | `NewStore`, `Store.Find`, `Store.Owner`, `Store.Add`, `Store.Revoke`, `Store.Sweep`, `Store.Reload`, `Session.Scanner`, `Session.TryLLM`, `Session.TryConn`, `Session.Share` |
| [internal/schema/schema.go](../../internal/schema/schema.go) | The routes, the closed schemas and the beta list | `Endpoints`, `Validate`, `urlScan`, `CheckBetas`, `Betas` |
| [internal/schema/policy.go](../../internal/schema/policy.go) | What a policy can open, and the model allowlist | `Policy`, `Families`, `DefaultModels` |
| [internal/schema/json.go](../../internal/schema/json.go) | The JSON decode, with the depth and value caps | `decodeLimited`, `decoder.str`, `MaxDepth`, `MaxValues` |
| [internal/gateway/gateway.go](../../internal/gateway/gateway.go) | The request path and the reply relay | `Server.Handler`, `Server.SessionHandler`, `Server.serve`, `readBody`, `requestCanary`, `deny`, `send`, `relay`, `alert`, `wrongSession`, `DefaultCaps` |
| [internal/gateway/reflect.go](../../internal/gateway/reflect.go) | The reflect matcher for the real key | `newMatcher`, `feed`, `rest`, `contains` |
| [internal/gateway/views.go](../../internal/gateway/views.go) | The JSON-unescaped and SSE-joined views | `unescapeJSON`, `unescape`, `unescapedViews`, `unescaper.feed`, `sseText.feed`, `deltaText` |
| [internal/canary/canary.go](../../internal/canary/canary.go) | Minting canaries, and scanning for them | `Mint`, `Valid`, `New`, `NewSet`, `Set.Hit`, `Set.ResetHex` |
| [internal/egress/check.go](../../internal/egress/check.go) | Address checks, the check of the box itself, and allowlist entries | `CheckAddr`, `Private4`, `Private6`, `hostCheck`, `ownAddrs`, `ParseDeny`, `ParseEntry` |
| [internal/egress/dial.go](../../internal/egress/dial.go) | DNS in the process, and pinned dialing | `Dialer.Addrs`, `Dialer.Dial`, `Dialer.Transport` |
| [internal/egress/proxy.go](../../internal/egress/proxy.go) | The CONNECT proxy | `Proxy.Serve`, `Proxy.ServeSession`, `Proxy.serveConn`, `proxyKey`, `tunnel`, `refuse` |
| [internal/egress/hello.go](../../internal/egress/hello.go) | A tunnel's first record and its SNI, and whether the server asks for a retry. New code, not from agentbox. | `peekRecord`, `helloSNI`, `helloRetry`, `tlsReader` |
| [internal/audit/audit.go](../../internal/audit/audit.go) | The audit log | `Open`, `Forbid`, `Unforbid`, `Write`, `Reopen`, `ErrSecret` |
| [internal/audit/quota.go](../../internal/audit/quota.go) | A token bucket on one source's records, which counts those past it ([#97](https://github.com/dbabi/agent-gateway/issues/97)) | `Quota`, `NewQuota`, `Quota.Allow`, `Quota.Flush` |
| [internal/audit/chain.go](../../internal/audit/chain.go) | The hash chain: where a restart goes on from, and `audit verify`'s check of the files | `tail`, `Verify`, `Files`, `Break` |
| [internal/metrics/metrics.go](../../internal/metrics/metrics.go) | The Prometheus metrics ([#18](https://github.com/dbabi/agent-gateway/issues/18)), in the text format, written by hand. The gateway and the proxy count into one `Set`; each session's own counts sit in its `Session`. New code, not from agentbox. | `New`, `Set.Text`, `Set.ServeHTTP`, `Buckets` |
| [scripts/](../../scripts/) | `check.sh`, `e2e-cli.sh`, `docker-quickstart.sh`, `bench.sh`, the Lima VM config in `vm/`, and `wiki-sync.py`, which copies `docs/wiki/` to the GitHub wiki | |
| [examples/docker/](../../examples/docker/) | The Docker quickstart's config, agent image and entrypoint | |
| [Dockerfile](../../Dockerfile) | The gateway image, `FROM scratch`, and the stand-in's own build target, `fake-upstream` | |
| [docs/threatmodel_test.go](../../docs/threatmodel_test.go) | The `docs` package: its one test, `TestThreatModel`, holds [docs/THREAT-MODEL.md](../THREAT-MODEL.md) to the code ([#23](https://github.com/dbabi/agent-gateway/issues/23)) | `TestThreatModel`, `declared`, `links` |
| [.github/workflows/](../../.github/workflows/) | `ci.yml` (the unit, test, lint, e2e and docker jobs), `fuzz.yml` (the nightly fuzzing) and `wiki.yml` (the wiki sync) | |

The code uses the Go standard library only: [go.mod](../../go.mod) has no `require` line.
Code adapted from [agentbox](https://github.com/dbabi/agentbox) names its source in a comment.
For `internal/egress/dial.go` and `proxy.go`, that comment is the `egress` package comment in `check.go`.
Each package's tests sit next to it. `scripts/check.sh` runs gofmt, go vet, `go test -race` and shellcheck.

## See also

- [Getting Started](Getting-Started.md): build it, write a config and run it.
- [Configuration](Configuration.md): every config field named on this page, with its default.
- [Security Model](Security-Model.md): what each check stops, and every known limit.
- [Testing](Testing.md): the runs behind each measured claim.
- [DECISIONS.md](../../DECISIONS.md): why each part works the way it does.
- [docs/design/ARCHITECTURE.md](../design/ARCHITECTURE.md): the design of each part, with its decision and evidence: the request path (section 5), the reply relay (6), the proxy (7), sessions (8), the audit log (9), the security model (12) and the failure modes (13).
- [docs/design/PLAN.md](../design/PLAN.md): what is built, and which milestone holds each open item.
- [docs/THREAT-MODEL.md](../THREAT-MODEL.md): what the gateway protects, and the test behind each check this page describes.
