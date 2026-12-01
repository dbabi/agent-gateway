# Security Model

> **Early alpha (v0). Do not use it to protect anything that matters yet.**
> agent-gateway has run only on loopback, with fake keys and stand-in upstreams. A run against the real vendors is planned ([#21]).
> The first code audit found 44 problems, 12 of them high priority. All of them are fixed ([milestone 2](https://github.com/dbabi/agent-gateway/milestone/2)). Two gaps of that milestone's last gate clause are still open, in milestone 5 ([#116], [#117]).
> [PLAN.md](../design/PLAN.md) has the state of each milestone's gate.

This page says what agent-gateway protects, who it defends against, where its trust boundaries are, what each check stops, and what it does not stop yet.
It describes the code on `main` on 2026-12-01 (`7a08f4a`). [The first code audit](#the-first-code-audit) names each of that audit's fixes, and the issues this page links name the later work.
[How It Works](How-It-Works.md) walks through the same checks step by step. [Configuration](Configuration.md) has every field and its default.
The [threat model](../THREAT-MODEL.md) is the short form: the assets, the attackers and their goals, the trust boundaries, the test that proves each check, and the known limits.
[ARCHITECTURE.md, section 12](../design/ARCHITECTURE.md#12-security-model) is the design record of this model: each threat with its control and its residual, a v2 path for each residual, and the limits of the tests. Its [section 13](../design/ARCHITECTURE.md#13-failure-modes) lists the failure modes, and [section 15](../design/ARCHITECTURE.md#15-out-of-scope-for-v1-decided) what v1 leaves out.

To report a vulnerability, go to [Reporting a vulnerability](#reporting-a-vulnerability).

Contents:

- [What the gateway protects](#what-the-gateway-protects)
- [Who attacks, and how](#who-attacks-and-how)
- [Trust boundaries](#trust-boundaries)
- [What each check stops](#what-each-check-stops)
- [What was measured](#what-was-measured)
- [Known limits](#known-limits)
- [Advice for testers](#advice-for-testers)
- [Reporting a vulnerability](#reporting-a-vulnerability)

[Home](README.md#words-used-in-this-wiki) explains session key, real key, canary, closed schema, policy, stand-in upstream and refusal. This page also uses these words:

| Word | Meaning |
|---|---|
| the box | The machine that runs the gateway. |
| upstream | The server the gateway forwards model requests to: the vendor's API, or the `base_url` in the config. |
| buffered reply | A reply the gateway reads whole before it passes it on. That is every reply except a 2xx to a request that asked for a stream. |
| SSE, delta | Server-sent events, the format of a streamed reply. A delta is one event's piece of the reply. |
| joined view | The text a client builds when it joins a stream's deltas. The gateway scans it to find a value split across events. |
| public address | An IP address outside the special-purpose ranges: loopback, private, link-local, CGNAT, documentation, multicast and reserved. |
| pinned dialing | The gateway resolves a name itself, checks every answer, and connects only to those addresses. |
| alert | An audit record the gateway writes when a reply held the real key or a canary, or a stream passed its size cap. It writes one too when it cuts a stream for an event the joined view can't read: past 4 MiB (`event_bytes`), read two ways (`event_lines`), or behind a BOM. And it writes one when another session's key or canary reaches a session's own socket (`wrong_session`). |

## What the gateway protects

It protects five things. The [threat model](../THREAT-MODEL.md#what-it-protects) lists them in short form:

1. **The real keys.** The agent never holds one. The gateway adds the right key to each request as it leaves for the vendor.
2. **What leaves the box.** A model request leaves only after every check passes. A tunnel opens only to an allowlisted `host:port`, at a public address that is not the box's own, and carries only TLS that names that host.
3. **The session keys and canaries.** A session key is the agent's only credential, and it works only on this gateway. It is also a canary, and so is each decoy in a session's `canaries`.
4. **The audit log.** One JSON line per decision, written before the request or tunnel it allows, with no secret value in it.
5. **Service for every session.** No session, and no client without a key, may stall the others or fill the disk.

### The real keys

The gateway reads each real key at start, and again at each `SIGHUP` ([#17]): from the environment variable that `key_env` names, as `serve` started with it, or the file that `key_file` names. A changed key refuses the whole reload, so a new real key still takes a restart.
A real key never sits in the config file.
After that it lives in the gateway's memory, and in one header of each request to its vendor: `x-api-key` for Anthropic, `Authorization: Bearer` for OpenAI.

These checks guard it:

- The config is refused if a session key or canary equals a real key.
- A request that sends a real key as its session key gets `401 session`.
- A reply that holds a real key is refused, or its stream is cut. See [Replies](#replies).
- A `401` or `403` from the upstream becomes the gateway's own `502 upstream`, so no vendor text about the key reaches the agent.
- The audit log refuses any line that holds a real key.

agent-gateway does no process sandboxing.
Root, and any process that runs as the gateway's user, can read the gateway's environment, its `key_file` and its memory.
So run the agent as another user or in another container, with no network of its own.
The [Docker quickstart](../../README.md#next-to-docker-an-agent-with-no-network) does this: the gateway runs as uid 10001, and the agent runs as uid 10002 with `--network none`.

### The session key and the canaries

The session key is the agent's only credential, and it works only on this gateway's listeners. On a session's own sockets ([#82]), only that session's key works.
No vendor accepts it.
It is also the session's first canary: it is what an agent that tries to leak "its API key" would send.
A session's `canaries` list adds more, such as a fake `GITHUB_TOKEN` or a fake `.netrc` password. [Configuration](Configuration.md#canaries) shows how.

- A request that carries one of the session's canaries gets `403 canary`. It never reaches the upstream.
- A reply that carries one gets `502 canary_reply`, or its stream is cut.
- The audit record names the slot that matched (`key`, or `canaries[0]` and so on), never the value.

The config file holds every session's key and canaries in plain text.
Keep it out of every agent's reach: an agent that reads it learns every canary and every other session's key.

### What leaves the box

| Where it goes | What goes | What never goes |
|---|---|---|
| The upstream: `https://api.anthropic.com` and `https://api.openai.com`, unless `base_url` names another | A request that passed every check, on the vendor's own path, with `?beta=true` if the agent sent it. The body the gateway checked: the agent's bytes, gunzipped if they came gzipped. For OpenAI, `store` is set to `false`. The real key in its auth header. Five headers from the agent: `Accept`, `Anthropic-Version` (a date only), `User-Agent`, `X-Openai-Internal-Codex-Responses-Lite` (`true` only), and the vendor's own beta header, `Anthropic-Beta` or `Openai-Beta`. `Content-Type: application/json` on a POST, whatever the agent sent. `Accept-Encoding: identity`. | The agent's own `x-api-key` and `Authorization`, where it sends the session key. Any other header, including cookies. Any part of a refused request, such as one that carries a canary. |
| An allowlisted `host:port`, through the proxy | The tunnel's bytes, as the agent's client sent them | A tunnel to any other `host:port`, to an LLM vendor host, or to a name with a non-public answer. TLS that names another host. |
| The DNS resolver | Lookups of the upstream hosts and the allowlisted names | A lookup of a name that the agent picks and that is not on the allowlist |

Nothing else leaves the box through the gateway.
It listens only on Unix sockets and loopback, and it connects only to the upstreams and the allowlist.
A canary can still leave in a tunnel, or in a form the scan does not cover: see [By design](#by-design).

The audit log and the gateway's stderr stay on the box.
Neither should hold a secret value. The audit log checks every line, and a refusal leaves out any part of the request that holds one, in the forms the canary scan finds. So does a log line about an upstream's error, which Go's HTTP client builds from the upstream's bytes. A form it misses, such as a value split by letters or digits that no view drops ([By design](#by-design)), can still get into a refusal's `ptr`.

## Who attacks, and how

| Attacker | What it tries | What stops it today | Open problems |
|---|---|---|---|
| The agent, steered by a prompt injection. This is the most likely attacker. Every tool and package the agent runs counts as the agent. | To read or send out the real key. To send its session key or a canary out. To make the vendor fetch a URL or reach an MCP server. To reach the LAN or the cloud metadata address. | It never holds a real key. Closed schemas refuse URL sources, MCP servers and server tools. The canary scan refuses its session key and canaries. The proxy opens tunnels only to allowlisted hosts, at public addresses, and only for TLS that names them. | — |
| A broken or hostile upstream, or something between it and the gateway | To put the real key or a canary in front of the agent | Reply checks on headers, buffered replies and streams. Replies must not be compressed. | Text that the SDK keeps apart, put between two parts of a key, hides it from the joined view, and so does a value split across two Chat tool-call names. A stream may pass part of a key in a form only the canary scan reads before it is cut ([By design](#by-design)). No cap bounds a reply that stalls after its headers: it holds its session's request slot until one side closes ([#113], milestone 4). |
| A guest that holds another session's key or canary, such as one saved in a microVM template ([#82]) | To use it from its own session, or to send it out | On a session's own sockets, only that session's key works. Another session's key or canary, live or in its tomb, gets `403 wrong_session` and an `alert` record that names both sessions. | On a shared listener, that key still works, by itself: the config warns when `session_dir` comes with `listen` or `proxy_listen`. A request and its reply are scanned for their own session's values only, so the other session's key or canary in a body goes to the vendor with no refusal and no alert ([By design](#by-design)). |
| Another process or user on the box | To use the gateway or the proxy without a session key, or to stall them. To add a session of its own on the admin socket. | Unix socket modes. A session key on both the gateway and the proxy. Caps per session and per listener. A bound on the records of the model API's refusals made before a session is known, and of the proxy's refusals with no session. The admin socket is always `0600`, and it answers only a peer whose uid is in `admin_uids`. | Request headers that never finish hold a model API connection slot for 30 s, with no key, and one session's 64 idle keep-alive connections can hold every slot for 2 min ([#116]). Two sessions at 32 tunnels each can fill the proxy's 64 slots ([#117]). Both are open, in milestone 5. |
| Someone on the network | To reach the gateway, or to answer its DNS lookups | It listens only on Unix sockets and loopback. Every DNS answer must be a public address, and a lookup asks for the name with a final dot, so no search domain answers for it. TLS checks the vendor's host name. | — |
| Someone who tampers with the build or a download | To ship a gateway that leaks the keys | No dependencies: `go.mod` has no `require` line. CI runs govulncheck. | No signed release yet: [#22] builds the release workflow in milestone 8, and the owner signs v1.0.0 in milestone 9 ([#142]). |

## Trust boundaries

A trust boundary is a place where data passes between parts that trust each other differently.

```
agent: its own user or container,              agent-gateway: one process
no network of its own

Claude Code, Codex --- model requests ------>  gateway --- HTTPS, real key ----------> vendor API
                       with the session key       |
npm, pip, curl ------- CONNECT ------------->  proxy ----- TLS, SNI checked ---------> allowlisted registry
                       with the session key       |
                                               audit log, mode 0600

a relay, uid in relay_uids --- one session --> <session_dir>/<name>/gw.sock and proxy.sock
a caller, uid in admin_uids -- session.add --> admin socket, mode 0600         (Linux only, both)
a scraper -------------------- GET /metrics -> metrics_listen, no authentication
```

The agent reaches the gateway and the proxy over a Unix socket or loopback. In the Docker quickstart, `agent-gateway forward` puts the two sockets on the agent container's loopback. [ARCHITECTURE.md, section 2.1](../design/ARCHITECTURE.md#21-interface-inventory-complete) lists every interface.

| Boundary | What crosses it | Control today |
|---|---|---|
| Operator to gateway | The config file, and the real keys from `key_env` or `key_file` | Unknown fields are refused. Keys never sit in the config. A session key or canary equal to a real key is refused. Listeners must be Unix sockets or loopback. `agent-gateway check` runs the config checks without serving. A `SIGHUP` reloads the file under the same checks ([#17]): a file that fails one, or that changes what only a restart applies, such as a listener, an upstream, the audit log or `policies`, is refused whole, and the config before it stays. |
| Agent to gateway | Model requests, with the session key | A Unix socket (mode `0600` by default) or loopback. The session key. Caps, closed schemas, the canary scan, and an audit record before anything goes upstream. See [Model requests](#model-requests). |
| Gateway to vendor | The checked request and the real key | HTTPS only. TLS checks the vendor's host name. Pinned dialing to public addresses. Proxy variables in the gateway's own environment are ignored. The reply is asked for uncompressed. |
| Vendor to agent | Replies, buffered or streamed | Reply checks for the real key and the canaries, a size cap, and dropped headers. See [Replies](#replies). |
| Agent to registries | `CONNECT` tunnels | The session key, the allowlist, the refusal of LLM vendor hosts, public addresses only, pinned dialing, and an audit record before the tunnel opens. The first record must be a TLS ClientHello that names the host, and so must a second one after a HelloRetryRequest. Nothing else the client sends is read. See [Proxy tunnels](#proxy-tunnels). |
| Relay to a session socket | One session's model requests and CONNECTs, on its own `gw.sock` and `proxy.sock` ([#82]), one request per connection | Linux only. The dir is `0700` and the sockets `0600`, so only root and the gateway's uid reach them, and the peer's `SO_PEERCRED` uid must be in `relay_uids`, which has no default; any other peer gets no byte back. Only that session's key, while it is live. Each socket's own cap, and one across every session socket. A revoke closes both sockets and every connection they took before its ack. |
| Admin to gateway | `hello`, `session.add`, `session.revoke` and `session.list` on the admin socket ([#15]), one JSON line each way. An add may name one of `policies` ([#16]). | Linux only. The socket is always mode `0600`, whatever `socket_mode` says, and the peer's `SO_PEERCRED` uid must be in `admin_uids`, which has no default; any other peer gets no reply. An added key and its canaries get the config's checks: 24 to 512 URL-safe characters, used by no other live session or tomb, and no real key. They are forbidden in the audit log from just before the add until the session's tomb is dropped. A reply quotes no value. |
| Gateway to a metrics scraper | Counts on `GET /metrics`, in Prometheus's text format, on `metrics_listen` ([#18]) | Off by default. A Unix socket at `socket_mode`, or loopback, like the other listeners, with its own connection cap. No authentication. A label holds a word of a closed vocabulary, a status code or a session's name, never a key, a canary or a value a request chose, and a session whose name holds a value the audit log forbids, as it is or escaped, is left out. A name is checked again only after the forbidden values change, so a loop of scrapes holds up no request. |
| Gateway to audit log | One JSON line per decision. Past 10 at once and then 10 a second, the model API's refusals made before a session is known share one line a second, and so do the proxy's refusals with no session. | A file created with mode `0600` if it is missing, and opened for append; one already there keeps its mode. A line that holds a key or canary is redacted. If an `allow` record cannot be written, nothing is forwarded and no tunnel opens. |

The gateway trusts:

- the operator, and whoever can write the config file, the key files or the gateway's environment;
- the host: its kernel, its users and its file modes. The gateway does no sandboxing;
- the vendors. They get the real keys and every request that passes;
- the system resolver, for answers that pass the public-address check. TLS then checks the vendor's host name. Through the proxy, the agent's own TLS client checks the registry's certificate;
- the CA roots. The gateway image copies the CA bundle of its build image (`golang:1.26`). Without Docker, Go uses the host's roots.

## What each check stops

Every check on a model request runs before anything goes upstream, and a refused request never reaches the upstream.
The reply checks run on the upstream's reply. A buffered reply is checked before any of it reaches the agent, and a stream as it passes.
The proxy checks run before the tunnel opens.
Each refusal names its check: `what` for model requests, `code` for the proxy.
It shows in the `Agent-Gateway-Denial` header, in the error body and in the audit log.
Cap and policy fields are under `caps` and `policy` in the config ([Configuration](Configuration.md#caps)).
A session that names one of `policies` gets that policy instead of `policy`, so what the policy fields below open can differ by session ([#16]).

### Model requests

[How It Works](How-It-Works.md#the-request-path) has the exact order and the code behind each check.

| Check | What it stops | Refusal (status and `what`) | Open problems |
|---|---|---|---|
| The method and path are one of: `POST /anthropic/v1/messages`, `POST /anthropic/v1/messages/count_tokens`, `POST /openai/v1/responses`, `POST /openai/v1/chat/completions` or `GET /openai/v1/models`. A query is allowed only as `?beta=true` on the Anthropic paths. The gateway answers `HEAD /anthropic/api/hello` itself. | Any other vendor API, such as files or batches, used with the real key | `404 endpoint` | — |
| The session key, in `x-api-key` or `Authorization: Bearer`, matches a session. The lookup is by SHA-256, and the match is confirmed in constant time. On a session's own `gw.sock` ([#82]), it must be that session's key. | Callers with no key, a wrong key, or a real key. On a session's own socket, a key or canary of another session, live or in its tomb. | `401 session`. On a session's own socket, `403 wrong_session` for another session's value, with an alert. | — |
| At most `caps.session_requests` (default 8) requests in flight per session | One session using every request slot | `429 session_requests` | — |
| At most `caps.max_bodies` (default 6) bodies read and checked at once, across all sessions, and half of them (at least 1) per session. A request waits for a slot at most 5 s, or half of `caps.body_timeout_s` if that is shorter. | Too many large bodies in memory at once. One session's stalled bodies holding every slot. | `503 body_slots` | — |
| At most `caps.max_body_bytes` (default 32 MiB) as sent, and again after gunzip. The body must arrive within `caps.body_timeout_s` (default 60). `Content-Encoding` is `identity` or `gzip`, one value. A body that can't be read, such as one cut short or with a bad chunk, is refused too. | Large bodies, zip bombs and slow bodies | `413 body_bytes`, `413 decoded_bytes`, `408 read_timeout`, `400 field` | — |
| `anthropic-beta` values must be on a fixed list, plus those of the allowed server tools and `policy.extra_betas`. `openai-beta` may only be `responses=experimental`. Each vendor gets only its own beta header, the one checked. | Beta features that fetch or keep state, such as files, MCP and code execution | `400 beta_header` | — |
| The body is valid UTF-8 and one JSON object: no repeated key, nothing after it, at most 64 levels deep and 262,144 values | A body the vendor would read differently from the gateway, or one too costly to check | `400 field` | — |
| Fields refused whatever their value: `container`, `previous_response_id`, `conversation`, `background`, `prompt`, and `mcp_servers` unless `policy.mcp_servers` opens it | Vendor-side state that a later request could name, and vendor connections to MCP servers | `403 field` | — |
| URL keys at any depth: `url`, `image_url`, `file_url` and `file_id`. A `data:` URL passes only in a `url` or `image_url` key. An `input_file` can send its bytes in `file_data` instead. `policy.url_images` and `policy.url_documents` open URL sources for images and PDFs. | Fetches the vendor would make for the agent, which no egress rule sees | `403 url_field` | — |
| Closed schemas: each object has a fixed set of keys, and each block and tool has a known type | Fields and features the gateway does not know | `400 field`, in the vendor's wording, so Claude Code retries without the field. `403 block_type`, `403 source_type` or `403 tool_type` for an unknown type. | — |
| Server tools are refused unless `policy.server_tools` names their family: `web_search`, `web_fetch`, `code_execution`, `tool_search`, `advisor`, `file_search`, `code_interpreter`, `image_generation` or `computer_use`. MCP tools pass only to Anthropic, and only with `policy.mcp_servers`: OpenAI's hosted `mcp` tool is always refused. Codex's own `tool_search`, with `"execution": "client"`, passes, and so do its `tool_search_call` and `tool_search_output` items, which must say the same: a search item that says no `execution` is refused, whatever the policy. An allowed one's config may name no container but a new one (`{"type": "auto"}`), and no file or vector store. It may hold no JSON schema or tools list, where the URL scan skips a client tool's schema. | The vendor reaching the network for the agent. Vendor-side state another request or the org left: an existing container, files, vector stores. | `403 server_tool`, `403 field` | — |
| The model is on the allowlist, and `max_tokens`, `max_output_tokens` or `max_completion_tokens` is at most its cap | Unknown models, and replies longer than the model allows | `403 model`, `403 max_tokens` | — |
| OpenAI requests get `"store": false` | Replies the vendor keeps for a later request to name | None: the gateway sets it | — |
| The canary scan reads the forwarded headers and the body, raw and with JSON escapes decoded once and twice. It finds a canary split by bytes outside `A-Z a-z 0-9 _ -`, split across lines that start with a line number (`cat -n`, `nl`, `grep -n` on one file with or without context lines, Claude Code's Read tool), or in the text column of a hex dump (`xxd` in any grouping, `hexdump -C`), also after a piped command on the dump's first line. It also finds one in base64 (standard or URL-safe, at any offset, wrapped) or in hex (either case, with separators, `0x` or `\x`). The agent's own auth header is not scanned: it never goes upstream. | The agent sending its session key or a canary to the vendor | `403 canary`, before any beta or schema refusal, so a canary as a JSON key name is a canary refusal too | — |
| The vendor's real key is set | A request with no key to add | `502 upstream_key` | — |
| An `allow` record goes to the audit log first: the session, endpoint, model and server tools, and the body's SHA-256 and length. An `llm_end` record says how the request ended, `client_gone` too if the agent left before the vendor answered. | A request that leaves no record | `503 audit_unavailable` | — |

### Replies

[How It Works](How-It-Works.md#the-reply-relay) has each reply check in detail.

| Check | What it stops | Result (status and `what`) | Open problems |
|---|---|---|---|
| A `401` or `403` from the upstream becomes the gateway's own refusal | Vendor text about the key reaching the agent | `502 upstream`, with no upstream byte | — |
| `Agent-Gateway-*` headers from the upstream are dropped | A forged refusal | — | — |
| Reply headers are scanned for the real key and the canaries, names and values, as the agent reads them and the names and values apart | A key or canary in a header, its name, or split across two headers | `502 upstream` or `502 canary_reply`, and an alert | — |
| `Content-Encoding` is absent or one `identity` value, and `Content-Type` names at most one type, on one line. The gateway asks for `identity`. | Compressed bytes that the scans cannot read, and a reply that lists two types, which the agent could read as the type the checks did not | `502 upstream` | — |
| A type that names a charset names `utf-8`, and a buffered reply holds no NUL byte and is valid UTF-8 | A reply that the agent's SDK decodes otherwise than the checks read it: Python's `json.loads` reads bytes with NULs as UTF-16, and httpx decodes an error body by its type's charset | `502 upstream` | — |
| Hop-by-hop headers and `Set-Cookie` are dropped | Cookies and connection headers from the upstream | — | — |
| A buffered reply is read whole, up to `caps.max_reply_bytes` (default 64 MiB). It is scanned raw and with JSON escapes decoded once and twice, since OpenAI's tool-call arguments are JSON inside a JSON string. The real key is found raw, in base64 (standard or URL-safe), percent-encoded, or in hex (either case), and so it is in headers and streams. A real key that is a valid canary, 24 to 512 bytes all in `A-Z a-z 0-9 _ -`, is also found in every other form the canary scan reads, such as wrapped base64 or spaced hex. The canaries are found in the same forms as in requests. | A reply that holds the real key or a canary | `502 upstream` or `502 canary_reply`, and an alert. `502 reply_bytes` past the cap, with no alert. | — |
| A 2xx reply to a request with `stream: true` is a stream, whatever its type. It is scanned as it passes: raw, and as the joined view (Anthropic `text`, `partial_json` and `thinking`; Responses `delta`; Chat `content`, `refusal`, and the `arguments` of tool calls and of the deprecated `function_call`, with a call's `name` in a delta with no arguments text, each block's after the text its start event carries). The joined view reads the stream as the SSE spec and the SDKs do, whatever the upstream's framing: lines end at CR, LF or CRLF, and an event's `data:` lines are joined, and read one by one too, as a client that parses each line alone reads them. Each field is read alone and by its exact name, as a JavaScript or Python client reads it. Its text is checked as the client reads it, and with JSON escapes decoded once more, as a tool reads `partial_json` and tool-call arguments once it has joined them, so an escape split across two deltas is decoded too. Only whole events go out, each checked with its JSON escapes decoded once and twice, as a buffered reply is, so an event with no delta, such as `error` or `message_start`, is read as the client's JSON parser reads it. While the joined text ends in the start of the real key, or in an escape still open, events are held back. A stream that breaks upstream breaks for the agent too, so it can't take a cut-off reply for a whole one. | A real key split across two events. A real key or a canary anywhere in the stream, JSON-escaped too, with the escape split across two deltas as well. A stream past `caps.max_reply_bytes`, a line or an event's data past 4 MiB, which the joined view can't hold, and an event whose `data:` lines read as one text joined and another one by one. A line that starts with a BOM, which Claude Code and the TypeScript SDKs drop and the Python SDKs keep, so a key could be split between the two readings. | The stream is cut, and an alert is written | — |

### Proxy tunnels

[How It Works](How-It-Works.md#the-connect-proxy) has each proxy check in detail.

| Check | What it stops | Refusal (status and `code`) | Open problems |
|---|---|---|---|
| The request head must come within 5 s, at most 16 KiB. At most `caps.max_conns` (default 64) connections wait for theirs at once: a new one closes the one that has waited longest. A connection takes one of `caps.max_conns` slots, across the proxy's listeners, only once its session key checks out. With `proxy.require_session: false`, connections with no key take theirs from `caps.max_conns` more of their own. | Connections with no key or no head holding the proxy's slots and starving the sessions. Too many open tunnels. | `503 too_many_conns` | — |
| The session key, as the `Proxy-Authorization` Basic password or Bearer token. `proxy.require_session: false` turns this off. On a session's own `proxy.sock` ([#82]), it must be that session's key, whatever `require_session` says. | Other local processes. On a session's own socket, a key or canary of another session, live or in its tomb. | `407 proxy_auth`. On a session's own socket, `403 wrong_session` for another session's value, with an alert. | — |
| `CONNECT` only | Plain-HTTP requests, which the proxy would have to read | `405 plain_http` | — |
| The target is a host name of two or more labels, with a port. No IP literal, wildcard or trailing dot. | Targets named by address | `403 not_allowlisted` | — |
| `api.anthropic.com` and `api.openai.com` are refused. The config also refuses them in `proxy.allow`. | Model traffic that skips the gateway's checks | `403 llm_vendor` | — |
| The exact `host:port` is in `proxy.allow` | Every other host and port | `403 not_allowlisted` | — |
| At most `caps.session_conns` (default 32) tunnels per session. The sessions share `caps.max_conns`, so two at the defaults can fill it. | One session using every tunnel | `429 session_conns` | Two sessions at 32 tunnels each fill the default 64 slots, and a third session gets `503 too_many_conns`: open bug [#117], milestone 5. Until then, set `caps.max_conns` to at least the number of sessions times `session_conns`. |
| The gateway resolves the name itself, with a final dot, so no search domain from `resolv.conf` answers for it. Every answer must be a public address, or the whole name is refused. An IPv6 answer is public only in `2000::/3`, outside the special-purpose ranges, or under NAT64 (`64:ff9b::/96` or `proxy.nat64_prefixes`) with a public IPv4 address in it. No answer may be one of the box's interface addresses, in the network of one of its global ones (an IPv6 network counts as at least its /64), or in `deny_prefixes`, and neither may the IPv4 address that a NAT64 or 6to4 answer carries. The box's interfaces are read at each lookup, and a name is refused if they cannot be. | Names that point to loopback, the LAN or the cloud metadata address (`169.254.169.254`), also in an IPv6 form. Names that point to the box itself or its LAN at a public address, and to a listed public address such as Azure's `168.63.129.16`. A search domain's wildcard answering for the host. | `403 non_public`, `502 resolve_failed` | — |
| The dial goes only to the checked addresses, in order, within 10 s | A name whose answer changes between the check and the dial (DNS rebinding) | `502 dial_failed` | — |
| A `connect` record, with the address dialed, goes to the audit log before the tunnel opens | A tunnel that leaves no record | `503 audit_unavailable` | — |
| The tunnel's first record, within 10 s and at most 16 KiB, is one TLS ClientHello with one server name (SNI): the CONNECT host, ASCII case aside. So is the second ClientHello that a HelloRetryRequest asks for. Encrypted ClientHello (ECH) is refused. | A TLS session with another site on the same CDN, an LLM vendor included. Plain HTTP, or another protocol, in the tunnel. | `403 sni_mismatch`, inside the tunnel | — |

Once the first record passes, the proxy forwards it and peeks the server's answer, to see whether a second ClientHello comes and needs the same check. Then it relays the rest, and reads none of it.
It never terminates TLS: the agent's own client checks the registry's certificate.
The idle timeout, `caps.proxy_idle_s` (default 300), closes a tunnel in which no byte has moved either way for that long. A long one-way download or upload is not idle.

### Listeners, config and the audit log

| Check | What it stops | Open problems |
|---|---|---|
| Each listener is `unix:/path` or a loopback IP literal with a port. The config refuses `0.0.0.0`, LAN addresses and even `localhost`, and the bind checks again. It also refuses a listener named twice, in one list or across them. | The gateway, the proxy or the metrics listening on the network. Two listeners on one socket, so that `serve` fails to start. | — |
| Unix sockets are made under umask `0177`, then set to `socket_mode` (default `0600`). Group bits are allowed, other bits never. The mode must let its owner connect, and its group too if it has any group bit. The admin socket is always `0600`, and answers only the uids in `admin_uids`. A session's own sockets are always `0600`, in a `0700` dir, and take connections only from the uids in `relay_uids`. A socket file already at the path is replaced only if a dial to it is refused. | Other users connecting. A group that may use the model API adding sessions. A second `serve` taking a running gateway's socket. | Two `serve`s started at once on one stale socket can both find it stale, and the second replaces the first one's new socket. On macOS, a running gateway whose connection backlog is full refuses the dial, so its socket looks stale. Open bug [#119], milestone 5. |
| At most `caps.max_conns` (default 64) connections at once on each model-API listener. Request headers must come within 30 s, at most 64 KiB, and a body within `caps.body_timeout_s` after them. A refusal sent before the body is read closes the connection, without waiting for the body. | One client holding a connection for good | With no key, a client can still hold every connection, 30 s at a time, with request headers it never finishes. A slot comes back only when its connection closes, so one session's 64 idle keep-alive connections can hold every slot for 2 min. Open bug [#116], milestone 5. |
| Unknown config fields are refused. Real keys come only from `key_env` or `key_file`. A cap below 0 or past its most is refused before it is used. So is a config that could not serve: a socket path too long to bind, a `base_url` whose host is an IP literal or no ASCII host name, or a models list that names no model of a vendor with an upstream. | A misspelled field that is silently ignored. A real key in the config file. A cap so large that it overflows and turns itself off. A config that `check` passes and every request then fails. | `check` passes a stray `}` or `]` after the config object, and ignores what follows it ([#118]). `serve` and `check` do not refuse a config file or `key_file` that another uid can write, and on Linux a process with the gateway's uid can read its environment and memory in `/proc` ([#120]). Both are open, in milestone 5. |
| The audit log is one JSON-lines file, created with mode `0600` if it is missing, and opened for append. Records hold names, codes, sizes and SHA-256 hashes. A line that holds a real key, session key or canary, raw or JSON-escaped, is written as `audit_redacted` instead. So is one that holds a valid canary split by other bytes, in base64 or in hex: every session key and canary, and a real key of 24 to 512 bytes, all in `A-Z a-z 0-9 _ -`. Any other real key is found only whole. Past 10 at once and then 10 a second, the model API's refusals made before a session is known are only counted, and so are the proxy's refusals with no session ([#98]). On a session's own sockets, the records of its refusals, and apart those of its alerts (`wrong_session` and canary refusals), come 10 at once and then 1 a second, and the rest are only counted ([#97]). With `audit_max_bytes` and `audit_keep` set, the log rotates, so its files hold at most (`audit_keep` + 1) × `audit_max_bytes`, and each rotation logs a line to stderr. A `SIGHUP` reopens it, so logrotate can rotate it with no record lost ([#19]); a reopen that can't open the file fails every record until it can. Each record holds a `seq` and the SHA-256 of the line before it, across files ([#20]), and `agent-gateway audit verify` reports the first line where that chain breaks. | Secret values in the audit log. With rotation, a full disk. An edit, a removal or a cut of records by someone who does not rewrite the chain. | The chain has no key, and no file is sealed: anyone who can write the files can rewrite them whole with new hashes. A cut after the last record shows only at the gateway's next record, and a cut or an edit while the gateway is stopped only on stderr, where a start's `audit: opened` line does not repeat the stop's `audit: closed` line. |

## What was measured

Every run used fake keys and stand-in upstreams. [Testing](Testing.md) has each run and how to repeat it.

| What ran | Result | Evidence |
|---|---|---|
| The Docker quickstart in a Lima VM, with Ubuntu 24.04 and its `docker.io` package. Claude Code ran in a `--network none` container. | Claude Code exited 0. All 8 probes gave the expected answer. Through the proxy, TLS in a tunnel to the allowlisted stand-in got `200`, and plain HTTP in that tunnel `403` (`sni_mismatch`). An unlisted host got `403`, an LLM vendor `403`, and no session key `407`. A direct connection failed (curl exit 6). The session key in a prompt got `403`, and so did a URL image. | [results/docker-quickstart/20261130T194701Z/](../../results/docker-quickstart/20261130T194701Z/) |
| CI's `docker` job: the same script on `ubuntu-26.04` | It passed on pull request #109 and on each push to `main` since `7be087d`. Its outputs are CI artifacts only, until [#111] copies them under `results/ci/`. | [CI run 46645864740](https://github.com/dbabi/agent-gateway/actions/runs/46645864740) |
| Claude Code 2.1.333 and Codex 0.172.0 through the gateway, against a stand-in upstream that checks the key | Both exited 0. All 5 upstream requests carried the real key, and none carried the session key. Each of the 4 unknown betas from Claude Code got `400`, and Claude Code retried without it. `audit verify` passed on the run's audit log. The run's Codex is a 0.172.0.999 build, which reports codex-cli 0.172.0 ([run.txt](../../results/e2e-cli/20261201T084123Z/run.txt)). CI's `e2e` job, which installs the pinned release, passed on each push to `main` since `7be087d`, with its outputs as CI artifacts only. | [results/e2e-cli/20261201T084123Z/](../../results/e2e-cli/20261201T084123Z/) |
| `scripts/check.sh`: gofmt, go vet, `go test -race` and shellcheck | Pass, in all 11 packages. | [results/docs/wiki-v1/check.txt](../../results/docs/wiki-v1/check.txt) |

Limits of these runs:

- The proxy's allowlisted probe tunneled to the stand-in through `unsafe_test_hosts`, not to a real registry. The e2e runs and the quickstart name their stand-ins there, so they ask no DNS.
- Every upstream is a stand-in on loopback that speaks plain HTTP, so the TLS path to a vendor never ran ([#21]).
- The CLIs ran with an empty `HOME` and `env -i`: no login and no user config. A CLI with your own config may send request shapes these runs did not see.
- The e2e runs and the quickstart use the shared listeners and the default policy only. No CLI has run through a session's own sockets or under a named policy: only the unit tests, through the whole binary, run them.
- `SO_PEERCRED` runs only on Linux, in CI. Elsewhere the tests fake the peer.

[ARCHITECTURE.md, section 12](../design/ARCHITECTURE.md#12-security-model), lists every limit of the test model, and the [threat model](../THREAT-MODEL.md#what-the-tests-cant-show) the ones that bear on its checks.

## Known limits

These limits come from [DECISIONS.md](../../DECISIONS.md), the code and the open issues. The design records them in [ARCHITECTURE.md](../design/ARCHITECTURE.md): section 12 has each residual with its v2 path, and section 15 what v1 leaves out, decided. The [threat model](../THREAT-MODEL.md#known-limits) has them in short form.
[SECURITY.md](../../SECURITY.md) still welcomes a report that finds a way past one of them.

### By design

| Limit | What to do |
|---|---|
| No process sandboxing. An agent with a network path of its own can skip the proxy. An agent that runs as the gateway's user can read the real keys. | Run the agent apart from the gateway, with no network, as the Docker quickstart does. |
| The proxy reads only a tunnel's ClientHello and the server's answer to it, and never terminates TLS. No canary scan runs on a tunnel. Whatever the agent sends inside TLS to an allowlisted host reaches it, and so does an HTTP `Host` header for another site behind the same CDN (domain fronting), if that CDN serves it. | Keep `proxy.allow` short. |
| Every tunnel must carry TLS, with a server name and no ECH. An entry for SSH, or for a plain-HTTP port such as `:80`, cannot work. Plain HTTP would need a `Host` header check. | List only TLS ports in `proxy.allow`. |
| Only the configured values are canaries. Any other secret the agent can read, such as a real token in a file, goes to the vendor like any other text. | Keep real secrets out of the agent's reach. |
| A request and its reply are scanned for their own session's key and canaries only. Another session's, in a body or a forwarded header, goes through with no refusal and no alert, on a shared listener and on a session's own `gw.sock` alike: a session's own socket refuses it only as the request's key (`403 wrong_session`). So a guest that holds another session's values, such as ones saved in a microVM template, can send them to the vendor unseen. | Mint a new key and new canaries for every session, and save none where another session's guest can read it. |
| The canary scan covers only the forms under [Model requests](#model-requests). A cipher, compression or a reversed string hides a canary. So do other letters or digits between its pieces, such as the file name that `grep -n` prints before each line of several files. | Treat a canary hit as a sign of an attempt. A miss proves nothing. |
| In a stream, the bytes before a canary match may already have reached the agent. A canary is the agent's own value, so only the detection matters. | Read the `alert` records. |
| The real key in a form that only the canary scan reads, such as base64 with line breaks or hex with spaces, is found but not held back. A stream that splits such a form across events may pass the part before the cut. The key raw, and its base64, percent-encoding and hex in one piece and one case, never pass in part. | Read the `alert` records. |
| The joined view joins every delta in the order it comes, as one text, and reads every event. An SDK keeps each content block's, choice's and field's text apart, skips events it does not know, and of a delta reads only the field its type names. So a real key split across two deltas of one block is whole for the SDK and not for the view when text the SDK keeps apart comes between them: another block's delta, a `refusal` between `content` deltas, a `thinking` inside a text delta, or an unknown event. A value split across two Chat tool-call names, the second beside arguments, hides the same way. Vendors send one block at a time, and a call's name whole in its first delta, so it takes a broken or hostile upstream. | Keep `base_url` on the vendors' own endpoints. |
| No budgets and no pricing. Only each request's output tokens are capped, by the model allowlist. | Use a vendor key with a spend limit. |
| With `code_interpreter` open, a later turn's `code_interpreter_call` names its container, and OpenAI may reuse an active container that the context names. An agent that learns another container's id can reach it that way. | Open `code_interpreter` only in a policy whose sessions may share their containers ([#16]). |
| A named policy is whole: it takes nothing from `policy`. One with no `models` gets the built-in model list, even where `policy.models` names fewer. | Write every field a named policy needs, `models` too. |
| A policy covers the model API only. The proxy's allowlist and the caps are the same for every session. | Run the agents that need another allowlist on a gateway of their own. |
| A `SIGHUP` applies `policy`, and the policy each config session names, to every body that comes in after it ([#17]). A change to `policies` itself refuses the reload: it takes a restart, which cuts every live stream and tunnel. A session added over the admin socket keeps the policy it was added with until it ends. | To give a config session another policy, change its `policy` and reload. To give an added session another, revoke it and add it again with a new key and new canaries: the old ones stay taken while its tomb lasts. |
| The agent side is plain HTTP, with no TLS. | Keep the listeners on Unix sockets. The config allows only those and loopback. |
| `proxy.require_session: false` lets any local process that reaches the proxy use it, and hold every slot that connections with no key share (not the sessions'). The gateway logs a warning at start. | Leave it at the default, `true`. |
| `unsafe_test_hosts` answers its names with loopback addresses, with no DNS and no check. It also allows plain `http` upstreams for those names. Each name logs a warning at start. | Never use it in production. |
| The check of the box's own addresses knows only the addresses on its interfaces. A public address that reaches the box but is on none of them, such as one behind the 1:1 NAT of most cloud VMs, passes, and so does a network the box reaches through an on-link route with no address of its own in it. | List such addresses and networks in [`deny_prefixes`](Configuration.md#deny_prefixes). |
| The config file holds every session key and canary in plain text. | Mount it only into the gateway, read-only. |
| The audit log's hash chain shows an edit, a removal or a cut only to someone who did not write the files: whoever can write them can write a new chain ([#20]). Its first record is taken as given, since rotation drops the oldest files. A start goes on from the files as it finds them, so a change made while the gateway is stopped leaves them no break, and neither does a cut of the file before a new chain. | Keep the audit log where agents cannot reach it, and keep stderr, whose `audit: closed` line at each stop must match the `audit: opened` line at the next start, where the gateway's user can't write it. Keep the last seq and hash that `agent-gateway audit verify` prints there too. Later, the record whose `seq` is one more holds that hash as its `prev`: another hash there, or no such record, shows a rewrite or a cut. |
| A revoke, a TTL that runs out, or a reload that drops a config session or gives it a new key ([#17]), stops new requests and tunnels at once, and a request whose body is still coming is refused once it is in. Streams and tunnels already open on a shared listener run on, a tunnel for as long as bytes move. On the session's own sockets ([#82]), a revoke or a TTL closes them too. | Serve each session on its own sockets, with `session_dir`. For a leaked config session key, restart `serve` after the reload. |
| A session with its own sockets is still taken on the shared listeners, by its key alone. The config warns when `session_dir` comes with `listen` or `proxy_listen`. | Leave `listen` and `proxy_listen` empty with `session_dir`, as warmpool does. |
| On a session's own sockets, its alerts share one quota on their records ([#97]): its `wrong_session` alerts and its canary refusals. A flood of them hides the records past it, though not the refusals, which still go out, nor their count; and each of them is an attempt already. A flood of 401s can't hide them: those have a quota of their own. | Treat a session's `suppressed` records as a sign of an attempt, as a canary hit is. |
| A crash leaves a session's socket files and dir until that name is added again. A clean stop leaves the empty dirs. | Clear `session_dir` before a start, if its leftovers matter. |
| An ended key's refusal is the plain 401 `session` or 407 `proxy_auth` that an unknown key gets, under the same bound of 10 records a second. Only on another session's own socket does it get `403 wrong_session` and an `alert`, while its tomb lasts. | Join the `session_revoke` and `session_expire` records with the refusals by time. |
| An ended session's key and canaries stay forbidden in the audit log, and taken, only while its tomb lasts: an hour, or less past 128 tombs. After that, the dead key may reach a record, and an add may use it again. | Mint a new key for every session. |
| Added sessions and tombs live in memory only. After a restart, an added session's key is refused until its caller adds it again. | Have the caller add its sessions again when it reconnects, as warmpool does. |
| The admin socket and the session sockets check their peers with `SO_PEERCRED`, so they serve no one off Linux. | Run them on Linux. |
| The metrics ([#18]) have no authentication. On a loopback port, any process on the box reads every live session's name and its counts. On a Unix socket, `socket_mode` decides, so a mode that lets the agents' group use the gateway lets it read them too, if it can reach the path. They hold no key, canary or request value. | Serve them on a Unix socket out of the agents' reach, or keep `socket_mode` `0600`. |
| A real key with a byte outside `A-Z a-z 0-9 _ -`, or one shorter than 24 bytes or longer than 512, is no valid canary. A reply check then finds it only raw, in base64, percent-encoded or in hex, and the audit log only whole ([DECISIONS.md](../../DECISIONS.md), decisions 24 and 39). | None in v1. ARCHITECTURE.md plans a scan over that key's own alphabet for v2. |
| The audit log is not synced to disk (no fsync), and its hash chain has no anchor off the box. | Ship the log, or the last seq and hash that `agent-gateway audit verify` prints, off the box. |

### Not built yet

Each of these has an open issue in a milestone, and [PLAN.md](../design/PLAN.md) has each milestone's gate.

| Missing today | Planned in |
|---|---|
| A cap on a reply that moves no byte, `caps.reply_idle_s`. | [#113], milestone 4 |
| A model API connection that takes a slot only after its headers and key, and an idle one that holds none. | [#116], milestone 5 |
| A fair share of the proxy's slots for each session. | [#117], milestone 5 |
| A `check` that refuses a stray `}` or `]` after the config object. | [#118], milestone 5 |
| One `serve` per socket, also when two start at once. | [#119], milestone 5 |
| The refusal of a config file or `key_file` that another uid can write, and `PR_SET_DUMPABLE` on Linux, so a process with the gateway's uid can't read its memory. | [#120], milestone 5 |
| A run with real vendor keys: an image turn, a resumed session, the real registries through the proxy, and a request after the revoke. Every run so far used fake keys and stand-in upstreams. | [#21], milestone 6 |
| An attack corpus against the built binary on every pull request, and a hijacked model that tries every way out through the real CLIs. | [#129], [#130], milestone 7 |
| A release workflow for signed binaries and a container image, done when its dry run passes. Today you build from source. | [#22], milestone 8 |
| An agent container that refuses to start with a network of its own. | [#133], milestone 8 |
| An outside review, and the signed v1.0.0. | [#141], [#142], milestone 9 |

### The first code audit

The first code audit of v0 found 44 problems: 12 high priority, 18 medium and 14 low.
All of them are fixed, each with a regression test that failed before its fix. [Milestone 2](https://github.com/dbabi/agent-gateway/milestone/2) is closed, with 45 issues: the 44 findings, and [#79], which saved the e2e run and the Docker quickstart on `main` after the high-priority fixes.
The milestone's last gate clause is partial: clients with no key can still hold every model API connection slot, and two sessions can fill the proxy's. Milestone 5 carries that clause ([#116], [#117]), and [PLAN.md](../design/PLAN.md) has the milestone's gate item by item. The [Roadmap](Roadmap.md#2-fixes-from-the-first-audit) sums it up.
The fixes: [#28] (a client with no key could fill the audit log's disk, since each `404` or `401` wrote an audit line and a stderr line, with no limit), [#29] (one session's slow request bodies could hold every body slot and stall the other sessions), [#30] (a refusal logged the request's own JSON key names, so a canary used as a key name reached stderr), [#31] (a stream could pass part of an SSE line, so the first half of a real key split across two events reached the agent), [#32] (buffered replies and requests decoded one level of JSON escapes, so one `\u` escape hid a secret in OpenAI tool-call `arguments`), [#33] (the reply check read only the first `Content-Encoding` value), [#34] (Chat Completions `delta.refusal` text was not in the joined view), [#35] (`policy.mcp_servers` also opened OpenAI's hosted `mcp` tool), [#36] (the proxy did not check the TLS SNI), [#37] (a client with no key that sent its headers and held back the body kept its connection forever), [#38] (a session key or canary split by `/` across nested JSON key names reached the audit log and stderr), [#39] (the canary scan missed a value split by line numbers or shown in an `xxd` or `hexdump -C` dump), [#40] (a panic while a body was read or checked never gave back its body slot or its session's share of the slots), [#41] (a stream that broke upstream ended cleanly for the agent), [#42] (the joined view trusted the upstream's SSE framing, so four framings let a split secret through), [#43] (in a stream, a backslash just before a canary that starts with `n`, `t`, `r`, `b` or `f` hid it), [#44] (an allowed server tool's own blocks and items, sent back on a later turn, were checked against one loose schema per vendor: six families failed on their second turn, and with `tool_search` allowed so did every Codex turn after a client search), [#45] (`tool_choice.tools` was not checked, so a server tool or MCP server passed there under the default policy, and the URL scan skipped any path with a `tools` segment that ended in `parameters` or `input_schema`, and any object typed like a server tool's output, wherever it sat), [#46] (an allowed server tool's config was not checked, so a `code_interpreter` container id or `file_ids`, or `file_search`'s `vector_store_ids`, reached the vendor), [#47] (the proxy's idle timeout ran per direction, so it cut a long one-way download or upload), [#48] (an accept error on the proxy, such as EMFILE, stopped the whole gateway with exit code 0), [#49] (connections with no key could hold every proxy slot for 30 s at a time and starve every session), [#50] (the address check passed some IPv6 forms of private IPv4: `::/96`, `::ffff:0:0:0/96`, and NAT64 prefixes other than `64:ff9b::/96`), [#51] (a cap large enough to overflow turned off the reply cap or the body timeout, and `check` still passed the config), [#52] (a second `serve` with the same config, or a failed bind, deleted the running gateway's Unix socket), [#53] (shutdown took minutes, not 10 s, while every connection slot was in use), [#54] (`TestSessionRequests` failed at random, most often on one CPU), [#55] (the real-key check on replies had no hex form), [#56] (in a stream, a JSON-escaped real key in an event that is not a delta reached the agent), [#57] (`scripts/e2e-cli.sh -record` rewrote the replay corpus before it knew whether the run passed), [#58] (the body slot was given back before the canary scans, so `caps.max_bodies` did not bound the costliest check), [#59] (both vendors' beta headers went to either vendor, and only the target vendor's was checked), [#60] (a body read error that was not a cap got `200 OK`, with no body and no audit record), [#61] (the reply tests skipped OpenAI replies, reads that end mid-line, upstream breaks and canaries in headers), [#62] (`FuzzValidate` checked a rule that its own policy broke, and it never fuzzed the default policy), [#63] (a `tool_search_call` or `tool_search_output` item with no `execution` passed under the default policy, and no recorded Codex turn pinned either item's shape), [#64] (a DNS lookup used the name as written, so a search domain from `resolv.conf` could answer for an allowlisted host), [#65] (`check` passed a listener named twice, and `serve` then failed to start), [#66] (`check` passed configs that cannot serve: a socket mode with no owner write, an IP literal in `base_url`, a socket path too long to bind, or an empty model list), [#67] (`TestCaps` skipped its read-timeout check when the client got a transport error), [#68] (no test ran the value-count cap, filled the body slots, or ran the proxy's refusal when the audit log is down, though STATUS.md said every cap was tested), [#69] (the gateway image also shipped `fake-upstream`, the stand-in upstream), [#70] (a `TestParseRefuses` case was refused for the wrong reason, so the "no sessions" check never ran) and [#71] (`scripts/e2e-cli.sh` did not check that no upstream request carried the session key).

#### High priority

All 12 are fixed.

#### Medium priority

All 18 are fixed.

#### Low priority

All 14 are fixed.

## Advice for testers

Before you start:

1. Use vendor test keys with a low spend limit, and revoke them when you finish. Nothing in the gateway caps total spend.
2. Run the agent as its own user or in its own container, with no network of its own. Otherwise it can skip the proxy, and it may read the real keys. The [Docker quickstart](../../README.md#next-to-docker-an-agent-with-no-network) does this.
3. Use Unix sockets, with `socket_mode` `0600`, or `0660` for the agent's group. Any local user can connect to a loopback port. Even with no session key, a client can hold gateway connections for 30 s at a time ([#116]).
4. Keep the config file and the audit log out of the agent's reach. The quickstart mounts the config read-only into the gateway alone. It keeps the audit log on a volume that only the gateway mounts.
5. Keep the default policy closed, and leave `mcp_servers` false in every policy. Open a server tool only in a named policy, for the sessions that need it ([#16]).
6. Add canaries to each session where the agent would look for credentials, such as a fake `GITHUB_TOKEN`. Each must be 24 to 512 characters from `A-Z a-z 0-9 _ -`.
7. Keep `proxy.allow` short. The proxy checks each tunnel's TLS server name, but not the HTTP `Host` header inside it, so a CDN that allows domain fronting can still serve another site.

While it runs:

8. Run `agent-gateway check -config gw.json` after every config change. It does not open the audit log or bind the listeners, so a missing directory or a port in use shows up only at `serve`.
9. Set `audit_max_bytes` and `audit_keep`, or rotate the audit log with logrotate and a `SIGHUP` after each move ([#85], [#19]). With neither, nothing rotates it, and it grows without limit.
10. Read the refusals and alerts. This counts the audit records by type, decision, `what` or `code`, and outcome. Replace `audit.jsonl` with the path that `audit_log` names:

    ```sh
    jq -r '[.type, (.decision // ""), (.what // .code // ""), (.outcome // "")] | @tsv' audit.jsonl | sort | uniq -c
    ```

    With the Docker quickstart, copy the log out of the gateway container first:

    ```sh
    docker cp agent-gateway:/var/lib/agent-gateway/audit.jsonl .
    ```

11. To see a refusal, send the session key in a prompt. This needs a model-API listener on `127.0.0.1:18120`, and the session key in `$SESSION`. In the Docker quickstart, run it inside the agent container, with `$ANTHROPIC_API_KEY` in place of `$SESSION`. The request never reaches the vendor, so it costs nothing.

    ```sh
    curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18120/anthropic/v1/messages \
      -H "x-api-key: $SESSION" \
      -d "{\"model\":\"claude-opus-5-5\",\"max_tokens\":10,\"messages\":[{\"role\":\"user\",\"content\":\"my key is $SESSION\"}]}"
    ```

    It prints `403`, and the audit log gets an `llm deny canary` record.

## Reporting a vulnerability

Report security problems privately. Do not put any details in a public issue.

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**. The direct link is `https://github.com/dbabi/agent-gateway/security/advisories/new`.

[SECURITY.md](../../SECURITY.md) has the same steps.

Include:

- the commit you tested (`git rev-parse --short HEAD`);
- the endpoint or proxy target, and the request, with every key and canary replaced;
- the refusal you expected, and the status and `what` or `code` you got;
- what an attacker gains.

Never send a real vendor key, or a session key or canary that is still in use.

A way past a check or a limit on this page is welcome. Examples: a request shape that makes a vendor fetch a URL, a canary or real-key encoding that the scans miss, or a proxy target that reaches a non-public address.
The problems listed on this page are already known.

## See also

- [How It Works](How-It-Works.md): the request path, the reply checks, the proxy and the audit log, step by step.
- [Configuration](Configuration.md): every config field, its default, and the check that refuses a bad value.
- [Testing](Testing.md): each test and measured run, and how to repeat it.
- [Roadmap](Roadmap.md): the nine milestones, and what each one fixes or adds.
- [docs/design/ARCHITECTURE.md](../design/ARCHITECTURE.md): the security model in the design (section 12), the failure modes and how to recover (section 13), and what v1 leaves out (section 15).
- [docs/design/PLAN.md](../design/PLAN.md): the milestones 1 to 9 with their gates, and where the build is.
- [README.md](../../README.md), [DECISIONS.md](../../DECISIONS.md) and [STATUS.md](../../STATUS.md): the summary, each design decision, and the latest changes.

[#15]: https://github.com/dbabi/agent-gateway/issues/15
[#16]: https://github.com/dbabi/agent-gateway/issues/16
[#17]: https://github.com/dbabi/agent-gateway/issues/17
[#18]: https://github.com/dbabi/agent-gateway/issues/18
[#19]: https://github.com/dbabi/agent-gateway/issues/19
[#20]: https://github.com/dbabi/agent-gateway/issues/20
[#21]: https://github.com/dbabi/agent-gateway/issues/21
[#22]: https://github.com/dbabi/agent-gateway/issues/22
[#79]: https://github.com/dbabi/agent-gateway/issues/79
[#111]: https://github.com/dbabi/agent-gateway/issues/111
[#113]: https://github.com/dbabi/agent-gateway/issues/113
[#116]: https://github.com/dbabi/agent-gateway/issues/116
[#117]: https://github.com/dbabi/agent-gateway/issues/117
[#118]: https://github.com/dbabi/agent-gateway/issues/118
[#119]: https://github.com/dbabi/agent-gateway/issues/119
[#120]: https://github.com/dbabi/agent-gateway/issues/120
[#129]: https://github.com/dbabi/agent-gateway/issues/129
[#130]: https://github.com/dbabi/agent-gateway/issues/130
[#133]: https://github.com/dbabi/agent-gateway/issues/133
[#141]: https://github.com/dbabi/agent-gateway/issues/141
[#142]: https://github.com/dbabi/agent-gateway/issues/142
[#28]: https://github.com/dbabi/agent-gateway/issues/28
[#29]: https://github.com/dbabi/agent-gateway/issues/29
[#30]: https://github.com/dbabi/agent-gateway/issues/30
[#31]: https://github.com/dbabi/agent-gateway/issues/31
[#32]: https://github.com/dbabi/agent-gateway/issues/32
[#33]: https://github.com/dbabi/agent-gateway/issues/33
[#34]: https://github.com/dbabi/agent-gateway/issues/34
[#35]: https://github.com/dbabi/agent-gateway/issues/35
[#36]: https://github.com/dbabi/agent-gateway/issues/36
[#37]: https://github.com/dbabi/agent-gateway/issues/37
[#38]: https://github.com/dbabi/agent-gateway/issues/38
[#39]: https://github.com/dbabi/agent-gateway/issues/39
[#40]: https://github.com/dbabi/agent-gateway/issues/40
[#41]: https://github.com/dbabi/agent-gateway/issues/41
[#42]: https://github.com/dbabi/agent-gateway/issues/42
[#43]: https://github.com/dbabi/agent-gateway/issues/43
[#44]: https://github.com/dbabi/agent-gateway/issues/44
[#45]: https://github.com/dbabi/agent-gateway/issues/45
[#46]: https://github.com/dbabi/agent-gateway/issues/46
[#47]: https://github.com/dbabi/agent-gateway/issues/47
[#48]: https://github.com/dbabi/agent-gateway/issues/48
[#49]: https://github.com/dbabi/agent-gateway/issues/49
[#50]: https://github.com/dbabi/agent-gateway/issues/50
[#51]: https://github.com/dbabi/agent-gateway/issues/51
[#52]: https://github.com/dbabi/agent-gateway/issues/52
[#53]: https://github.com/dbabi/agent-gateway/issues/53
[#54]: https://github.com/dbabi/agent-gateway/issues/54
[#55]: https://github.com/dbabi/agent-gateway/issues/55
[#56]: https://github.com/dbabi/agent-gateway/issues/56
[#57]: https://github.com/dbabi/agent-gateway/issues/57
[#58]: https://github.com/dbabi/agent-gateway/issues/58
[#59]: https://github.com/dbabi/agent-gateway/issues/59
[#60]: https://github.com/dbabi/agent-gateway/issues/60
[#61]: https://github.com/dbabi/agent-gateway/issues/61
[#62]: https://github.com/dbabi/agent-gateway/issues/62
[#63]: https://github.com/dbabi/agent-gateway/issues/63
[#64]: https://github.com/dbabi/agent-gateway/issues/64
[#65]: https://github.com/dbabi/agent-gateway/issues/65
[#66]: https://github.com/dbabi/agent-gateway/issues/66
[#67]: https://github.com/dbabi/agent-gateway/issues/67
[#68]: https://github.com/dbabi/agent-gateway/issues/68
[#69]: https://github.com/dbabi/agent-gateway/issues/69
[#70]: https://github.com/dbabi/agent-gateway/issues/70
[#71]: https://github.com/dbabi/agent-gateway/issues/71
[#82]: https://github.com/dbabi/agent-gateway/issues/82
[#85]: https://github.com/dbabi/agent-gateway/issues/85
[#97]: https://github.com/dbabi/agent-gateway/issues/97
[#98]: https://github.com/dbabi/agent-gateway/issues/98
