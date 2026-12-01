<p align="center"><img src="mascot/banner.png" alt="agent-gateway: the keys stay at the gate. Banner with Yett, the pixel-art mascot" width="640"></p>

# agent-gateway

A secretless gateway between AI agents and the APIs they call. An agent gets a placeholder key and talks to the
gateway over a Unix socket or loopback. The gateway:

- **injects the real key.** It holds the real Anthropic and OpenAI keys. The agent never sees them, and a reply that
  echoes the real key back (raw, base64, percent-encoded, hex, JSON-escaped, or split across SSE events) is refused or
  cut before the agent sees it.
- **enforces closed request schemas.** Every object in a Messages, Responses or Chat Completions request has a fixed
  set of allowed keys. URL images, URL PDFs, `mcp_servers`, `container`, `previous_response_id`, file ids and
  vendor-side server tools (web search, web fetch, code execution, ...) are refused unless the policy allows them. A
  session may name a policy of its own, so one agent can search the web while another cannot. Unknown fields and betas
  get the vendor's own 400 wording, so Claude Code retries without them.
- **caps sizes and connections.** It caps body bytes (as sent and gunzipped), JSON depth and value count, reply bytes,
  body read time, bodies checked at once, connections per listener and across all session sockets, and in-flight
  requests and tunnels per session.
- **blocks per-session canaries in both directions.** A session's placeholder key is its first canary. You can add
  decoys (a fake `GITHUB_TOKEN`, a `.netrc` password). A request that carries one never reaches the vendor: raw, split
  by bytes outside `A-Za-z0-9_-`, split across lines numbered as `cat -n` numbers them, in the text column of an `xxd`
  or `hexdump -C` dump, in base64 or hex, or behind JSON escapes. A reply that carries one is refused or cut.
- **runs a CONNECT proxy for package registries.** It has a host:port allowlist and resolves DNS in-process. Every
  answer must be a public address, and none may be the box's own, in one of its networks or in `deny_prefixes`, or
  the whole name is refused. It dials only the checked addresses (no rebinding), never forwards to LLM vendors, and
  never terminates TLS. A tunnel must open with a TLS ClientHello whose server name (SNI) is the CONNECT host, and so
  must the second one a server may ask for, so a CDN that routes by SNI serves that host only.
- **adds and revokes sessions at run time** over an admin Unix socket (Linux), for callers whose uid it lists. A
  revoked key, or one past its TTL, is refused at once.
- **gives each session added over the admin socket its own sockets**, a `gw.sock` and a `proxy.sock`, which take only
  its key, one request per connection, from the uids it lists. Another session's key gets 403 `wrong_session` and an
  alert, so a key copied into a saved template works nowhere else. A revoke closes both sockets and every connection
  on them before it is acked. Their refusals' records, and apart their alerts and canary refusals, come 10 at once
  and then 1 a second, with one record a second that counts the rest, so one session's flood can't fill the log.

It ships as one static binary with one JSON config file and one JSON-lines audit log, which rotates at a size you
set, or which logrotate rotates, with a `SIGHUP` to reopen it. The binary is 6.8 MB on disk for linux/arm64 ([results/docker/image-contents/](results/docker/image-contents/)).
A record never holds a secret: the log refuses to write any line that holds a configured or added key or canary.
Each record holds the hash of the one before it, and `agent-gateway audit verify` reports the first break.

Status: v0. All of the above is tested and measured on loopback with fake keys and stand-in upstreams. It has not
been run against the real vendors. See [STATUS.md](STATUS.md) and [DECISIONS.md](DECISIONS.md). The
[threat model](docs/THREAT-MODEL.md) says what the gateway protects, from whom, the test that proves each check, and
what it does not stop.

## Quickstart (next to Docker)

The agent container runs with `--network none`. Its only ways out are two Unix sockets in a shared volume: the gateway
and the proxy. A tiny forwarder inside the container (`agent-gateway forward`) puts them on its own loopback for
the CLIs. This exact sequence is what [scripts/docker-quickstart.sh](scripts/docker-quickstart.sh) runs and checks.

```sh
# 1. build the gateway image (static binary, uid 10001, FROM scratch) and an agent image with Claude Code
docker build -t agent-gateway .
docker build -t agent-gateway-agent -f examples/docker/Dockerfile.agent examples/docker

# 2. mint the session's placeholder key and put it in the config
SESSION=$(docker run --rm agent-gateway mint)
sed "s/REPLACE_WITH_agent-gateway_mint/$SESSION/" examples/docker/gw.json > gw.json

# 3. run the gateway: sockets in one volume (shared with the agent), the audit log in another (the gateway's alone)
docker run -d --name agent-gateway \
  -v agent-gateway-sock:/run/agent-gateway -v agent-gateway-audit:/var/lib/agent-gateway \
  -v "$PWD/gw.json:/etc/agent-gateway/gw.json:ro" \
  -e ANTHROPIC_API_KEY -e OPENAI_API_KEY \
  agent-gateway serve -config /etc/agent-gateway/gw.json

# 4. run an agent with no network: its group can use the sockets, nothing else
docker run --rm -it --network none --group-add 10001 \
  -v agent-gateway-sock:/run/agent-gateway:ro -e ANTHROPIC_API_KEY="$SESSION" \
  agent-gateway-agent claude
```

The agent's entrypoint ([examples/docker/agent-entry.sh](examples/docker/agent-entry.sh)) sets
`ANTHROPIC_BASE_URL=http://127.0.0.1:18120/anthropic` and `HTTPS_PROXY` (with the session key as the proxy password),
so `npm install` reaches only the allowlisted registries. Codex works the same way with a model provider whose
`base_url` is `http://127.0.0.1:18120/openai/v1` (see [scripts/e2e-cli.sh](scripts/e2e-cli.sh)).

Without Docker:

```sh
go build ./cmd/agent-gateway
./agent-gateway mint                       # a session key
./agent-gateway check -config gw.json
./agent-gateway serve -config gw.json      # listeners: unix:/path or 127.0.0.1:port only
```

## What was measured

Every command and its output are under [results/](results/).

| What | Result | Where |
|---|---|---|
| Claude Code 2.1.332 and Codex 0.172.0, unmodified, each run a turn with a tool call through the gateway against a stand-in that checks the injected key | both exit 0. All 4 upstream requests carried the real key (checked by fingerprint), and none the other vendor's auth header. The script now also fails if the stand-in saw the placeholder in any request ([#71](https://github.com/dbabi/agent-gateway/issues/71)), a check these runs predate. Claude Code sent 4 unknown betas, got the vendor-style 400 for each, and retried without them. | [results/e2e-cli/](results/e2e-cli/), [results/harness/placeholder-check/](results/harness/placeholder-check/) |
| The same CLIs' request shapes, scrubbed of text | replay corpus of 4 requests, checked against the default policy on every `go test` | [internal/schema/testdata/replay/](internal/schema/testdata/replay/) |
| Docker quickstart in a Lima VM (Ubuntu 24.04, Docker 29.1.3): Claude Code in a `--network none` container | exit 0 in 0.73 s for a tool turn. Proxy: allowlisted host 200, unlisted 403, LLM vendor 403, no session key 407. Direct egress fails (curl exit 6). Canary in a prompt 403, URL image 403. This run predates the SNI check (#36), which changed the proxy probes, and the stand-in's own image (#69), so it is due a re-run. | [results/docker-quickstart/](results/docker-quickstart/) |
| Gateway overhead and scan cost (`go test -bench`, M5 Pro, a host shared with other agents' builds and VMs, so treat these times as upper bounds) | a small request, at load average 36 to 63: 211 to 302 µs through the gateway vs 104 to 172 µs straight to the stand-in, so about 0.1 ms added. Request checks (schema plus canary scans), at load 14 to 21, on a body that still holds an escape after one JSON decode and so gets a third scan ([#32](https://github.com/dbabi/agent-gateway/issues/32)): 41 to 44 µs for 8 KiB, 3.2 to 3.4 ms for 1 MiB, 47 to 53 ms for 16 MiB (330 to 366 MB/s, past the 200 MB/s that [#10](https://github.com/dbabi/agent-gateway/issues/10) asks for). That is 4.4 to 5.9 times as fast as before (62.5 to 74.9 MB/s at load 10 to 19), since the JSON is decoded in one pass and each canary view reads the body in a loop of its own. | [results/bench/](results/bench/), [results/canary/speed/](results/canary/speed/) |

The first e2e run found that Codex 0.172 sends `{"type":"tool_search","execution":"client"}`, a search Codex runs
itself over its own deferred tools. The gateway now admits exactly that shape. A server-run `tool_search` is still
refused ([the refused run](results/e2e-cli/20261130T014252Z-codex-tool_search-refused/)).

## Config

One JSON file. Unknown fields are refused, and real keys never go in it: each upstream names `key_env` or `key_file`.

```json
{
  "listen": ["unix:/run/agent-gateway/gw.sock", "127.0.0.1:18120"],
  "proxy_listen": ["unix:/run/agent-gateway/proxy.sock"],
  "socket_mode": "0660",
  "audit_log": "/var/lib/agent-gateway/audit.jsonl",
  "audit_max_bytes": 67108864, "audit_keep": 8,
  "upstreams": {
    "anthropic": {"key_env": "ANTHROPIC_API_KEY"},
    "openai": {"key_file": "/run/secrets/openai"}
  },
  "sessions": [{"name": "agent-1", "key": "<agent-gateway mint>", "canaries": ["<a decoy GITHUB_TOKEN>"]},
               {"name": "agent-2", "key": "<agent-gateway mint>", "policy": "search"}],
  "policy": {"server_tools": [], "url_images": false, "url_documents": false, "mcp_servers": false},
  "policies": {"search": {"server_tools": ["web_search"]}},
  "caps": {"max_body_bytes": 33554432, "max_reply_bytes": 67108864, "session_requests": 8, "session_conns": 32},
  "proxy": {"allow": ["registry.npmjs.org:443", "pypi.org:443", "files.pythonhosted.org:443"]}
}
```

A listener must be a Unix socket or a loopback IP literal. The config refuses `0.0.0.0`, LAN addresses and even
`localhost` (what a name resolves to is not the config's to decide). `unsafe_test_hosts` maps names to loopback for
stand-in upstreams in tests. Never use it in production.

`policy` is the default policy. `policies` names more, each a whole policy of its own, and a session that names one
in `policy` gets it instead: above, `agent-2` may use web search and `agent-1` may not
([Configuration](docs/wiki/Configuration.md#policies)).

`SIGHUP` reloads the file: its sessions, the policy each names, the default policy, the proxy allowlist and the caps
but `max_conns` and `session_sockets_conns`, for what starts after it. Live streams and tunnels run on, and the
sessions added over the admin socket stay. A file that fails a check, or changes anything else, `policies` too, is
refused whole, and the old config stays ([Configuration](docs/wiki/Configuration.md#reload-on-sighup)).

`"admin_listen": "unix:/path"` with `"admin_uids": [0]` adds the admin socket (mode 0600 always), where a caller whose
uid is listed adds, revokes and lists sessions, one JSON line each way, and an add may name one of `policies`; with it,
`listen` and `sessions` may be empty ([Configuration](docs/wiki/Configuration.md#the-admin-socket)).
`"session_dir": "/run/agent-gateway/s"` with `"relay_uids": [0]` gives each session added there
`<session_dir>/<name>/gw.sock` and `proxy.sock`, which take only that session's key, from those uids
([Configuration](docs/wiki/Configuration.md#session-sockets-session_dir-and-relay_uids)).

`"metrics_listen": ["127.0.0.1:9464"]`, or a `unix:/path`, serves Prometheus metrics on `GET /metrics`: requests,
refusals by `what`, upstream status and latency, reply bytes, open tunnels, waits for a body slot, and each live
session's counts by its name. No label holds a key, a canary or a request value, and there is no authentication: keep
a socket out of the agents' reach ([Configuration](docs/wiki/Configuration.md#metrics-metrics_listen)).

Endpoints: `POST /anthropic/v1/messages[?beta=true]`, `POST /anthropic/v1/messages/count_tokens`,
`HEAD /anthropic/api/hello`, `POST /openai/v1/responses`, `POST /openai/v1/chat/completions`, `GET /openai/v1/models`.
A refusal uses the vendor's error envelope with an `agent_gateway` member and an `Agent-Gateway-Denial` header.

## Prior art, and how this differs

Each project below was checked against its README on 2026-11-29.

- **Stripe Smokescreen**: an HTTP CONNECT egress proxy. It checks a per-client hostname ACL, resolves each name, and
  refuses non-public addresses. Clients identify with mTLS. agent-gateway's proxy half is the same idea, made smaller:
  the identity is a session key in `Proxy-Authorization`, every answer of a name must be public (not just the one
  dialed), and the dial goes only to the checked addresses. Smokescreen injects no credentials and knows no model API.
- **Fly.io tokenizer**: an HTTP proxy that injects third-party credentials. The client holds a *sealed* secret
  (encrypted to the proxy's public key) and speaks plain HTTP to the proxy, which decrypts and injects it, limited by
  allowed hosts and header formats. It is general-purpose and does not look inside request bodies. agent-gateway keeps
  the secret entirely on its side (the agent holds nothing sealed or otherwise), and it understands the model APIs it
  fronts: it refuses fields that would make the vendor fetch URLs or reach MCP servers.
- **Anthropic sandbox-runtime (`srt`)**: OS-level sandboxing (seatbelt, bubblewrap) plus HTTP and SOCKS proxies with
  domain allow and deny lists. Its `credentials` "mask" mode puts a sentinel in the sandbox and swaps the real value
  back in on egress to allowed hosts. That requires its TLS termination (MITM CA). agent-gateway is the
  complement, not a replacement: it does no process sandboxing, never terminates TLS (the agent talks plain HTTP to
  the gateway on loopback, and the gateway does the TLS to the vendor), and it models the request. A masked key in
  `srt` is substituted wherever it appears. agent-gateway injects the key only in the auth header, blocks a request
  that carries the placeholder anywhere else, and refuses vendor-side fetches that no domain list can see (a URL image
  is fetched by the vendor, not by the sandbox).
- **LiteLLM** (and gateways like it, such as Portkey and agentgateway.dev): unified APIs, virtual keys, budgets,
  routing and fallbacks across many providers. They are built for compatibility, so they pass through fields they do
  not know. agent-gateway does the opposite: two vendors, a closed schema, and refusal by default. It is a security
  boundary, not a router.
- **CyberArk Secretless Broker**: the original "secretless" connection broker. It speaks each target's protocol (MySQL,
  PostgreSQL, SSH, HTTP) and does the auth handshake for the client. agent-gateway applies the same pattern to model
  APIs and adds content checks that a database broker does not need: schemas, canaries, and reflection checks.

## Layout

```
cmd/agent-gateway   the binary: serve, check, mint, forward, audit verify, version; the admin socket and the session sockets
cmd/fake-upstream   the vendors' stand-in for tests (never shipped in production)
internal/schema     closed request schemas, policy, betas, model allowlist, replay corpus
internal/gateway    the model-API handler: auth, caps, canaries, key injection, reply checks
internal/egress     address checks, pinned dialing, the CONNECT proxy
internal/canary     the canary scanner (raw, split, numbered lines, hex dumps, base64, hex)
internal/session    sessions by placeholder key, per-session caps
internal/audit      the JSON-lines audit log that refuses secrets, and its hash chain
internal/metrics    Prometheus metrics, in the text format written by hand
internal/config     the config file
scripts/            check.sh, e2e-cli.sh, docker-quickstart.sh, the Lima VM
```

Much of the code is adapted from [agentbox](https://github.com/dbabi/agentbox) (Apache-2.0, same owner). It comes
from the keys broker, the proxy, pinned dialing and the canary scanner, and each file says where it came from.

## Develop

```sh
scripts/check.sh        # gofmt, go vet, go test -race, shellcheck
scripts/e2e-cli.sh      # Claude Code and Codex through the gateway (-record rewrites the replay corpus)
```

<p align="center"><img src="mascot/agent-gateway-mascot.png" alt="Yett, the agent-gateway mascot, in pixel art" width="128"></p>

<p align="center">Yett, the mascot, has its own <a href="mascot/README.md">style guide</a>.</p>

License: Apache-2.0.
