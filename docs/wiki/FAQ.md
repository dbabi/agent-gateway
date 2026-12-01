# FAQ

Short answers to common questions. For an overview and the words this page uses, start at [Home](README.md).

agent-gateway is early alpha (v0). It has run only with fake keys and stand-in upstreams.

## The basics

### Is agent-gateway production ready?

No. Do not use it to protect anything that matters yet ([SECURITY.md](../../SECURITY.md)).

At the time of writing (2026-11-30):

- It has never run against the real Anthropic or OpenAI APIs. That run needs the owner's real keys ([#21](https://github.com/dbabi/agent-gateway/issues/21)).
- Every bug from the first code audit is fixed ([milestone 2](https://github.com/dbabi/agent-gateway/milestone/2)).
- There is no release. You build it from source. Signed binaries and a container image are planned ([#22](https://github.com/dbabi/agent-gateway/issues/22)).
- The policies live in the config file: a default one, and [named ones](Configuration.md#policies) that a session may name, so one agent can use web search while another cannot ([#16](https://github.com/dbabi/agent-gateway/issues/16)). A `SIGHUP` reloads the file's sessions, the policy each names, the default policy, the proxy allowlist and most caps, with no live stream or tunnel cut; a listener, an upstream, the audit log or a change to the named policies still needs a restart ([#17](https://github.com/dbabi/agent-gateway/issues/17)). On Linux, the [admin socket](Configuration.md#the-admin-socket) adds and revokes sessions while the gateway runs, each with an optional TTL and policy ([#15](https://github.com/dbabi/agent-gateway/issues/15)).
- Prometheus metrics are built: [`metrics_listen`](Configuration.md#metrics-metrics_listen) serves them on a Unix socket or a loopback port ([#18](https://github.com/dbabi/agent-gateway/issues/18)). The [threat model](../THREAT-MODEL.md) says what the gateway protects, from whom, and what it does not stop ([#23](https://github.com/dbabi/agent-gateway/issues/23)).

It has run on macOS with both CLIs on loopback, in an Ubuntu 24.04 VM with Docker, and in CI's unit tests on Linux amd64 and arm64. [Testing](Testing.md) has each run. [Roadmap](Roadmap.md) has what comes next.

### Why not LiteLLM, Smokescreen, tokenizer or sandbox-runtime?

Each solves a different problem. The README's [prior art](../../README.md#prior-art-and-how-this-differs) section compares them in full.

| Project | How agent-gateway differs |
|---|---|
| LiteLLM, and gateways like Portkey and agentgateway.dev | LiteLLM routes across many providers, and passes through fields it does not know. agent-gateway fronts two vendors and refuses any field outside its closed schemas. |
| Stripe Smokescreen | Smokescreen is an egress proxy that injects no keys and knows no model API. agent-gateway's proxy is the same idea, with the session key as the client's identity. |
| Fly.io tokenizer | A tokenizer client holds a sealed secret, and the tokenizer does not read request bodies. Here the agent holds nothing sealed, and the gateway checks every model request. |
| Anthropic sandbox-runtime (`srt`) | `srt` sandboxes processes, and its key masking needs its own CA to terminate TLS. agent-gateway does neither, so it is a complement to a sandbox, not a replacement. |

### Does it work without Docker?

Yes. agent-gateway is one Go binary with no dependencies. It builds with Go 1.26.11 on Linux and macOS, but not on Windows. There is no release yet, so you build it yourself. Run these on the host, in a clone of the repo:

| Step | Command |
|---|---|
| 1. Build the binary | `go build ./cmd/agent-gateway` |
| 2. Write `gw.json` ([Configuration](Configuration.md)), with a session key from this command | `./agent-gateway mint` |
| 3. Check the config | `./agent-gateway check -config gw.json` |
| 4. Start the gateway, with each real key where its `key_env` or `key_file` points | `./agent-gateway serve -config gw.json` |
| 5. Start Claude Code with the gateway's address and the session key | `ANTHROPIC_BASE_URL=http://127.0.0.1:18120/anthropic ANTHROPIC_API_KEY=<session key> claude` |

Step 5 assumes `"listen": ["127.0.0.1:18120"]`. Codex needs a model provider whose `base_url` is `http://127.0.0.1:18120/openai/v1`, as in [scripts/e2e-cli.sh](../../scripts/e2e-cli.sh). For npm and pip, add `127.0.0.1:18121` to `proxy_listen`, list the registries in `proxy.allow`, and give the agent `HTTPS_PROXY=http://agent:<session key>@127.0.0.1:18121`. [Getting Started](Getting-Started.md) has every step.

This path is measured: `scripts/e2e-cli.sh` runs Claude Code and Codex on the host, through the gateway, against a stand-in upstream ([results/e2e-cli/](../../results/e2e-cli/)).

Without a container, nothing makes the agent use the gateway. agent-gateway does no process sandboxing. An agent on the host can reach the internet directly. If it runs as the gateway's user, it can also read the gateway's key file or environment. So:

- Run the agent as a different user from the gateway.
- Do not start the agent from a shell that holds the real keys. `scripts/e2e-cli.sh` starts each CLI with `env -i` and only the variables it needs.
- To make the gateway the agent's only way out, give the agent no network, as the [Docker quickstart](../../README.md#quickstart-next-to-docker) does.

## Keys and TLS

### Where do the real keys live?

With the gateway: in its environment, or in a file it reads at start. The config file only names where.

| Place | What it holds |
|---|---|
| The config file | No key. Each entry in `upstreams` names `key_env` or `key_file`, exactly one. A `key` field is refused as unknown. |
| `key_env` | The name of an environment variable of the `serve` process, such as `ANTHROPIC_API_KEY`. |
| `key_file` | The path of a file that holds the key, such as `/run/secrets/openai`. The gateway does not check the file's mode. |
| A request to the vendor | The real key, in the auth header only: `x-api-key` for Anthropic, `Authorization: Bearer` for OpenAI. |
| The agent | Its session key only. |
| The audit log | No real key. A line that would hold one is written as an `audit_redacted` line instead. |

The gateway reads each real key once, when it starts. To change a key, restart `serve`. A session key equal to a real key is refused: `a real upstream key used as a session value`. An upstream with no key set starts with a warning, and its requests get 502 `upstream_key`.

Keep the agent away from the gateway's environment and key files. The Docker quickstart runs the gateway and the agent in separate containers, as different users (uid 10001 and uid 10002). Only the gateway's container gets the real keys.

A reply that holds the real key is refused, or its stream is cut. The check covers the key raw, base64, percent-encoded, hex, JSON-escaped (also with the escape split across two `partial_json` deltas), and split across stream events, and in every other form the canary scan reads, such as base64 with line breaks or hex with spaces. A stream that splits one of those other forms across events may pass the part before the cut. This form still gets through:

- split across delta events by a broken or hostile upstream that puts text the SDK keeps apart between the parts: another content block's or choice's delta, a `refusal` between `content` deltas, a `thinking` inside a text delta, or an event the SDK skips. The gateway joins all of it in the order it comes, while an SDK keeps each block's and field's text apart (no issue yet)

### What if an agent leaks its session key?

The session key is a placeholder: no vendor accepts it. It works only on the gateway's own listeners. It is also the session's first canary, so the gateway refuses to let it reach a vendor.

| Where the key goes | What happens |
|---|---|
| A model request's body, or a header the gateway forwards | Refused with 403 `canary`. Nothing reaches the vendor. |
| A vendor's reply | Refused with 502 `canary_reply`, or the stream is cut. |
| A proxy tunnel to an allowlisted host | Not seen. Of a tunnel, the proxy reads only the TLS ClientHello, never what the TLS session carries. |
| The agent's own network, around the gateway | Not seen. The gateway checks only traffic that passes through it. |

Anyone who holds the key and can reach a listener can use that session. They can send model requests on your real key, within the policy and the caps. They can also open tunnels to allowlisted hosts. agent-gateway has no spend budget, so use a vendor key with a spend limit.

Listeners are Unix sockets or loopback addresses only. A Unix socket's mode (0600 by default) limits who can connect. Any local process can connect to a loopback port.

To replace a leaked key:

| Step | Command |
|---|---|
| 1. Mint a new key | `agent-gateway mint` |
| 2. Put it in the session's `key` | Edit `gw.json`. |
| 3. Check the config | `agent-gateway check -config gw.json` |
| 4. Reload the config. The old key is refused from then on, for every new request and tunnel. A request it began whose body is still coming is refused once the body is in. | `kill -HUP <pid of serve>` ([#17](https://github.com/dbabi/agent-gateway/issues/17)) |
| 5. If someone else may hold the old key, restart `serve` too. A reload lets the streams and tunnels the old key opened before it run on, and a tunnel stays open for as long as bytes move. A restart cuts them, and every other session's. | Restart the service, such as `docker restart agent-gateway`. |
| 6. Restart the agent with the new key | For Claude Code, in `ANTHROPIC_API_KEY`. |

A session in the config file has no revoke: it needs these steps. The old key stays taken, and forbidden in the audit log, for an hour, as a revoked one does. On Linux, a session added over the [admin socket](Configuration.md#the-admin-socket) is revoked there with `session.revoke`, and its key is refused at once ([#15](https://github.com/dbabi/agent-gateway/issues/15)). On its own sockets ([`session_dir`](Configuration.md#session-sockets-session_dir-and-relay_uids)), the revoke also closes its streams and tunnels. On the shared listeners, they run on, as after a reload. Then add a new session with a new key.

To see what was tried, search the file that `audit_log` names. A canary refusal names the slot that matched (`key`, or `canaries[0]` and so on), never the value. The `alert` records include replies that held the real key or a canary.

```sh
grep -E '"what":"canary|"type":"alert"' audit.jsonl
```

You can plant more canaries in the session's `canaries`, such as a fake `GITHUB_TOKEN` or a `.netrc` password. Each must be 24 to 512 URL-safe characters. Each is checked like the session key.

The canary scan is a detection aid, not a guarantee. It misses encodings it does not model, such as a cipher, compression or a reversed string. It finds a canary split across lines numbered as `cat -n` numbers them, or shown through `xxd` or `hexdump -C`. Other letters or digits between the pieces hide it, such as the file name that `grep -n` prints before each line of several files. Open bugs leave more gaps.

[Security Model](Security-Model.md) lists them.

### Does it terminate TLS?

No. agent-gateway never acts as a TLS server for the agent, so there is no CA to install or trust.

| Path | Agent to agent-gateway | agent-gateway to the internet |
|---|---|---|
| Model APIs (`listen`) | Plain HTTP, over a Unix socket or loopback | The gateway's own HTTPS connection to the vendor. It checks the vendor's certificate. |
| CONNECT proxy (`proxy_listen`) | The tool's own TLS session, inside the tunnel | The same TLS session, end to end. The proxy reads only its ClientHello, to check the server name, and relays the bytes. |

The model APIs need no TLS on the agent's side, because that traffic never leaves the machine. Plain HTTP is what lets the gateway check each request and add the real key. A vendor's `base_url` must use `https`. The gateway does not use an `HTTPS_PROXY` from its own environment.

The proxy cannot see inside the TLS session. It checks the host and port in the CONNECT request, then the server name (SNI) in the tunnel's first record, the TLS ClientHello, and in a second one if the server asks for a retry: it must be that host, or the tunnel is refused with `sni_mismatch` ([How It Works](How-It-Works.md#first-record-the-tls-server-name)). A CDN that picks the site by SNI then serves only that host. An HTTP `Host` header for another site, inside the TLS session (domain fronting), stays invisible to the proxy. Whether the CDN serves that site is up to the CDN.

## Messages you may see

### Why does Claude Code get 400 for betas, then retry?

This is expected. On a request to `/anthropic/`, the gateway forwards only the `anthropic-beta` values on its list, in [internal/schema/schema.go](../../internal/schema/schema.go). None of them makes the vendor fetch anything or keep state that a later request names. Any other value gets a 400 in the vendor's own wording:

```
HTTP/1.1 400 Bad Request
Agent-Gateway-Denial: what=beta_header id=gw_2dd4bac443f08826

{"agent_gateway":{"id":"gw_2dd4bac443f08826","what":"beta_header"},"error":{"message":"agent-gateway beta_header: capability_rejected: beta_header:per-turn-control-2026-07-01","type":"invalid_request_error"},"type":"error"}
```

Claude Code reads that wording, drops the beta and sends the request again. Each 400 names one beta, so Claude Code retries once per beta. The 400 comes from the gateway, and nothing reaches the vendor. An unknown body field gets a 400 the same way, with the vendor's wording `Extra inputs are not permitted`.

Measured with Claude Code 2.1.332: it sent 4 betas that are not on the list, got 4 refusals, retried 4 times and finished its turn ([results/e2e-cli/](../../results/e2e-cli/)). The 4 were `advanced-tool-use-2025-11-20`, `mid-conversation-tool-changes-2026-07-01`, `per-turn-control-2026-07-01` and `thinking-token-count-2026-05-13`. The gateway logs each refusal as `DENY <id> status=400 what=beta_header ptr=`.

To forward one more beta, add it to `policy.extra_betas`. If the policy allows `web_fetch`, `code_execution` or MCP, the gateway also forwards their betas. Other server tools bring none, so any beta they need goes in `extra_betas` too. A forwarded beta opens no body field, because the closed schema still checks the body. [Configuration](Configuration.md) has the policy fields.

The other vendor's beta header never goes: a request to `/openai/` drops `anthropic-beta`, and a request to `/anthropic/` drops `openai-beta`.

### Why is `localhost` refused as a listener?

A listener in `listen` or `proxy_listen` must be `unix:` and an absolute path, such as `unix:/run/agent-gateway/gw.sock`. Or it must be a loopback IP address with a port, such as `127.0.0.1:18120` or `[::1]:18120`. A host name is refused, even `localhost`:

```
agent-gateway: config: listen: "localhost:18120": want unix:/path or a loopback address:port such as 127.0.0.1:18120
```

What a name resolves to depends on the machine's name lookup, such as `/etc/hosts`, not on the config. If `localhost` resolved to a LAN address, the gateway would listen on the LAN. A loopback IP address is loopback on every machine. The gateway checks the address when it loads the config, and again when it binds. `0.0.0.0`, LAN addresses and `agent-gateway forward -listen localhost:18120` are refused too.

To fix it, write `127.0.0.1:18120`. Use the IP address in the agent's base URL too, as every example does.
