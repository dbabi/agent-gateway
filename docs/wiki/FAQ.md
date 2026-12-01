# FAQ

Short answers to common questions. For an overview and the words this page uses, start at [Home](README.md).

agent-gateway is early alpha (v0). It has run only with fake keys and stand-in upstreams.

## The basics

### Is agent-gateway production ready?

No. Do not use it to protect anything that matters yet ([SECURITY.md](../../SECURITY.md)).

At the time of writing (2026-12-01):

- It has never run against the real Anthropic or OpenAI APIs. That run needs the owner's real keys ([#21](https://github.com/dbabi/agent-gateway/issues/21)), in milestone 6. [PLAN.md, Needs you](../design/PLAN.md#needs-you), item 1, makes it larger: an image turn, a resumed session, npm, pip and Go modules from the real registries, and a request after the keys are revoked. It takes about 55 minutes.
- Every bug from the first code audit is fixed ([milestone 2](https://github.com/dbabi/agent-gateway/milestone/2)). But that milestone's last gate clause is partial. Clients with no key can still hold every model API connection slot, 30 s at a time, and two sessions at 32 tunnels each can fill the proxy's 64 slots. Milestone 5 fixes both ([#116](https://github.com/dbabi/agent-gateway/issues/116), [#117](https://github.com/dbabi/agent-gateway/issues/117)), with its other open issues: [#118](https://github.com/dbabi/agent-gateway/issues/118) to [#120](https://github.com/dbabi/agent-gateway/issues/120) and [#148](https://github.com/dbabi/agent-gateway/issues/148).
- There is no release. You build it from source. The release workflow, which builds signed binaries and a container image, comes in milestone 8, and is done when its dry run passes ([#22](https://github.com/dbabi/agent-gateway/issues/22)). The owner signs and publishes v1.0.0 in milestone 9 ([#142](https://github.com/dbabi/agent-gateway/issues/142)). PLAN.md puts v1.0.0 about 10 weeks after 2026-12-01.
- No one outside the project has reviewed the code yet ([#141](https://github.com/dbabi/agent-gateway/issues/141), milestone 9).
- The name is not decided: agentgateway.dev is a near match ([#27](https://github.com/dbabi/agent-gateway/issues/27), milestone 8).
- The policies live in the config file: a default one, and [named ones](Configuration.md#policies) that a session may name, so one agent can use web search while another cannot ([#16](https://github.com/dbabi/agent-gateway/issues/16)). A `SIGHUP` reloads the file's sessions, the policy each names, the default policy, the proxy allowlist and most caps, with no live stream or tunnel cut; a change to any other field still needs a restart, such as a listener, an upstream, the audit log, `policies`, `max_conns` or `deny_prefixes` ([#17](https://github.com/dbabi/agent-gateway/issues/17)). On Linux, the [admin socket](Configuration.md#the-admin-socket) adds and revokes sessions while the gateway runs, each with an optional TTL ([#15](https://github.com/dbabi/agent-gateway/issues/15)) and policy ([#16](https://github.com/dbabi/agent-gateway/issues/16)).
- Prometheus metrics are built: [`metrics_listen`](Configuration.md#metrics-metrics_listen) serves them on a Unix socket or a loopback port ([#18](https://github.com/dbabi/agent-gateway/issues/18)). The [threat model](../THREAT-MODEL.md) says what the gateway protects, from whom, and what it does not stop ([#23](https://github.com/dbabi/agent-gateway/issues/23)).

It has run on macOS with both CLIs on loopback, and in an Ubuntu 24.04 VM with Docker. In CI, on each push to `main`, the unit tests run on Linux amd64 and arm64, and the e2e run and the Docker quickstart on `ubuntu-26.04`, amd64 only. CI's outputs stay artifacts until [#111](https://github.com/dbabi/agent-gateway/issues/111) copies them under `results/`. [Testing](Testing.md) has each run. [Roadmap](Roadmap.md) sums up the nine milestones, and [PLAN.md](../design/PLAN.md) is the plan of record. [ARCHITECTURE.md, section 1.3](../design/ARCHITECTURE.md#13-what-a-stranger-needs-before-v1), lists what a stranger needs before v1.

### Why not LiteLLM, Smokescreen, tokenizer or sandbox-runtime?

Each solves a different problem. The README's [prior art](../../README.md#prior-art-and-how-this-differs) section compares them in full. [ARCHITECTURE.md, section 1.2](../design/ARCHITECTURE.md#12-what-they-use-today-instead), adds three more options: a key in the sandbox's environment, cloud IAM, and Squid.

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
- To make the gateway the agent's only way out, give the agent no network, as the [Docker quickstart](../../README.md#next-to-docker-an-agent-with-no-network) does.

## Keys and TLS

### Where do the real keys live?

With the gateway: in its environment, or in a file it reads at start. The config file only names where.

| Place | What it holds |
|---|---|
| The config file | No key. Each entry in `upstreams` names `key_env` or `key_file`, exactly one. A `key` field is refused as unknown. |
| `key_env` | The name of an environment variable of the `serve` process, such as `ANTHROPIC_API_KEY`. |
| `key_file` | The path of a file that holds the key, such as `/run/secrets/openai`. The gateway does not check the file's mode yet: in milestone 5, [#120](https://github.com/dbabi/agent-gateway/issues/120) refuses a `key_file` or config that another uid can write. |
| A request to the vendor | The real key, in the auth header only: `x-api-key` for Anthropic, `Authorization: Bearer` for OpenAI. |
| The agent | Its session key only. |
| The audit log | No real key. A line that would hold one is written as an `audit_redacted` line instead. |

The gateway reads each real key at start, and again at each `SIGHUP` ([#17](https://github.com/dbabi/agent-gateway/issues/17)). A changed key refuses the whole reload, and the old config stays, so to change a key, restart `serve`. A session key equal to a real key is refused: `a real upstream key used as a session value`. An upstream with no key set starts with a warning, and its requests get 502 `upstream_key`.

Keep the agent away from the gateway's environment and key files. The Docker quickstart runs the gateway and the agent in separate containers, as different users (uid 10001 and uid 10002). Only the gateway's container gets the real keys.

A reply that holds the real key is refused, or its stream is cut. The check covers the key raw, base64, percent-encoded, hex, JSON-escaped (also with the escape split across two deltas of the joined text, `partial_json` or Chat `arguments`), and split across stream events, and in every other form the canary scan reads, such as base64 with line breaks or hex with spaces. A stream that splits one of those other forms across events may pass the part before the cut. This form still gets through:

- split across delta events by a broken or hostile upstream that puts text the SDK keeps apart between the parts: another content block's or choice's delta, a `refusal` between `content` deltas, a `thinking` inside a text delta, or an event the SDK skips. The gateway joins all of it in the order it comes, while an SDK keeps each block's and field's text apart. A value split across two Chat tool-call names, the second beside arguments, gets through the same way. This is a v1 limit by design ([threat model](../THREAT-MODEL.md#by-design)). [ARCHITECTURE.md, section 12](../design/ARCHITECTURE.md#12-security-model), gives its v2 path: one view per content block, choice and field.

### What if an agent leaks its session key?

The session key is a placeholder: no vendor accepts it. It works only on the gateway's own listeners. It is also the session's first canary, so the gateway refuses to let it reach a vendor.

| Where the key goes | What happens |
|---|---|
| A model request's body, or a header the gateway forwards | Refused with 403 `canary` in a request of the key's own session: nothing reaches the vendor. A scan looks only for the key and decoys of the request's own session, so another session's agent that holds the key can send it as text, with no refusal and no alert. On a shared listener, it can also use the key to authenticate. |
| A vendor's reply | Refused with 502 `canary_reply`, or the stream is cut. |
| A proxy tunnel to an allowlisted host | Not seen. Of a tunnel, the proxy reads only each TLS ClientHello and the server's answer to it, never what the TLS session carries. |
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

A session in the config file has no revoke: it needs these steps. The old key stays taken, and forbidden in the audit log, in a tomb, as a revoked one does: for an hour, or less once there are more than 128 tombs. On Linux, a session added over the [admin socket](Configuration.md#the-admin-socket) is revoked there with `session.revoke`, and its key is refused at once ([#15](https://github.com/dbabi/agent-gateway/issues/15)). On its own sockets ([`session_dir`](Configuration.md#session-sockets-session_dir-and-relay_uids)), the revoke also closes its streams and tunnels. On the shared listeners, they run on, as after a reload. Then add a new session with a new key and new canaries: the tomb keeps the old ones taken too.

To see what was tried, search the files of the audit log. A canary refusal names the slot that matched (`key`, or `canaries[0]` and so on), never the value. The `alert` records include replies that held the real key or a canary.

```sh
grep -hE '"what":"canary|"type":"alert"|"of":"alerts"' audit.jsonl*
```

- One file may not hold every record. With `audit_max_bytes` and `audit_keep`, older records are in `<audit_log>.1` to `<audit_log>.<audit_keep>` ([#85](https://github.com/dbabi/agent-gateway/issues/85)), and logrotate may have moved others aside ([#19](https://github.com/dbabi/agent-gateway/issues/19)).
- On a session's own sockets, past their quota, canary refusals and alerts are only counted, in `suppressed` records with `"of":"alerts"` ([#97](https://github.com/dbabi/agent-gateway/issues/97)). Treat those as attempts too.
- `agent-gateway audit verify` names the first record that was edited, removed or cut ([#20](https://github.com/dbabi/agent-gateway/issues/20)).

You can plant more canaries in the session's `canaries`, such as a fake `GITHUB_TOKEN` or a `.netrc` password. Each must be 24 to 512 URL-safe characters. Each is checked like the session key.

The canary scan is a detection aid, not a guarantee. It misses encodings it does not model, such as a cipher, compression or a reversed string. It finds a canary split across lines numbered as `cat -n` numbers them, or shown through `xxd` or `hexdump -C`. Other letters or digits between the pieces hide it, such as the file name that `grep -n` prints before each line of several files. A scan looks only for the values of the request's own session.

The [threat model](../THREAT-MODEL.md#known-limits) lists each known limit, with what to do, and [Security Model](Security-Model.md#known-limits) has them in full.

### Does it terminate TLS?

No. agent-gateway never acts as a TLS server for the agent, so there is no CA to install or trust.

| Path | Agent to agent-gateway | agent-gateway to the internet |
|---|---|---|
| Model APIs (`listen`) | Plain HTTP, over a Unix socket or loopback | The gateway's own HTTPS connection to the vendor. It checks the vendor's certificate. |
| CONNECT proxy (`proxy_listen`) | The tool's own TLS session, inside the tunnel | The same TLS session, end to end. The proxy reads only its ClientHello, to check the server name, and the server's first record after it, to see whether a second ClientHello comes. Then it relays the bytes. |

The model APIs need no TLS on the agent's side, because that traffic never leaves the machine. Plain HTTP is what lets the gateway check each request and add the real key. A vendor's `base_url` must use `https`. The gateway does not use an `HTTPS_PROXY` from its own environment. Go's `net/http` does both, but no test or run proves either yet: every test and run speaks plain HTTP to a stand-in on loopback ([threat model](../THREAT-MODEL.md#mitigations-that-no-test-proves)). The first TLS connection to a vendor will be the owner's run, [#21](https://github.com/dbabi/agent-gateway/issues/21).

The proxy cannot see inside the TLS session. It checks the host and port in the CONNECT request, then the server name (SNI) in the tunnel's first record, the TLS ClientHello, and in a second one if the server asks for a retry: it must be that host, or the tunnel is refused with `sni_mismatch` ([How It Works](How-It-Works.md#first-record-the-tls-server-name)). A CDN that picks the site by SNI then serves only that host. An HTTP `Host` header for another site, inside the TLS session (domain fronting), stays invisible to the proxy. Whether the CDN serves that site is up to the CDN.

## Messages you may see

This section covers two messages. [ARCHITECTURE.md](../design/ARCHITECTURE.md) lists every model API refusal by status and `what` (section 2.3), every proxy code ([section 2.4](../design/ARCHITECTURE.md#24-connect-proxy)), and each failure, what users see and how to recover ([section 13](../design/ARCHITECTURE.md#13-failure-modes)). A page for each refusal is planned in milestone 8 ([#132](https://github.com/dbabi/agent-gateway/issues/132)).

### Why does Claude Code get 400 for betas, then retry?

This is expected. On a request to `/anthropic/`, the gateway forwards only the `anthropic-beta` values on its list, in [internal/schema/schema.go](../../internal/schema/schema.go). None of them makes the vendor fetch anything or keep state that a later request names. Any other value gets a 400 in the vendor's own wording:

```
HTTP/1.1 400 Bad Request
Agent-Gateway-Denial: what=beta_header id=gw_2dd4bac443f08826

{"agent_gateway":{"id":"gw_2dd4bac443f08826","what":"beta_header"},"error":{"message":"agent-gateway beta_header: capability_rejected: beta_header:per-turn-control-2026-07-01","type":"invalid_request_error"},"type":"error"}
```

Claude Code reads that wording, drops the beta and sends the request again. Each 400 names one beta, so Claude Code retries once per beta. The 400 comes from the gateway, and nothing reaches the vendor. An unknown body field gets a 400 the same way, with the vendor's wording `Extra inputs are not permitted`.

Measured with Claude Code 2.1.333: it sent 4 betas that are not on the list, got 4 refusals, retried 4 times and finished its turn ([results/e2e-cli/20261201T060846Z/](../../results/e2e-cli/20261201T060846Z/)). In milestone 6, [#126](https://github.com/dbabi/agent-gateway/issues/126) admits each of the 4 with its fields, or refuses it with a written reason. The 4 were `advanced-tool-use-2025-11-20`, `mid-conversation-tool-changes-2026-07-01`, `per-turn-control-2026-07-01` and `thinking-token-count-2026-05-13`. The gateway logs each refusal as `DENY <id> status=400 what=beta_header ptr=`.

To forward one more beta, add it to the `extra_betas` of each policy whose sessions need it: `policy` for the sessions that name no policy, and each entry of [`policies`](Configuration.md#policies) that a session names. A named policy takes nothing from `policy` ([#16](https://github.com/dbabi/agent-gateway/issues/16)). If the policy allows `web_fetch`, `code_execution` or MCP, the gateway also forwards their betas. Other server tools bring none, so any beta they need goes in `extra_betas` too. A forwarded beta opens no body field, because the closed schema still checks the body. [Configuration](Configuration.md) has the policy fields.

The other vendor's beta header never goes: a request to `/openai/` drops `anthropic-beta`, and a request to `/anthropic/` drops `openai-beta`.

### Why is `localhost` refused as a listener?

A listener in `listen`, `proxy_listen` or `metrics_listen` must be `unix:` and an absolute path, such as `unix:/run/agent-gateway/gw.sock`. Or it must be a loopback IP address with a port, such as `127.0.0.1:18120` or `[::1]:18120`. A host name is refused, even `localhost`:

```
agent-gateway: config: listen: "localhost:18120": want unix:/path or a loopback address:port such as 127.0.0.1:18120
```

What a name resolves to depends on the machine's name lookup, such as `/etc/hosts`, not on the config. If `localhost` resolved to a LAN address, the gateway would listen on the LAN. A loopback IP address is loopback on every machine. The gateway checks the address when it loads the config, and again when it binds. `0.0.0.0`, LAN addresses and `agent-gateway forward -listen localhost:18120` are refused too. A refused `metrics_listen` gets the same error, under its own field name. `admin_listen` goes through the same check, and it must be a `unix:` path.

To fix it, write `127.0.0.1:18120`. Use the IP address in the agent's base URL too, as every example does.
