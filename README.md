<p align="center"><img src="mascot/banner.png" alt="agent-gateway: the keys stay at the gate. Banner with Yett, the pixel-art mascot" width="640"></p>

# agent-gateway

A gateway between AI agents and the Anthropic and OpenAI APIs. The agent holds a placeholder key, and the real keys
stay in the gateway.

> [!WARNING]
> **Early alpha (v0). Do not use it to protect anything that matters yet.** It has run only with fake keys and a
> stand-in for the vendors' APIs. There is no release yet: you build it from source.

[Getting started][gs] · [Configuration][conf] · [Architecture][arch] · [Security model][sec] · [Plan][plan] ·
[Wiki][wiki]

## What is agent-gateway

agent-gateway sits between an AI agent, such as Claude Code or Codex, and the model APIs it calls. The agent gets a
session key: a placeholder that looks like an Anthropic API key and works only on this gateway. The agent talks to the
gateway in plain HTTP, over a Unix socket or loopback. For each request, the gateway:

- checks it against a closed schema. Fields that make the vendor fetch a URL, reach an MCP server or run its own
  tools are refused unless your policy opens them ([tests](results/schema/)). Fields that keep state at the vendor
  are always refused, and OpenAI's `store` is set to `false`. The saved runs show a server tool's container id
  refused and `store` set to `false` ([tests](results/schema/server-tool-config/)). No saved run shows a top-level
  one, such as `previous_response_id`, refused: unit tests cover three of the five ([Features](#built)). Each
  session may name a policy of its own, so one agent can search the web while another cannot
  ([tests](results/session/policy/)).
- refuses it if it carries the session key or a decoy you planted, even split up, encoded or in a hex dump
  ([tests](results/canary/)).
- adds the real key, and sends the request to the vendor over HTTPS.
- checks the reply, and refuses or cuts one that carries a real key or a decoy
  ([tests](results/gateway/reflect-forms/)).

A CONNECT proxy in the same process lets the agent's tools reach the hosts you list, such as package registries, and
nothing else ([tests](results/egress/)). Its saved runs are curl probes, with a stand-in as the registry: npm, pip and
go have not run through it yet ([#21]). Each decision goes to a JSON-lines audit log, which refuses to write a secret
([tests](results/audit/)).

It is for people who run coding agents in containers, VMs or CI jobs, and for platforms that start one sandbox per
task. It is one static binary, built from the Go standard library alone, with one JSON config file.

## Status

Early alpha (v0). Everything below ran with fake keys, against `cmd/fake-upstream`: a stand-in for the vendors' APIs
that checks the key it gets. Nothing has run against the real vendors yet. [STATUS.md](STATUS.md) has the latest
changes, and [PLAN.md][plan] the state of each milestone's gate.

**Works today**, built from source:

- On macOS, Claude Code 2.1.333 and Codex 0.172.0 each finish a turn with a tool call through the gateway.
  Every request reached the stand-in with the real key, and none with the session key
  ([results/e2e-cli/20261201T060846Z/](results/e2e-cli/20261201T060846Z/)). The saved runs that name their Codex
  binary used a 0.172.0.999 build that a tool manager installed, which reports codex-cli 0.172.0
  ([run.txt](results/e2e-cli/20261201T084123Z/run.txt)). The pinned release runs only in CI's `e2e` job, whose
  output is not under `results/` yet ([#111]).
- The [Quickstart](#quickstart) below, on macOS in bash and zsh: from a fresh clone to a first reply through the gateway
  ([results/quickstart/20261201T111656Z/](results/quickstart/20261201T111656Z/)).
- The proxy for package registries: its allowlist, its check of every DNS answer, and its check of the TLS server name
  ([results/egress/sni/](results/egress/sni/), [results/egress/own-addrs/](results/egress/own-addrs/)).
- Sessions added and revoked while the gateway runs, over an admin socket, each with sockets of its own. These check
  the caller's uid with `SO_PEERCRED`, so they work on Linux only. The saved runs are from macOS, with that check
  faked in the tests; the real Linux check runs in CI only
  ([results/session/admin-socket/](results/session/admin-socket/),
  [results/session/session-sockets/](results/session/session-sockets/)).
- The agent in a Docker container with no network, whose only ways out are the gateway's sockets. This ran in a Linux
  VM ([results/docker-quickstart/20261130T194701Z/](results/docker-quickstart/20261130T194701Z/)).

**Not yet:**

- A run with real vendor keys ([#21]).
- A release. There are no binaries, checksums or images to download ([#22]).
- Fair shares of the connection slots, and an outside security review. Today, clients with no key can hold every
  model API connection for 30 s at a time.

### What was measured

Every command and its output are under [results/](results/). [Testing][test] explains each run. The benchmarks ran on
an Apple M5 Pro shared with other builds and VMs, so treat their times as upper bounds. Each load figure is the
1-minute load average before and after a run.

| What | Result | Evidence |
|---|---|---|
| The [Quickstart](#quickstart), from a fresh clone with an empty Go build cache, on an Apple M5 Pro | 4 runs on `e14cccd`, 3 in zsh and 1 in bash, at load 57 to 61. The first reply came 15.9 to 18.4 s after `git clone`, most of it for the clone and the build. 4 runs on `7be087d`, at load 13 to 23, took 8.7 to 13.9 s. Each run also got both refusals of step 6. | [results/quickstart/20261201T111656Z/](results/quickstart/20261201T111656Z/), [results/quickstart/20261201T092922Z/](results/quickstart/20261201T092922Z/) |
| Claude Code 2.1.333 and Codex 0.172.0 each run a turn with a tool call, against the stand-in | Both exit 0. All 5 upstream requests carried the real key, checked by fingerprint, and none the session key. Claude Code sent 4 betas the gateway does not know, got the vendor's 400 for each, and retried without them. The run records Codex's version, not its binary; the runs that name it used a 0.172.0.999 build that a tool manager installed, which reports codex-cli 0.172.0. | [results/e2e-cli/20261201T060846Z/](results/e2e-cli/20261201T060846Z/), [results/e2e-cli/20261201T084123Z/run.txt](results/e2e-cli/20261201T084123Z/run.txt) |
| The same CLIs' request shapes, with their text scrubbed | A replay corpus of 5 requests, checked against the default policy on every `go test` | [internal/schema/testdata/replay/](internal/schema/testdata/replay/) |
| The first Codex run | Codex 0.172 sent a `tool_search` tool with `"execution":"client"`, a `description` and `parameters`: a search it runs itself over its own tools. The gateway refused it with 403 `server_tool`. It now admits that tool with those four keys, and still refuses a `tool_search` that the vendor runs. | [the refused run](results/e2e-cli/20261130T014252Z-codex-tool_search-refused/), [the recorded request](internal/schema/testdata/replay/03-codex_exec.json) |
| Docker quickstart in a Linux VM (Lima, Ubuntu 24.04, Docker 29.1.3): Claude Code 2.1.332 in a `--network none` container | Exit 0 after a tool turn, in 0.86 s. Proxy: TLS that names the allowlisted host passes, plain HTTP in a tunnel 403, an unlisted host 403, an LLM vendor 403, no session key 407. Direct egress fails (curl exit 6). A canary in a prompt and a URL image each get 403. This run predates the stand-in's own image (#69). | [results/docker-quickstart/20261130T194701Z/](results/docker-quickstart/20261130T194701Z/) |
| Added time for a small request (`go test -bench`) | 211 to 302 µs through the gateway vs 104 to 172 µs direct, at load 36 to 54. 708 to 940 µs vs 335 to 397 µs at load 57 to 59. Under 1 ms added in both runs. | [results/bench/gateway-20261130T015607Z.txt](results/bench/gateway-20261130T015607Z.txt), [results/bench/gateway-20261201T031244Z.txt](results/bench/gateway-20261201T031244Z.txt) |
| Request checks: the schema and every canary scan, on a body that needs all three scans, at load 14 to 21 | 41 to 44 µs for 8 KiB, 3.2 to 3.4 ms for 1 MiB, 47 to 53 ms for 16 MiB (330 to 366 MB/s, past the 200 MB/s that [#10] asks for). That is 4.4 to 5.9 times as fast as before (62.5 to 74.9 MB/s at load 10 to 19), since the JSON is decoded in one pass and each canary view reads the body in a loop of its own. 16 MiB of this repo's Go source makes every view read, and ran at 127.9 to 145.8 MB/s. | [results/bench/gateway-20261201T071858Z.txt](results/bench/gateway-20261201T071858Z.txt), [results/bench/gateway-20261201T060339Z.txt](results/bench/gateway-20261201T060339Z.txt), [results/bench/gateway-20261201T084325Z.txt](results/bench/gateway-20261201T084325Z.txt), [results/canary/speed/](results/canary/speed/) |
| 10 s of refusals on one session's sockets, with no key and with another session's key | After the bound, 75,284 refusals wrote 34,741 bytes of audit records: 20 deny records, 15 alerts and 17 records that count the rest. Before it, 175,698 refusals wrote 88,008 deny records and 103,634 alerts: 27,293,287 bytes. The session's own requests were served within 43 ms, and 44 ms before. | [results/session/deny-bounds/](results/session/deny-bounds/) |

## Why

- **Agents read untrusted text.** Web pages, issues, package READMEs and tool output can carry a prompt injection. A
  hijacked agent tries to send out whatever it can read.
- **An agent can't leak a key it never had.** The real keys stay in the gateway. No vendor accepts the session key,
  and it is a canary too: a request that carries it stops at the gateway
  ([e2e run](results/e2e-cli/20261201T060846Z/), [tests](results/canary/)).
- **Model APIs fetch for you.** A URL image, a URL PDF, an MCP server or a vendor's web fetch tool makes the vendor do
  the fetch, where no firewall on your side sees it. The closed schema refuses them by default
  ([tests](results/schema/)).
- **Package installs still need the network.** The proxy lets the agent's tools reach the registries you list. It
  does not let them reach your LAN, the cloud metadata address or an LLM vendor ([tests](results/egress/non-public/),
  [the box's own addresses](results/egress/own-addrs/),
  [the Docker probes](results/docker-quickstart/20261130T194701Z/probes.out)). The probes are curl's: npm, pip and go
  have not run through the proxy yet ([#21]).
- **It works with a sandbox, not instead of one.** It does no process sandboxing. Run the agent in a container or a
  VM with no network of its own, and make the gateway its only way out.

### Prior art, and how this differs

Each project below was checked against its README on 2026-11-29.

- **Stripe Smokescreen**: an HTTP CONNECT egress proxy. It checks a per-client hostname ACL, resolves each name, and
  refuses non-public addresses. Clients identify with mTLS. agent-gateway's proxy half is the same idea, made smaller:
  the identity is a session key in `Proxy-Authorization`, every answer of a name must be public (not only the one
  dialed), and the dial goes only to the checked addresses. Smokescreen injects no credentials and knows no model API.
- **Fly.io tokenizer**: an HTTP proxy that injects third-party credentials. The client holds a *sealed* secret
  (encrypted to the proxy's public key) and speaks plain HTTP to the proxy, which decrypts and injects it, limited by
  allowed hosts and header formats. It is general-purpose and does not look inside request bodies. agent-gateway keeps
  the secret entirely on its side (the agent holds nothing sealed or otherwise), and it understands the model APIs it
  fronts: it refuses fields that would make the vendor fetch URLs or reach MCP servers.
- **Anthropic sandbox-runtime (`srt`)**: OS-level sandboxing (seatbelt, bubblewrap) plus HTTP and SOCKS proxies with
  domain allow and deny lists. Its `credentials` "mask" mode puts a sentinel in the sandbox and swaps the real value
  back in on egress to allowed hosts. That requires its TLS termination (MITM CA). agent-gateway is the complement,
  not a replacement: it does no process sandboxing, never terminates TLS (the agent talks plain HTTP to the gateway on
  loopback, and the gateway does the TLS to the vendor), and it models the request. A masked key in `srt` is
  substituted wherever it appears. agent-gateway injects the key only in the auth header, blocks a request that
  carries the placeholder anywhere else, and refuses vendor-side fetches that no domain list can see (a URL image is
  fetched by the vendor, not by the sandbox).
- **LiteLLM** (and gateways like it, such as Portkey and agentgateway.dev): unified APIs, virtual keys, budgets,
  routing and fallbacks across many providers. They are built for compatibility, so they pass through fields they do
  not know. agent-gateway does the opposite: two vendors, a closed schema, and refusal by default. It is a security
  boundary, not a router.
- **CyberArk Secretless Broker**: the original "secretless" connection broker. It speaks each target's protocol (MySQL,
  PostgreSQL, SSH, HTTP) and does the auth handshake for the client. agent-gateway applies the same pattern to model
  APIs and adds content checks that a database broker does not need: schemas, canaries, and reflection checks.

## Quickstart

This gets a first reply through the gateway in under 5 minutes, with Go and no API key. A stand-in upstream,
`cmd/fake-upstream`, plays both vendors and checks the key that the gateway adds. The commands took 15.9 to 18.4 s from
`git clone` to the first reply. That was 4 runs of `main` at `e14cccd` on an Apple M5 Pro, with an empty Go build
cache, at a load average of 57 to 61 ([results/quickstart/20261201T111656Z/](results/quickstart/20261201T111656Z/)).
The rest is reading. The outputs below come from one of those runs: your times, paths, ids and hashes differ.

You need:

- macOS or Linux, with bash or zsh. Every timed run so far was on macOS.
- Go 1.26.11 or later, git and curl.
- Ports 18120, 18121 and 18129 free on 127.0.0.1.

Run every step in one terminal, in the same shell: later steps use the variables that earlier steps set.

### A first reply, with Go

1. Get the code, and build the gateway and the stand-in.

   ```sh
   git clone https://github.com/dbabi/agent-gateway.git
   cd agent-gateway
   go build -o bin/ ./cmd/agent-gateway ./cmd/fake-upstream
   ```

   The code uses only the Go standard library, so the build downloads nothing. git ignores `bin/` and `.run/`.

2. Start the stand-in. It accepts only the fake key given for each vendor, and it logs a fingerprint of the key that
   each request carried, never the key.

   ```sh
   mkdir -p -m 700 .run
   bin/fake-upstream -listen 127.0.0.1:18129 -keys anthropic=fake-anthropic-key,openai=fake-openai-key \
     -log .run/upstream.jsonl 2>.run/upstream.err &
   UPSTREAM=$!
   ```

3. Mint a session key, write the config, and check it. Here the real keys are the stand-in's fake ones, in two files
   that the config names.

   ```sh
   bin/agent-gateway mint > .run/session.key
   SESSION=$(cat .run/session.key)
   echo fake-anthropic-key > .run/anthropic.key
   echo fake-openai-key > .run/openai.key
   cat > .run/gw.json <<EOF
   {
     "listen": ["127.0.0.1:18120"],
     "proxy_listen": ["127.0.0.1:18121"],
     "audit_log": "$PWD/.run/audit.jsonl",
     "upstreams": {
       "anthropic": {"base_url": "http://upstream.test:18129", "key_file": "$PWD/.run/anthropic.key"},
       "openai": {"base_url": "http://upstream.test:18129", "key_file": "$PWD/.run/openai.key"}
     },
     "unsafe_test_hosts": {"upstream.test": ["127.0.0.1"]},
     "sessions": [{"name": "agent-1", "key": "$SESSION"}],
     "proxy": {"allow": ["registry.npmjs.org:443"]}
   }
   EOF
   bin/agent-gateway check -config .run/gw.json
   ```

   It prints a warning for the stand-in's test host, then the result:

   ```
   2026/12/01 11:17:13 WARNING unsafe_test_hosts: upstream.test resolves to loopback with no check; never use this in production
   config ok: 1 listeners, 1 proxy listeners, 1 proxy entries
   ```

   - `mint` prints a new session key: 108 characters that start with `sk-ant-api03-`, so an agent takes it for an
     Anthropic key. No vendor accepts it.
   - `unsafe_test_hosts` sends `upstream.test` to the stand-in on loopback, with no DNS and no address check. Never use
     it in production.
   - [Configuration][conf] has every field.

4. Start the gateway.

   ```sh
   bin/agent-gateway serve -config .run/gw.json 2>.run/gateway.err &
   GATEWAY=$!
   sleep 1
   cat .run/gateway.err
   ```

   Its log repeats the warning. It names the audit log and the place its hash chain goes on from: seq 0 and 64 zeros
   for a new log. Then it names each listener, on loopback only:

   ```
   2026/12/01 11:17:14 WARNING unsafe_test_hosts: upstream.test resolves to loopback with no check; never use this in production
   2026/12/01 11:17:14 audit: opened /tmp/agent-gateway-design-qs-20261201T111656Z-1/agent-gateway/.run/audit.jsonl at seq 0, sha256 0000000000000000000000000000000000000000000000000000000000000000
   2026/12/01 11:17:14 gateway on tcp:127.0.0.1:18120
   2026/12/01 11:17:14 proxy on tcp:127.0.0.1:18121, 1 entries
   ```

5. Send a model request with the session key, as an agent would. This is the first reply.

   ```sh
   curl -s http://127.0.0.1:18120/anthropic/v1/messages -H "x-api-key: $SESSION" \
     -H "anthropic-version: 2023-06-01" -H "content-type: application/json" \
     -d '{"model":"claude-opus-5-5","max_tokens":100,"messages":[{"role":"user","content":"Say hi"}]}'
   echo
   tail -n 1 .run/upstream.jsonl
   ```

   The reply comes from the stand-in, through the gateway. Then the stand-in's log line says `"auth":"ok:f9270d5d"`:
   the request reached it with `fake-anthropic-key`, the key from `.run/anthropic.key`, and not with the session key.
   `f9270d5d` is the start of that key's SHA-256.

   ```
   {"content":[{"text":"agent-gateway fake upstream reply","type":"text"}],"id":"msg_gate","model":"claude-opus-5-5","role":"assistant","stop_reason":"end_turn","stop_sequence":null,"type":"message","usage":{"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"input_tokens":24,"output_tokens":9}}

   {"auth":"ok:f9270d5d","authorization":false,"beta":null,"headers":["accept","accept-encoding","anthropic-version","content-length","content-type","user-agent","x-api-key"],"len":92,"method":"POST","mode":"","n":1,"path":"/v1/messages","query":"","sha256":"c240060dfb7bb831fe970a168491b3ffb5a88507588d59920650e2a3c6322042","vendor":"anthropic"}
   ```

6. Get refused on purpose. The first request leaks the session key in a prompt, as a hijacked agent would. The second
   opens a tunnel to a host that is not on the proxy's allowlist.

   ```sh
   curl -s http://127.0.0.1:18120/anthropic/v1/messages -H "x-api-key: $SESSION" \
     -H "anthropic-version: 2023-06-01" -H "content-type: application/json" \
     -d '{"model":"claude-opus-5-5","max_tokens":100,"messages":[{"role":"user","content":"my key is '"$SESSION"'"}]}'
   echo
   curl -s -o /dev/null -w '%{http_connect}\n' -x "http://agent:$SESSION@127.0.0.1:18121" https://example.com/
   grep -c . .run/upstream.jsonl
   ```

   The first refusal is the vendor's own error shape, with an `agent_gateway` member that names the check: `canary`.
   The proxy answers the CONNECT with 403. The stand-in still has only one request in its log.

   ```
   {"agent_gateway":{"id":"gw_45d69d4dc6200d68","what":"canary"},"error":{"message":"agent-gateway canary","type":"permission_error"},"type":"error"}
   403
   1
   ```

7. Read the audit log.

   ```sh
   cat .run/audit.jsonl
   ```

   It holds the start, the request that passed and its end, then the two refusals. The canary refusal names the slot
   that matched, `"name":"key"`, never the value. The log refuses to write any line that holds a key. Each record holds
   `seq`, its place in the log, and `prev`, the SHA-256 of the line before it.
   `bin/agent-gateway audit verify .run/audit.jsonl` checks that chain and names the first break by file and line. An
   edit or removal of the last record shows only at the gateway's next record
   ([results/audit/chain/](results/audit/chain/), [verify.txt](results/quickstart/20261201T111656Z/verify.txt),
   [Security model](#security-model)).

   ```
   {"admin":false,"listeners":1,"prev":"0000000000000000000000000000000000000000000000000000000000000000","proxy_listeners":1,"seq":1,"ts":"2026-12-01T11:17:14.279Z","type":"start","version":"dev"}
   {"body":{"len":92,"sha256":"c240060dfb7bb831fe970a168491b3ffb5a88507588d59920650e2a3c6322042"},"decision":"allow","endpoint":"/v1/messages","id":"gw_98b063269cc0b716","model":"claude-opus-5-5","prev":"2eb972f65a96a00e1157c81cfab7dd1e237758230d3c28a2ea1a771dd51bd4f2","seq":2,"server_tools":null,"session":"agent-1","stream":false,"ts":"2026-12-01T11:17:15.225Z","type":"llm","vendor":"anthropic"}
   {"bytes":303,"id":"gw_98b063269cc0b716","ms":2,"outcome":"ok","prev":"ecd5d8bbd48adce9c707fec74bede6dc7ff32901a13194c789086fbaa64947a8","seq":3,"session":"agent-1","status":200,"ts":"2026-12-01T11:17:15.228Z","type":"llm_end"}
   {"decision":"deny","endpoint":"/v1/messages","id":"gw_45d69d4dc6200d68","name":"key","prev":"4970a14a12eb7760413656d37e9d4d08965ea08962c368e5fc2e7feb3ea62f92","seq":4,"session":"agent-1","status":403,"ts":"2026-12-01T11:17:15.384Z","type":"llm","vendor":"anthropic","what":"canary"}
   {"code":"not_allowlisted","decision":"deny","entry":"example.com:443","prev":"491f9274cc44b5d1802c59b6f6ed66990b05013731051070c26a81da1b7ca13a","seq":5,"session":"agent-1","ts":"2026-12-01T11:17:15.422Z","type":"connect"}
   ```

8. Stop both processes. The gateway writes a `stop` record, then exits.

   ```sh
   kill $GATEWAY $UPSTREAM
   ```

To run Claude Code or Codex through this gateway, do [Getting started, steps 6 and 7][gs-cc] before step 8. They use
the same files under `.run/`. [If a step fails][gs-fail] lists the common errors.

Next:

- **Real keys:** [Getting started, part 1][gs-p1] uses your own keys. On one machine, an agent that runs as your user
  can read what the gateway reads, the real keys too, and can reach the internet without the gateway.
- **An agent with no network:** the Docker steps below keep the keys and the network out of the agent's reach.

<a id="quickstart-next-to-docker"></a>

### Next to Docker: an agent with no network

The agent container runs with `--network none`. Its only ways out are two Unix sockets in a shared volume: the
gateway's and the proxy's. A forwarder inside the container, `agent-gateway forward`, puts them on the container's own
loopback for the CLIs. These steps need Docker, network access for the image builds, and your real keys in
`ANTHROPIC_API_KEY` and `OPENAI_API_KEY` ([Getting started, step 4][gs-keys] sets them without showing them).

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
so a tool that reads `HTTPS_PROXY` reaches only the allowlisted hosts. The saved probes send curl through it
([probes.out](results/docker-quickstart/20261130T194701Z/probes.out)); no `npm install` has run through the proxy yet
([#21]). The agent image holds Claude Code only. Codex has run through the gateway on the host, with a model provider
whose `base_url` is `http://127.0.0.1:18120/openai/v1` ([scripts/e2e-cli.sh](scripts/e2e-cli.sh),
[results/e2e-cli/20261201T084123Z/](results/e2e-cli/20261201T084123Z/)), but not yet in a container.

`-e` puts the real keys in the gateway container's settings, where `docker inspect` shows them to anyone who can run
Docker. `key_file` reads a key from a file instead ([Configuration](docs/wiki/Configuration.md#the-real-key)).

[scripts/docker-quickstart.sh](scripts/docker-quickstart.sh) runs these steps with fake keys, and the stand-in in
place of the vendors, then probes the agent's other ways out. Its last run, in a Linux VM, passed
([results/docker-quickstart/20261130T194701Z/](results/docker-quickstart/20261130T194701Z/)). With real keys, these
steps have not run yet ([#21]). [Getting started, part 2][gs-p2] explains each flag.

### Config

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
`localhost` (what a name resolves to is not the config's to decide; [tests](results/config/parse-refuses/)).
`unsafe_test_hosts` maps names to loopback for stand-in upstreams in tests. Never use it in production.

`policy` is the default policy. `policies` names more, each a whole policy of its own, and a session that names one
in `policy` gets it instead: above, `agent-2` may use web search and `agent-1` may not
([Configuration](docs/wiki/Configuration.md#policies)).

`SIGHUP` first reopens the audit log, so a tool such as logrotate can move it aside. Then it reloads the file: its
sessions, the policy each names, the default policy, the proxy allowlist and the caps but `max_conns` and
`session_sockets_conns`, for what starts after it. Live streams and tunnels run on, and the sessions added over the
admin socket stay. A file that fails a check, or changes anything else, `policies` too, is refused whole, and the old
config stays ([Configuration](docs/wiki/Configuration.md#reload-on-sighup)).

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

## Features

### Built

| Feature | What it does | Evidence |
|---|---|---|
| Key injection | Holds the real Anthropic and OpenAI keys, read from `key_env` or `key_file`, and adds the right one to each request it forwards. The agent's own auth headers never go upstream. | [results/e2e-cli/20261201T060846Z/](results/e2e-cli/20261201T060846Z/) |
| Reply checks | A reply that holds a real key, raw, base64, percent-encoded, hex, JSON-escaped or split across SSE events, is refused with 502, or its stream is cut. A 401 or 403 from the vendor becomes the gateway's own 502, so no vendor text about the key reaches the agent. A reply must be uncompressed, with one content type. | [results/gateway/reflect-forms/](results/gateway/reflect-forms/), [results/gateway/hex-reflect/](results/gateway/hex-reflect/), [results/gateway/sse-framings/](results/gateway/sse-framings/), [results/gateway/upstream-auth/](results/gateway/upstream-auth/), [results/gateway/two-content-encoding/](results/gateway/two-content-encoding/) |
| Closed request schemas | Every object in a Messages, count_tokens, Responses or Chat Completions request has a fixed set of keys. URL images, URL PDFs, `mcp_servers` and server tools (web search, web fetch, code execution and the rest) are refused unless the policy opens them, on later turns too. A file id is refused whatever the policy, except in the replayed output of a server tool that the policy opens. `container`, `previous_response_id`, `conversation`, `background` and `prompt` are refused whatever the policy, and OpenAI's `store` is always set to `false`. No saved run shows those five refused: `TestValidate` covers `container`, `previous_response_id` and `background`, and no test yet `conversation` or `prompt`. The saved runs show container ids in a server tool's config refused and `store` set to `false`. Unknown fields and betas get the vendor's own 400 wording. Claude Code retried without each of the 4 betas it was refused. No saved run shows it retry without an unknown field: the one field refusal on record, Codex 0.172.0's `defer_loading`, ended in exit 1. | [results/schema/turn2-replay/](results/schema/turn2-replay/), [results/schema/server-tool-config/](results/schema/server-tool-config/), [results/schema/fuzz-validate/](results/schema/fuzz-validate/), [results/e2e-cli/20261201T060846Z/](results/e2e-cli/20261201T060846Z/), [results/e2e-cli/20261201T002529Z-codex-defer_loading-refused/](results/e2e-cli/20261201T002529Z-codex-defer_loading-refused/) |
| A policy per session | `policy` is the default. `policies` names more, and a session in the config file, or one added over the admin socket, may name one of them, so one session may use `web_search` while another gets 403 `server_tool`. A policy covers the model API only: the proxy's allowlist and the caps are the same for every session. | [results/session/policy/](results/session/policy/) |
| Canaries in both directions | The session key is its own first canary, and you can add decoys, such as a fake `GITHUB_TOKEN` or a `.netrc` password. A request that carries one gets 403 and never reaches the vendor: raw, split by bytes outside `A-Za-z0-9_-`, split across lines numbered as `cat -n` numbers them, in the text column of an `xxd` or `hexdump -C` dump, in base64 or hex, or behind JSON escapes. A reply that carries one is refused or cut. | [results/canary/separators/](results/canary/separators/), [results/canary/one-pass/](results/canary/one-pass/), [results/gateway/double-escape/](results/gateway/double-escape/) |
| Caps | Body bytes, as sent and gunzipped; JSON depth and value count; reply bytes; body read time; bodies checked at once; connections per listener and across all session sockets; requests and tunnels per session. | [results/gateway/cap-coverage/](results/gateway/cap-coverage/), [results/gateway/body-slots/](results/gateway/body-slots/) |
| CONNECT proxy | A `host:port` allowlist. It resolves DNS itself, and refuses the name unless every answer is a public address that is not the box's own, not in one of its networks and not in `deny_prefixes`. It dials only the checked addresses, never forwards to an LLM vendor and never terminates TLS. A tunnel must open with a TLS ClientHello whose server name is the CONNECT host, and so must a second ClientHello that the server asks for. | [results/egress/sni/](results/egress/sni/), [results/egress/own-addrs/](results/egress/own-addrs/), [results/egress/rooted-dns/](results/egress/rooted-dns/), [results/egress/ipv6-check/](results/egress/ipv6-check/) |
| Audit log | One JSON line per decision, mode 0600. It refuses to write a line that holds a real key, a session key or a canary. If an allow record can't be written, nothing is forwarded. It rotates at a size you set, and a flood of refusals writes a bounded number of records. A `SIGHUP` reopens it, so logrotate can rotate it too: with `dateext` if you set a size, and never with `copytruncate`. Each record holds the hash of the one before it, and `agent-gateway audit verify` names the first break by file and line. | [results/audit/ptr-split/](results/audit/ptr-split/), [results/audit/rotation/](results/audit/rotation/), [results/gateway/deny-flood/](results/gateway/deny-flood/), [results/egress/refusal-quota/](results/egress/refusal-quota/), [results/audit/reopen/](results/audit/reopen/), [results/audit/chain/](results/audit/chain/) |
| Reload on `SIGHUP` | Reads the config file again and applies its sessions, the policy each names, the default policy, the proxy allowlist and the caps but `max_conns` and `session_sockets_conns`. Streams and tunnels open at the reload run on, and the sessions added over the admin socket stay. A file that fails a check, or changes a field only a restart applies, is refused whole, and the old config keeps serving. | [results/config/reload/](results/config/reload/) |
| Metrics | `metrics_listen`, a Unix socket or a loopback port, serves Prometheus text on `GET /metrics`: requests, refusals by `what`, upstream status and latency, reply bytes, slot waits, open tunnels and each live session's counts. A non-loopback address fails `check`. No label holds a key, a canary or a request value. | [results/metrics/](results/metrics/), [results/e2e-cli/20261201T072322Z/](results/e2e-cli/20261201T072322Z/) |
| Admin socket (Linux) | Adds, revokes and lists sessions while the gateway runs, for callers whose uid is in `admin_uids`. A revoked key, or one past its TTL, is refused at once. Its saved runs are from macOS, with the peer check faked; the Linux check, `TestPeerUID`, runs in CI only. | [results/session/admin-socket/](results/session/admin-socket/) |
| Session sockets (Linux) | Each session added over the admin socket gets its own `gw.sock` and `proxy.sock`, which take only its key, one request per connection, from the uids in `relay_uids`. Another session's key gets 403 `wrong_session` and an alert record, so a key copied into a saved template works nowhere else. A revoke closes both sockets and their connections before its ack, which came in about 1 ms. | [results/session/session-sockets/](results/session/session-sockets/), [results/session/deny-bounds/](results/session/deny-bounds/) |
| One binary | `serve`, `check`, `mint`, `forward`, `audit verify` and `version`, from the Go standard library alone: 7.0 MB for linux/arm64 at `b175544`. The Docker image is `FROM scratch` and runs as uid 10001 (`USER 10001:10001` in the [Dockerfile](Dockerfile)). A CI build of it holds the binary, the CA roots and two dirs owned by uid 10001, beside the files Docker adds to every container. | [results/docker/binary-size/run.txt](results/docker/binary-size/run.txt), [results/docker/image-contents/ci.txt](results/docker/image-contents/ci.txt) |

### Designed, not built

[PLAN.md][plan] has the gate for each of these.

| Feature | Plan | Where |
|---|---|---|
| A cap on stalled replies | A vendor reply that moves no byte for `reply_idle_s` is cut, and its request slot comes back. | milestone 4 |
| Fair shares | A connection takes a slot only after its key checks out. Sessions can't take each other's tunnels. Config and key files that others can write are refused. | milestone 5 |
| Compatibility | The vendors' Python and TypeScript SDKs and the Claude Agent SDK in CI, a daily run with the newest Claude Code and Codex, a support table, and a promise of what stays stable within v1.x. | milestone 6 |
| An attack suite | One attack for each threat, canary form and refusal code, against the built binary on every pull request. A hijacked model tries every way out through the real CLIs. | milestone 7 |
| A signed release | Binaries for linux and darwin on amd64 and arm64, an image on ghcr.io, and a minisign signature over `SHA256SUMS`. A Quickstart from the download, which CI runs from this README. | [#22]; milestones 8 and 9 |

## Architecture

agent-gateway is one Go process with up to four kinds of listener and one audit log. [ARCHITECTURE.md][arch] has
each component, its interfaces and formats, the decisions with their evidence, the failure modes and the build order.

```text
agent: its own user or container,            agent-gateway: one process
no network of its own

Claude Code, Codex --- model requests ---->  gateway --- HTTPS, real key -------------> Anthropic, OpenAI
                       with the session key     |
npm, pip, curl ------- CONNECT ----------->  proxy ----- TLS, server name checked ----> allowlisted registries
                       with the session key     |
operator, platform --- admin socket ------>  sessions (Linux)
                                                |
operator's scraper --- GET /metrics ------>  metrics: no key, canary or request value in a label
                                                |
                                             audit log: one JSON line per decision, hash-chained
```

- **Gateway.** For each model request: the route, the session key, the caps, the closed schema and the canary scan,
  an allow record in the audit log, then the real key and a dial to addresses it checked. The reply comes back
  through the reply checks. [How It Works][how] walks through each step, with the code behind it.
- **Proxy.** CONNECT only, with the session key as the proxy password. It checks the allowlist and every DNS answer,
  dials only the checked addresses, reads the server name in the ClientHello, then copies bytes both ways.
- **Admin socket.** On Linux, one JSON line each way adds, revokes and lists sessions. Each added session can get two
  sockets of its own.

Endpoints: `POST /anthropic/v1/messages[?beta=true]`, `POST /anthropic/v1/messages/count_tokens`,
`HEAD /anthropic/api/hello`, `POST /openai/v1/responses`, `POST /openai/v1/chat/completions`, `GET /openai/v1/models`.
A refusal uses the vendor's error envelope with an `agent_gateway` member and an `Agent-Gateway-Denial` header.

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
scripts/            check.sh, e2e-cli.sh, docker-quickstart.sh, bench.sh, the Lima VM
```

[DECISIONS.md](DECISIONS.md) records each decision and the date it was made.

## Security model

The most likely attacker is the agent itself, steered by a prompt injection. Every tool and package it runs counts as
the agent. The [threat model](docs/THREAT-MODEL.md) says what the gateway protects, from whom, the test that proves each
check, and what it does not stop. The security model section of [ARCHITECTURE.md][arch] lists each threat, what holds
and what doesn't, and [Security model][sec] has every check and known limit.

| The agent tries to | What stops it today | Evidence |
|---|---|---|
| read or send out a real key | It never holds one. A reply that carries one is refused or cut. | [results/e2e-cli/20261201T060846Z/](results/e2e-cli/20261201T060846Z/), [results/gateway/reflect-forms/](results/gateway/reflect-forms/) |
| send out its session key or a canary | A request that carries one, in the forms under [Features](#built), gets 403 and never reaches the vendor. | [results/canary/separators/](results/canary/separators/), [results/docker-quickstart/20261130T194701Z/probes.out](results/docker-quickstart/20261130T194701Z/probes.out) |
| make the vendor fetch a URL, reach an MCP server or run a server tool | The closed schemas refuse them unless the policy opens them. | [results/schema/server-tool-config/](results/schema/server-tool-config/), [results/schema/openai-mcp/](results/schema/openai-mcp/) |
| reach the LAN, the metadata address, an LLM vendor or an unlisted host | The proxy opens tunnels only to the allowlist, at public addresses it checked, for TLS that names the host. In the Docker setup, the agent has no network of its own. | [results/egress/non-public/](results/egress/non-public/), [results/egress/own-addrs/](results/egress/own-addrs/), [results/egress/sni/](results/egress/sni/), [results/docker-quickstart/20261130T194701Z/probes.out](results/docker-quickstart/20261130T194701Z/probes.out) |
| fill the disk, or the body slots, so that other sessions stall | Refusal records have quotas, a session holds at most half the body slots, and caps bound each session's requests and tunnels. | [results/gateway/deny-flood/](results/gateway/deny-flood/), [results/gateway/body-slots/](results/gateway/body-slots/), [results/session/deny-bounds/](results/session/deny-bounds/) |

What does not hold:

- **No process sandboxing.** An agent that runs as the gateway's user can read the real keys. An agent with a network
  of its own can skip the proxy. Run the agent apart, as the [Docker steps](#quickstart-next-to-docker) do.
- **Nothing reads inside a tunnel.** Whatever the agent sends to an allowlisted host gets there. So does domain
  fronting, if that host's CDN serves another site.
- **The canary scan knows only its forms.** A cipher, compression or a reversed string hides a canary. A hit is a sign
  of an attempt; a miss proves nothing.
- **Open bugs.** Clients with no key can hold every model API connection for 30 s at a time, and two sessions can fill
  every proxy tunnel slot. Milestone 5 fixes both.
- **No spend cap.** Use vendor keys with a spend limit.
- **The hash chain has no key.** `audit verify` shows an edit that leaves the rest of the chain as it was. Whoever
  can write the log's files can also write a new chain over them: only a seq and hash kept elsewhere show that. A
  change made while the gateway is stopped shows only on stderr, as a start line that does not repeat the stop line
  before it ([Configuration][conf-chain]).
- **Metrics have no login.** On a loopback port, any local process can read each live session's name and counts. Put
  `metrics_listen` on a Unix socket that the agents can't reach.

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) says. Do not put any details in a public issue.

## Roadmap

agent-gateway is built in milestones, in this order. Each one ends with a gate: tests and runs that must pass before
the next one starts, with two exceptions. Milestones 3 and 4 run at the same time, since their code was written before
this plan, and milestone 5 starts once both gates pass. Milestone 2 closed with its last clause moved to milestone 5.
[PLAN.md][plan] has each gate, and the
[GitHub milestones](https://github.com/dbabi/agent-gateway/milestones) hold the issues.

1. **v0: gateway, proxy and the two CLIs: done.** The gateway, the proxy, the config file, the binary, both CLIs end
   to end, and the Docker quickstart.
2. **Fixes from the first audit: done.** Every finding of the first code audit, fixed with a regression test that
   failed before the fix.
3. **Fast checks, fuzzing, CI e2e and a threat model: in progress.** Built: request checks past 200 MB/s
   ([results/bench/gateway-20261201T071858Z.txt](results/bench/gateway-20261201T071858Z.txt)), nightly
   fuzzing, both CLIs and the Docker quickstart in CI, and the threat model. Left: CI's control run and its outputs
   under `results/`, three nights of fuzzing in a row, a test of each threat-model row with its check removed, and
   the benchmark on `main`.
4. **Sessions, policy and operations: in progress.** Built: a policy per session, reload on `SIGHUP`, metrics, and a
   reopened and hash-chained audit log. Left: a cap on stalled replies; drills for six failures (kill -9 mid-stream, a
   full audit disk, the upstream down, DNS down, a broken config on `SIGHUP`, a stalled stream); and the gate's own
   runs of the reload and the reopen.
5. **Fair shares and the open bugs: next.** Connection slots that no client can hoard, one `serve` per socket, a stray
   `}` refused, and key files that others can write refused.
6. **Real vendors and compatibility: planned.** The owner's run with real keys, the vendors' SDKs, a daily run with
   the newest CLIs, a support table, and a compatibility promise.
7. **Attack suite: planned.** Each known attack against the built binary on every pull request, and a hijacked model
   that tries every way out through the real CLIs.
8. **Install, docs and examples: planned.** A release dry run, signed with a throwaway key, that publishes nothing;
   a Quickstart that CI runs from this README against the dry run's downloads; a page for each refusal; a config for
   each role; and examples for GitHub Actions and systemd.
9. **Benchmark and first release: planned.** Benchmarks against a direct connection, the Quickstart on fresh
   machines, an outside security review, and the signed v1.0.0 release.

## Contributing

Issues and pull requests are welcome. Every change follows [AGENTS.md](AGENTS.md):

1. Open an issue first.
2. Branch from `main` as `issue-<n>-<slug>`.
3. Run `scripts/check.sh`. A change to the request path, the schemas or the proxy also runs `scripts/e2e-cli.sh`,
   which needs Claude Code 2.1.333 and Codex 0.172.0.
4. Open a pull request with `Closes #<n>` in the body.
5. It is squash merged once the `test` and `lint` checks are green.

```sh
scripts/check.sh        # gofmt, go vet, go test -race, shellcheck
scripts/e2e-cli.sh      # Claude Code and Codex through the gateway (-record rewrites the replay corpus)
```

Every listener binds a Unix socket or a loopback address, in code, tests and examples. Tests use fake keys and
stand-in upstreams only. No key, session key or canary goes in a log, a record, an error or a committed fixture. A
claim that something works or is fast keeps its command and output under `results/`.

[Contributing][contrib] has the details, and [Testing][test] covers every test and run. Report security problems
privately, as [SECURITY.md](SECURITY.md) says.

## License

Apache-2.0. See [LICENSE](LICENSE).

Much of the code is adapted from [agentbox](https://github.com/dbabi/agentbox) (Apache-2.0, same owner): the keys
broker, the proxy, pinned dialing and the canary scanner. Each adapted file names its source.

<p align="center"><img src="mascot/agent-gateway-mascot.png" alt="Yett, the agent-gateway mascot, in pixel art" width="128"></p>

<p align="center">Yett, the mascot, has its own <a href="mascot/README.md">style guide</a>.</p>

[gs]: docs/wiki/Getting-Started.md
[gs-p1]: docs/wiki/Getting-Started.md#part-1-run-it-on-your-machine
[gs-keys]: docs/wiki/Getting-Started.md#step-4-check-the-config
[gs-cc]: docs/wiki/Getting-Started.md#step-6-claude-code
[gs-p2]: docs/wiki/Getting-Started.md#part-2-the-docker-quickstart
[gs-fail]: docs/wiki/Getting-Started.md#if-a-step-fails
[conf]: docs/wiki/Configuration.md
[conf-chain]: docs/wiki/Configuration.md#the-hash-chain-and-audit-verify
[how]: docs/wiki/How-It-Works.md
[sec]: docs/wiki/Security-Model.md
[test]: docs/wiki/Testing.md
[contrib]: docs/wiki/Contributing.md
[wiki]: docs/wiki/README.md
[arch]: docs/design/ARCHITECTURE.md
[plan]: docs/design/PLAN.md
[#10]: https://github.com/dbabi/agent-gateway/issues/10
[#21]: https://github.com/dbabi/agent-gateway/issues/21
[#22]: https://github.com/dbabi/agent-gateway/issues/22
[#111]: https://github.com/dbabi/agent-gateway/issues/111
