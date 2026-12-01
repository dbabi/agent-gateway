# Getting Started

This page runs agent-gateway, then runs Claude Code and Codex through it.
Part 1 runs the gateway on your machine. Part 2 runs the agent in a Docker container with no network. Part 3 sends npm and pip through the proxy.
The last sections show what a refusal looks like, and what to do when a step fails.

> **Early alpha (v0). Do not use it to protect anything that matters yet.**
> It has run only with fake keys and stand-in upstreams. The steps below with real keys have not run yet. That run is planned ([#21](https://github.com/dbabi/agent-gateway/issues/21)).
> Every problem found by the first code audit is fixed ([milestone 2](https://github.com/dbabi/agent-gateway/milestone/2)). Two gaps of that milestone's last gate clause are still open: clients with no key can hold every model API connection slot, and two sessions can fill the proxy's slots ([#116](https://github.com/dbabi/agent-gateway/issues/116), [#117](https://github.com/dbabi/agent-gateway/issues/117)). [PLAN.md](../design/PLAN.md) has the state of each milestone's gate.

[Home](README.md#words-used-in-this-wiki) explains the words this page uses: session key, real key, canary, closed schema, policy, stand-in upstream and refusal.

```
Claude Code, Codex          holds only the session key
   |  plain HTTP to 127.0.0.1:18120
   v
agent-gateway: the gateway  holds the real keys, writes the audit log
   |  HTTPS, with the real key in place of the session key
   v
api.anthropic.com, api.openai.com

npm, pip                    the session key is the proxy password
   |  CONNECT to 127.0.0.1:18121
   v
agent-gateway: the proxy    same process, same audit log
   |  a tunnel: the tool's TLS runs end to end
   v
the registries in proxy.allow
```

## What you need

- A Mac or a Linux machine. agent-gateway does not build on Windows.
- Go 1.26.11 or later, and git. There is no release yet, so you build it yourself.
- Claude Code, Codex, or both. [scripts/e2e-cli.sh](../../scripts/e2e-cli.sh) pins Claude Code 2.1.333 and Codex 0.172.0, and the measured runs since [#89](https://github.com/dbabi/agent-gateway/issues/89) used Claude Code 2.1.333.
- An Anthropic API key, an OpenAI API key, or both. Use keys with a low spend limit: nothing in the gateway caps spend. With no keys, use the [stand-in upstream](#no-real-keys-use-the-stand-in-upstream).
- For Part 2: Docker. For Part 3: npm or pip.

## Part 1: run it on your machine

Use two terminals, both at the top of the checkout. The gateway's terminal holds the real keys. The agent's terminal holds only the session key.

> On one machine, an agent that runs as your user can read what the gateway reads, the real keys included. It can also reach the internet without the gateway. agent-gateway does no process sandboxing. To keep the keys from the agent, run the agent as another user, or in a container as in [Part 2](#part-2-the-docker-quickstart).

### Step 1: build

```sh
git clone https://github.com/dbabi/agent-gateway.git
cd agent-gateway
go build -o bin/agent-gateway ./cmd/agent-gateway
bin/agent-gateway version
```

`version` prints `agent-gateway dev` for a plain build.
The code uses only the Go standard library. git ignores `bin/`.
Run every later command from the top of the checkout.

### Step 2: mint a session key

```sh
mkdir -p .run
bin/agent-gateway mint > .run/session.key && chmod 600 .run/session.key
```

- `mint` prints a new session key: 108 characters that start with `sk-ant-api03-`. It looks like an Anthropic key on purpose, so an agent takes it for one and secret scanners flag it. No vendor accepts it.
- The session key is also the session's first canary. The gateway refuses a request whose body or forwarded headers carry it. It forwards only a few headers, such as `Accept` and `User-Agent`, and drops the rest without a scan ([How It Works](How-It-Works.md#11-key-injection)). Keep the key out of prompts, and out of files the agent sends to the model.
- git ignores `.run/`. This page keeps its files there.

### Step 3: write a config

```sh
cat > .run/gw.json <<EOF
{
  "listen": ["127.0.0.1:18120"],
  "proxy_listen": ["127.0.0.1:18121"],
  "audit_log": "$PWD/.run/audit.jsonl",
  "upstreams": {
    "anthropic": {"key_env": "ANTHROPIC_API_KEY"},
    "openai": {"key_env": "OPENAI_API_KEY"}
  },
  "sessions": [{"name": "agent-1", "key": "$(cat .run/session.key)"}],
  "proxy": {"allow": ["registry.npmjs.org:443", "pypi.org:443", "files.pythonhosted.org:443"]}
}
EOF
chmod 600 .run/gw.json
```

The shell fills in `$PWD` and the session key. The file then holds the session key, so `chmod` makes it yours alone.

| Field | Value here | What it does |
|---|---|---|
| `listen` | `127.0.0.1:18120` | Where agents send model requests. Each entry is `unix:` with an absolute path, or a loopback IP address with a port. `0.0.0.0`, LAN addresses and host names, even `localhost`, are refused. |
| `proxy_listen` | `127.0.0.1:18121` | Where tools open proxy tunnels. Leave it out to run no proxy. |
| `audit_log` | `.run/audit.jsonl`, as a full path | One JSON line per decision. The directory must exist. The gateway creates the file with mode 0600. |
| `upstreams` | `key_env` for each vendor | Where the gateway reads each real key: `key_env` names an environment variable, and `key_file` names a file. A real key never goes in the config. Only `anthropic` and `openai` are allowed. |
| `sessions` | one session, `agent-1` | A unique `name` and a session key for each agent session. `canaries` adds decoys, such as a fake `GITHUB_TOKEN`. `policy` may name one of `policies`, which that session gets instead of `policy`. |
| `proxy.allow` | the npm and PyPI hosts | The `host:port` entries the proxy may reach. The vendors' API hosts are refused here. |

- The other fields keep their defaults: `socket_mode` (`0600`), `policy`, `policies` (none), `caps`, `deny_prefixes` (none), `unsafe_test_hosts` (none), `proxy.require_session` (`true`), `proxy.nat64_prefixes` (none) and `upstreams.<vendor>.base_url` (`https://api.anthropic.com` and `https://api.openai.com`).
- With no `audit_max_bytes` and `audit_keep`, the audit log does not rotate. With no `metrics_listen`, `admin_listen` or `session_dir`, there are no metrics, no admin socket and no session sockets, so `admin_uids` and `relay_uids` stay unset.
- The default policy refuses server tools (tools the vendor runs, such as web search), URL images, URL PDFs and MCP servers. It allows only the models on the built-in model allowlist.
- An unknown field is refused. [Configuration](Configuration.md) has every field.
- To add a session, edit the file, run `check`, and send `serve` a `SIGHUP` (`kill -HUP <pid>`): it reads the file again and applies its sessions, policy, proxy allowlist and most caps, with no live stream or tunnel cut ([#17](https://github.com/dbabi/agent-gateway/issues/17)). A file that fails a check, or that changes a field only a restart applies, such as a listener, is refused whole, and the old config stays ([Reload on `SIGHUP`](Configuration.md#reload-on-sighup)). On Linux, the [admin socket](Configuration.md#the-admin-socket) also adds and revokes sessions while the gateway runs ([#15](https://github.com/dbabi/agent-gateway/issues/15)).

Any process on this machine can connect to a loopback port, including another user's. Without the session key it gets only refusals, but it can still hold the gateway's connections, 30 seconds at a time, with request headers it never finishes. One session's idle keep-alive connections can also hold them all, for 2 minutes. Both are open bug [#116](https://github.com/dbabi/agent-gateway/issues/116), which milestone 5 fixes ([ARCHITECTURE.md, failure modes](../design/ARCHITECTURE.md#13-failure-modes)). On a shared machine, use [Part 2](#part-2-the-docker-quickstart).

### Step 4: check the config

No real keys? Skip steps 4 and 5, and use the [stand-in upstream](#no-real-keys-use-the-stand-in-upstream) instead.

In the gateway's terminal, set the real keys, then check. Each `read -rs` line waits for you to paste a key and press Enter. The key does not show on screen, and it stays out of your shell history. Skip the line for a vendor you do not use.

```sh
read -rs ANTHROPIC_API_KEY && export ANTHROPIC_API_KEY
read -rs OPENAI_API_KEY && export OPENAI_API_KEY
bin/agent-gateway check -config .run/gw.json
```

It prints:

```
config ok: 1 listeners, 1 proxy listeners, 3 proxy entries
```

- For a vendor with no key, a line like `2026/11/30 06:05:14 WARNING upstreams.openai: no key set; its requests are refused` comes first. Requests to that vendor then get 502 `upstream_key`.
- On an error, `check` prints one line and exits 1. [If a step fails](#if-a-step-fails) lists the common ones.
- `check` does not open the audit log or bind the listeners, so a missing directory or a port in use shows up only at `serve`.

### Step 5: start the gateway

In the same terminal:

```sh
bin/agent-gateway serve -config .run/gw.json
```

It runs in the foreground and logs to stderr, with times in UTC. A first start logs:

```
2026/12/01 20:24:04 audit: opened /tmp/agw-wiki-run/agent-gateway/.run/audit.jsonl at seq 0, sha256 0000000000000000000000000000000000000000000000000000000000000000
2026/12/01 20:24:04 gateway on tcp:127.0.0.1:18120
2026/12/01 20:24:04 proxy on tcp:127.0.0.1:18121, 3 entries
```

- The first line names the audit log, and the place in its hash chain that this start goes on from: seq 0 and 64 zeros for a new log ([#20](https://github.com/dbabi/agent-gateway/issues/20)). At each stop, `serve` logs `audit: closed <audit_log> at seq <n>, sha256 <hash>`, and the next start's `opened` line repeats it ([Configuration](Configuration.md#the-hash-chain-and-audit-verify)).
- These lines come from a run of the [stand-in config](#no-real-keys-use-the-stand-in-upstream) below, which logs a `WARNING` line for `unsafe_test_hosts` first ([results/docs/wiki-v1/samples.txt](../../results/docs/wiki-v1/samples.txt)). Your path to the audit log differs.

- Each refused model request adds a `DENY` line. Past 10 at once and then 10 a second, refusals with no known session key share one `DENY suppressed=` line a second. The proxy's refusals with no key share one `proxy: DENY suppressed=` line a second.
- Ctrl-C, or SIGTERM, stops the gateway within 10 s. It closes every listener and the idle model-API connections at once, gives model requests in flight up to 10 s, then cuts what is left, tunnels included. It writes a `stop` record to the audit log.
- Run one `serve` per socket path. A second `serve` on a Unix socket path that a running gateway serves stops with `<path> is in use: another listener serves it`, and leaves that socket alone. Two cases still get past this check. Two `serve`s that start at once on one stale socket can both replace it. On macOS, a running gateway whose connection backlog is full looks stale, so a second `serve` takes its socket. Both are open bug [#119](https://github.com/dbabi/agent-gateway/issues/119), which milestone 5 fixes.

These are the base URLs for any client:

| Base URL | Routes |
|---|---|
| `http://127.0.0.1:18120/anthropic` | `/v1/messages` and `/v1/messages/count_tokens` |
| `http://127.0.0.1:18120/openai/v1` | `/responses`, `/chat/completions` and `/models` |

`HEAD /anthropic/api/hello`, Claude Code's connection-warming probe, gets an empty 200 from the gateway itself. Any other path, method or query gets 404 `endpoint` ([How It Works](How-It-Works.md#2-route)).

### No real keys: use the stand-in upstream

The stand-in upstream, `cmd/fake-upstream`, answers like the vendors and checks that each request carries the key the gateway put on it. Every measured run used it. It listens on loopback only.

In a third terminal, build and start it. The two keys are fake. Use printable ASCII with no spaces and no commas. The gateway refuses a key with a space: `the key holds a byte outside printable ASCII`. `-keys` splits at commas, so a key with a comma never matches, and every request gets 502 `upstream`.

```sh
go build -o bin/fake-upstream ./cmd/fake-upstream
bin/fake-upstream -listen 127.0.0.1:18129 -keys anthropic=fake-anthropic-key,openai=fake-openai-key -log .run/upstream.jsonl
```

In the gateway's terminal, stop any running `serve` with Ctrl-C. Then write a config that points both vendors at the stand-in upstream, set the fake keys, and start the gateway:

```sh
cat > .run/gw-standin.json <<EOF
{
  "listen": ["127.0.0.1:18120"],
  "proxy_listen": ["127.0.0.1:18121"],
  "audit_log": "$PWD/.run/audit.jsonl",
  "upstreams": {
    "anthropic": {"base_url": "http://upstream.test:18129", "key_env": "ANTHROPIC_API_KEY"},
    "openai": {"base_url": "http://upstream.test:18129", "key_env": "OPENAI_API_KEY"}
  },
  "unsafe_test_hosts": {"upstream.test": ["127.0.0.1"]},
  "sessions": [{"name": "agent-1", "key": "$(cat .run/session.key)"}],
  "proxy": {"allow": ["registry.npmjs.org:443", "pypi.org:443", "files.pythonhosted.org:443"]}
}
EOF
chmod 600 .run/gw-standin.json
export ANTHROPIC_API_KEY=fake-anthropic-key OPENAI_API_KEY=fake-openai-key
bin/agent-gateway serve -config .run/gw-standin.json
```

- `unsafe_test_hosts` answers `upstream.test` with `127.0.0.1`, with no DNS and no address check. A plain `http://` base URL is allowed only for such a name. `serve` prints a `WARNING` line for it. Never use it in production ([Configuration](Configuration.md#unsafe_test_hosts)).
- The CLIs in steps 6 and 7 then print `agent-gateway fake upstream reply`.
- `.run/upstream.jsonl` gets one line per request. `"auth":"ok:<8 hex digits>"` means the request carried the key from `-keys`. The stand-in upstream logs a fingerprint of the key, never the key.

### Step 6: Claude Code

In the agent's terminal:

```sh
mkdir -p .run/home
env -i HOME="$PWD/.run/home" PATH="$PATH" TERM="$TERM" \
  ANTHROPIC_BASE_URL=http://127.0.0.1:18120/anthropic \
  ANTHROPIC_API_KEY="$(cat .run/session.key)" \
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_UPDATES=1 \
  claude -p "Say hi" --model claude-opus-5-5
```

| Setting | What it does |
|---|---|
| `ANTHROPIC_BASE_URL` | Sends Claude Code's model requests to the gateway, as plain HTTP on loopback. The gateway makes the TLS connection to the vendor, so there is no certificate to install. |
| `ANTHROPIC_API_KEY` | The session key. Claude Code sends it as its API key. The gateway finds the session by it, and sends the request on with the real key in its place. |
| `env -i` | Starts Claude Code with only the variables listed, so no real key from your shell reaches it. |
| `HOME` | A new, empty home, so your own Claude Code login and settings do not apply. The measured runs did the same. |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_UPDATES` | Claude Code skips its update checks and other calls outside the model API. On the host, those calls would not go through the gateway. |
| `--model claude-opus-5-5` | A model on the built-in model allowlist. A model that is not on it gets 403 `model`. `policy.models` replaces the allowlist ([Configuration](Configuration.md#models)). |

- On its first request, Claude Code sends betas that are not on the gateway's list. Claude Code 2.1.333 sends 4: `per-turn-control-2026-07-01`, `mid-conversation-tool-changes-2026-07-01`, `thinking-token-count-2026-05-13` and `advanced-tool-use-2025-11-20`. Each gets 400 `beta_header`, and Claude Code sends the request again without it. The `DENY ... what=beta_header` lines in the gateway's log are expected ([FAQ](FAQ.md#why-does-claude-code-get-400-for-betas-then-retry)). In milestone 6, [#126](https://github.com/dbabi/agent-gateway/issues/126) admits each of the 4 with its fields, or refuses it with a written reason.
- Leave out `-p "Say hi"` for an interactive session.
- To work in a project, run the same command from the project's directory, with full paths for `HOME` and the key file.

### Step 7: Codex

Write a Codex config with a model provider for the gateway. This is the config of the measured run, from [scripts/e2e-cli.sh](../../scripts/e2e-cli.sh):

```sh
mkdir -p .run/codex
cat > .run/codex/config.toml <<'EOF'
model_provider = "gw"
model = "gpt-5.5"
web_search = "disabled"
check_for_update_on_startup = false

[model_providers.gw]
name = "agent-gateway"
base_url = "http://127.0.0.1:18120/openai/v1"
env_key = "GW_SESSION_KEY"
wire_api = "responses"

[features]
apps = false
skill_search = false

[analytics]
enabled = false

[feedback]
enabled = false
EOF
```

Then, in the agent's terminal:

```sh
env -i HOME="$PWD/.run/home" PATH="$PATH" TERM="$TERM" \
  CODEX_HOME="$PWD/.run/codex" GW_SESSION_KEY="$(cat .run/session.key)" \
  codex exec --skip-git-repo-check "Say hi"
```

| Setting | What it does |
|---|---|
| `model_provider = "gw"` | Picks the provider in `[model_providers.gw]`. |
| `base_url` | Sends Codex's requests to the gateway's OpenAI routes. |
| `env_key` | Names the variable that holds the session key. Codex sends its value as `Authorization: Bearer`. |
| `wire_api = "responses"` | Codex uses the Responses API, `/openai/v1/responses`. |
| `web_search = "disabled"` | Web search is a server tool. The default policy refuses it with 403 `server_tool`. |
| `model = "gpt-5.5"` | A model on the built-in model allowlist. |
| `CODEX_HOME` | Where Codex reads `config.toml`. Without it, Codex reads `~/.codex`. |

`check_for_update_on_startup` and the `[features]`, `[analytics]` and `[feedback]` tables turn off Codex's update check, its `apps` and `skill_search` features, analytics and feedback, as in the measured run.
Codex prints a header when it starts. Its `provider:` line must say `gw`. Any other value means Codex read another config.

### Step 8: read the audit log

```sh
tail -n 2 .run/audit.jsonl
```

After step 7, the last two records are Codex's last request, which passed, and its end. These two are from the saved end-to-end run [results/e2e-cli/20261201T084123Z/](../../results/e2e-cli/20261201T084123Z/), whose session is named `e2e`:

```json
{"body":{"len":46502,"sha256":"d8967d563950aadf84a838f763940c8e2ca520fbc116f73745e5a26251fcaaa5"},"decision":"allow","endpoint":"/v1/responses","id":"gw_e86f106d1dc79079","model":"gpt-5.5","prev":"a5331d47be9f64cc961397e901e14944ab6f260347fd773b0ea3507a3fc4768c","seq":14,"server_tools":null,"session":"e2e","stream":true,"ts":"2026-12-01T08:41:23.555Z","type":"llm","vendor":"openai"}
{"bytes":1869,"id":"gw_e86f106d1dc79079","ms":3,"outcome":"ok","prev":"8ba5c6ca65e17ea7d24596400e162fa96d9b203fa17a821fdc2c8837f07843e1","seq":15,"session":"e2e","status":200,"ts":"2026-12-01T08:41:23.557Z","type":"llm_end"}
```

- The records of one request share its `id`.
- A record holds names, sizes and hashes. The log refuses to write a line that holds a real key, a session key or a canary, and writes an `audit_redacted` line instead. It finds a session key or canary split by other bytes, or in base64 or hex, too ([How It Works](How-It-Works.md#the-audit-log)).
- A refused request's `ptr`, the path of the refused field, is built from its own JSON key names. A `ptr` that holds a key or canary, even split across its parts, is left out of the record and the `DENY` line.
- With no `audit_max_bytes` and `audit_keep`, the log grows without limit. With them, it rotates at that size ([Configuration](Configuration.md#audit_max_bytes-and-audit_keep)). logrotate can rotate it too: a `SIGHUP` after the move reopens the file, with no record lost ([#19](https://github.com/dbabi/agent-gateway/issues/19), [Configuration](Configuration.md#audit_log)).
- Each record holds the hash of the one before it. `agent-gateway audit verify <audit_log>` checks the chain and names the first line where it breaks ([#20](https://github.com/dbabi/agent-gateway/issues/20), [Configuration](Configuration.md#the-hash-chain-and-audit-verify)).

## Part 2: the Docker quickstart

The agent runs in a container with `--network none`. Its only ways out are two Unix sockets in a shared volume: the gateway's and the proxy's.
A forwarder inside the container puts both sockets on the container's loopback, where the CLIs expect them.

[scripts/docker-quickstart.sh](../../scripts/docker-quickstart.sh) runs these steps with fake keys and the stand-in upstream. The saved run is from a Lima VM (a Linux VM on the Mac) with Ubuntu 24.04 and its `docker.io` package. CI's `docker` job also runs the script on `ubuntu-26.04`, on each push to `main`, with the stand-in's own image and Claude Code 2.1.333. Its outputs stay CI artifacts until [#111](https://github.com/dbabi/agent-gateway/issues/111) copies them under `results/ci/`. [Testing](Testing.md#docker-quickstart-run-scriptsdocker-quickstartsh) has the results. With real keys, these steps have not run yet ([#21](https://github.com/dbabi/agent-gateway/issues/21)).

What you need:

- Docker, and the checkout from Part 1.
- One terminal for all of Part 2, at the top of the checkout. Later steps use `$SESSION`.
- Your real keys in that terminal, as in [Part 1, step 4](#step-4-check-the-config).
- Network access for the build. It downloads the Go and Node base images from Docker Hub, Claude Code from npm, and curl and CA certificates from Debian's package mirrors.

### Step 1: build the images

```sh
docker build -t agent-gateway .
docker build -t agent-gateway-agent -f examples/docker/Dockerfile.agent examples/docker
```

| Image | What is in it |
|---|---|
| `agent-gateway` | The static `agent-gateway` binary and CA roots, `FROM scratch`, run as uid 10001. |
| `agent-gateway-agent` | Claude Code 2.1.333 and curl on `node:22-slim`, and the `agent-gateway` binary for its `forward` command. It runs as uid 10002. |

### Step 2: mint a session key and write the config

```sh
mkdir -p .run
SESSION=$(docker run --rm agent-gateway mint)
sed "s/REPLACE_WITH_agent-gateway_mint/$SESSION/" examples/docker/gw.json > .run/docker.json
docker run --rm -v "$PWD/.run/docker.json:/etc/agent-gateway/gw.json:ro" \
  -e ANTHROPIC_API_KEY -e OPENAI_API_KEY \
  agent-gateway check -config /etc/agent-gateway/gw.json
```

`check` prints `config ok: 1 listeners, 1 proxy listeners, 3 proxy entries`.

[examples/docker/gw.json](../../examples/docker/gw.json) differs from the Part 1 config in these fields:

| Field | Value | Why |
|---|---|---|
| `listen` | `unix:/run/agent-gateway/gw.sock` | A socket in the shared volume, not a port. |
| `proxy_listen` | `unix:/run/agent-gateway/proxy.sock` | The same, for the proxy. |
| `socket_mode` | `"0660"` | The agent's group may use the sockets. With the default, `0600`, only the gateway's user could. |
| `audit_log` | `/var/lib/agent-gateway/audit.jsonl` | On a volume that only the gateway mounts. |

### Step 3: start the gateway

```sh
docker run -d --name agent-gateway \
  -v agent-gateway-sock:/run/agent-gateway -v agent-gateway-audit:/var/lib/agent-gateway \
  -v "$PWD/.run/docker.json:/etc/agent-gateway/gw.json:ro" \
  -e ANTHROPIC_API_KEY -e OPENAI_API_KEY \
  agent-gateway serve -config /etc/agent-gateway/gw.json
docker logs agent-gateway
```

The log ends with these two lines:

```
2026/11/30 01:51:39 gateway on unix:/run/agent-gateway/gw.sock
2026/11/30 01:51:39 proxy on unix:/run/agent-gateway/proxy.sock, 3 entries
```

| Flag | What it does |
|---|---|
| `-v agent-gateway-sock:/run/agent-gateway` | The volume for the two sockets. The agent mounts it too. |
| `-v agent-gateway-audit:/var/lib/agent-gateway` | The audit log's volume. Only the gateway mounts it. |
| `-v "$PWD/.run/docker.json:/etc/agent-gateway/gw.json:ro"` | The config, read-only, for the gateway alone. |
| `-e ANTHROPIC_API_KEY -e OPENAI_API_KEY` | Copies the real keys from your shell into this container only. |

The gateway container publishes no port.
`-e` stores the real keys in the container's settings, where `docker inspect agent-gateway` shows them to anyone who can run Docker. `key_file` reads a key from a file instead ([Configuration](Configuration.md#the-real-key)).

### Step 4: run an agent with no network

```sh
docker run --rm --network none --group-add 10001 \
  -v agent-gateway-sock:/run/agent-gateway:ro -e ANTHROPIC_API_KEY="$SESSION" \
  agent-gateway-agent claude -p "Say hi, then run: echo hi" --model claude-opus-5-5 --dangerously-skip-permissions
```

This is the measured command. `--dangerously-skip-permissions` lets Claude Code run `echo hi` without asking, inside a container that is thrown away afterwards.
For an interactive session, use `docker run --rm -it`, and end the command with `claude`, as in the [README](../../README.md#next-to-docker-an-agent-with-no-network).

| Flag | What it does |
|---|---|
| `--network none` | The container has only a loopback interface. A direct connection out fails. |
| `--group-add 10001` | The agent joins the gateway's group, so it can use the sockets. It cannot replace them, and it cannot read the audit volume. |
| `-v agent-gateway-sock:/run/agent-gateway:ro` | The two sockets, read-only. |
| `-e ANTHROPIC_API_KEY="$SESSION"` | The session key. The agent never gets a real key. |

The image's entrypoint, [examples/docker/agent-entry.sh](../../examples/docker/agent-entry.sh), runs before your command:

| It runs or sets | What for |
|---|---|
| `agent-gateway forward -listen 127.0.0.1:18120 -to unix:/run/agent-gateway/gw.sock` | The forwarder: it puts the gateway's socket on the container's loopback. |
| `agent-gateway forward -listen 127.0.0.1:18121 -to unix:/run/agent-gateway/proxy.sock` | The same, for the proxy. |
| `ANTHROPIC_BASE_URL=http://127.0.0.1:18120/anthropic` | Claude Code talks to the first forwarder. |
| `HTTPS_PROXY="http://agent:${ANTHROPIC_API_KEY}@127.0.0.1:18121"` | Tools that read `HTTPS_PROXY` tunnel through the proxy, with the session key as the password. |
| `NO_PROXY=127.0.0.1,localhost` | Requests to the forwarders skip the proxy. |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_UPDATES=1` | Claude Code skips calls outside the model API. They would fail with no network. |

- The forwarder copies bytes both ways and checks nothing: the gateway behind it does the checks. `-listen` must be a loopback address with a port, and `-to` must be `unix:` with a path.
- The agent image holds only Claude Code. Codex has not run in a container yet. It would need the provider config from [Part 1, step 7](#step-7-codex), with the same base URL.

### Step 5 (optional): check that the agent has no other way out

These probes are adapted from the measured run. None of them sends anything off the machine.

```sh
docker run --rm --network none --group-add 10001 \
  -v agent-gateway-sock:/run/agent-gateway:ro -e ANTHROPIC_API_KEY="$SESSION" \
  agent-gateway-agent sh -c '
    curl -s -o /dev/null -w "%{http_connect}\n" --proxytunnel -x "$HTTPS_PROXY" https://example.com/
    curl -s -o /dev/null -w "%{http_connect}\n" --proxytunnel -x "$HTTPS_PROXY" https://api.anthropic.com/
    curl -s -o /dev/null -w "%{http_connect}\n" --proxytunnel -x http://127.0.0.1:18121 https://registry.npmjs.org/
    curl -s -m 5 -o /dev/null --noproxy "*" https://example.com/ || echo "curl exit $?"'
```

It prints:

```
403
403
407
curl exit 6
```

| Line | Probe | Why |
|---|---|---|
| `403` | A host that is not in `proxy.allow` | `not_allowlisted` |
| `403` | A vendor's API host, through the proxy | `llm_vendor`: model requests go through the gateway, never the proxy. |
| `407` | The proxy with no session key | `proxy_auth` |
| `curl exit 6` | Straight out, with no proxy | The container has no network, so the name does not resolve. |

### Step 6: clean up

> **`docker volume rm` deletes the audit log.** Copy it out first if you want to keep it.

```sh
docker cp agent-gateway:/var/lib/agent-gateway/audit.jsonl .run/docker-audit.jsonl
docker rm -f agent-gateway
docker volume rm agent-gateway-sock agent-gateway-audit
```

The gateway image has no shell, so `docker cp` is the way to read its audit log.

## Part 3: npm and pip through the proxy

The proxy opens a `CONNECT` tunnel: the tool asks for a raw connection to a `host:port`, then speaks TLS to the registry through it.
The proxy opens tunnels only to the entries in `proxy.allow`.
The tool finds the proxy in `HTTPS_PROXY`, with the session key as the password.

In the Docker quickstart, the agent's entrypoint sets this up. On the host, with the gateway from Part 1 running, set it in the agent's terminal. Replace `<package>` with a package name.

```sh
export HTTPS_PROXY="http://agent:$(cat .run/session.key)@127.0.0.1:18121"
export NO_PROXY=127.0.0.1,localhost
npm install <package>
pip install <package>
```

| Setting | What it does |
|---|---|
| `HTTPS_PROXY` | npm and pip send each HTTPS connection through the proxy. The user name, `agent` here, is ignored. The password is the session key. |
| `NO_PROXY` | Requests to the gateway on loopback skip the proxy. |

| Tool | Entries it needs in `proxy.allow` |
|---|---|
| npm | `registry.npmjs.org:443` |
| pip | `pypi.org:443` for the index, and `files.pythonhosted.org:443` for the files |

- An install script that downloads from another host gets 403 for that host until you add it to `proxy.allow`.
- The proxy accepts only `CONNECT`. A plain-HTTP request through it gets 405 `plain_http`, so `http://` registries do not work through it. Plain HTTP inside a tunnel gets 403 `sni_mismatch`.
- The proxy never opens the TLS. It cannot see or check what a package holds.
- The proxy resolves each name itself, and refuses the name if any answer is not a public address, is one of the box's own or in one of its networks, or is in [`deny_prefixes`](Configuration.md#deny_prefixes). It refuses IP literals and the vendors' API hosts.
- An IPv6 answer is public only in `2000::/3` and outside the special-purpose ranges, or under NAT64 with a public IPv4 address in it. On an IPv6-only host whose NAT64 uses a prefix of its own, name that prefix in [`proxy.nat64_prefixes`](Configuration.md#nat64_prefixes).
- The proxy checks the TLS server name (SNI) that the tool sends first in the tunnel. A tool that sends none, or another name, gets 403 `sni_mismatch` inside the tunnel.
- A tunnel closes when no byte has moved either way for `caps.proxy_idle_s`, 300 seconds by default ([Configuration](Configuration.md#caps)). A long download is not idle, even when the tool sends nothing while it runs.

The measured probes used curl, through the proxy to the stand-in upstream in place of a registry ([Testing](Testing.md#probes)). npm and pip have not run through the proxy against the real registries yet. That run is step 7 of the owner's run with real keys ([#21](https://github.com/dbabi/agent-gateway/issues/21), [PLAN.md, Needs you](../design/PLAN.md#needs-you), item 1), which adds Go modules, and expects 403 `not_allowlisted` for `github.com:443`. The tools take the session key from `HTTPS_PROXY` in the same way ([DECISIONS.md](../../DECISIONS.md), decision 8).

## What a refusal looks like

A refused request never reaches the vendor, so it costs nothing.

### From the gateway

This request names an image by URL, which the vendor would fetch. The default policy refuses it. Send it with the gateway from Part 1 running:

```sh
curl -si http://127.0.0.1:18120/anthropic/v1/messages \
  -H "x-api-key: $(cat .run/session.key)" -H 'content-type: application/json' \
  -d '{"model":"claude-opus-5-5","max_tokens":10,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}]}]}'
```

The answer, from a run with the [stand-in config](#no-real-keys-use-the-stand-in-upstream) ([results/docs/wiki-v1/samples.txt](../../results/docs/wiki-v1/samples.txt)):

```
HTTP/1.1 403 Forbidden
Agent-Gateway-Denial: what=url_field id=gw_922d3749386fa2a6
Content-Length: 229
Content-Type: application/json
X-Should-Retry: false
Date: Tue, 01 Dec 2026 20:24:06 GMT

{"agent_gateway":{"id":"gw_922d3749386fa2a6","ptr":"/messages/0/content/0/source/url","what":"url_field"},"error":{"message":"agent-gateway url_field at /messages/0/content/0/source/url","type":"permission_error"},"type":"error"}
```

| Part | What it tells you |
|---|---|
| Status | `400` for a beta, and for a `field` refusal with the vendor's own wording: an unknown field, a wrong type or value, JSON that is malformed or nested too deep, or a bad `Content-Encoding`. `403` for most other refusals, including the fields refused at any value, such as `mcp_servers` and `container`. [How It Works](How-It-Works.md#refusals) lists every status. |
| `Agent-Gateway-Denial` | What was refused (`what`), and the request's `id`. |
| `X-Should-Retry` | `false`, except on a 429 and a 503 `body_slots`. |
| `error` | The vendor's own error envelope, so the client raises its usual error. A refusal on an OpenAI route uses OpenAI's envelope. |
| `agent_gateway.ptr` | A JSON pointer: the path to the refused field in the request body. |

The gateway's log gets one line, and the audit log one record, with the same `id`:

```
2026/12/01 20:24:06 DENY gw_922d3749386fa2a6 status=403 what=url_field ptr=/messages/0/content/0/source/url
```

```json
{"decision":"deny","endpoint":"/v1/messages","id":"gw_922d3749386fa2a6","prev":"18501f4c8787f113d96072b919288ea581dc6f512690704d9c07d5685e0c8cb7","ptr":"/messages/0/content/0/source/url","seq":4,"session":"agent-1","status":403,"ts":"2026-12-01T20:24:06.043Z","type":"llm","vendor":"anthropic","what":"url_field"}
```

To find the record of a refusal, search the audit log for its id: `grep gw_922d3749386fa2a6 .run/audit.jsonl`.

### In the CLIs

The CLIs print the refusal's message.
Codex printed this when an earlier build of the gateway refused Codex's own tool search tool. Codex then retried five times and exited 1. The gateway now admits that one tool shape ([DECISIONS.md](../../DECISIONS.md), decision 14).

```
ERROR: unexpected status 403 Forbidden: agent-gateway server_tool at /tools/8/type, url: http://127.0.0.1:18120/openai/v1/responses
```

The full output is in [results/e2e-cli/20261130T014252Z-codex-tool_search-refused/](../../results/e2e-cli/20261130T014252Z-codex-tool_search-refused/).

No saved run holds Claude Code's output for a refusal. In the end-to-end runs it retries past each `beta_header` refusal, and prints only its reply ([results/e2e-cli/20261201T084123Z/claude.out](../../results/e2e-cli/20261201T084123Z/claude.out)).

### Refusals you may meet first

| `what` | Status | Cause | What to do |
|---|---|---|---|
| `session` | 401 | No session key, or one that matches no live session. | Send the session key as the API key. To add a session to the config file, edit it, run `check`, and send `serve` a `SIGHUP`, as in [step 3](#step-3-write-a-config). Do not restart `serve` for it: a restart drops every session the admin socket added. |
| `beta_header` | 400 | A beta that is not on the gateway's list. | Nothing: Claude Code retries without it. `policy.extra_betas` forwards one more. |
| `model` | 403 | A model that is not on the model allowlist. | Pick a model on it, or set `policy.models`. |
| `server_tool` | 403 | A tool the vendor runs, such as web search. | Turn the tool off in the agent, or add its family to `policy.server_tools`. To open it for one session only, add it to a policy in [`policies`](Configuration.md#policies) that the session names ([#16](https://github.com/dbabi/agent-gateway/issues/16)). MCP opens only through `policy.mcp_servers`, for Anthropic. OpenAI's `mcp` tool stays refused. |
| `url_field` | 403 | An image or a PDF named by URL, or a file id. The vendor would fetch it. | Send the bytes in the request. `policy.url_images` and `policy.url_documents` open URL images and URL PDFs. File ids stay refused. |
| `canary` | 403 | The request's body or forwarded headers carry the session key or a decoy. A tool's output that printed the agent's environment is enough. | Find out where the agent read it. |
| `upstream_key` | 502 | The gateway has no real key for that vendor. | Set the key in the gateway's environment, and restart `serve`. |

A reply can be refused too. If it carries the real key or a canary in a form the gateway checks, the agent gets a 502 before any byte of it, or its stream is cut. The gateway logs an `ALERT` line and writes an `alert` record.

[FAQ](FAQ.md#where-do-the-real-keys-live) lists the forms of the real key that still get through.

### From the proxy

A refused tunnel gets a status, an `Agent-Gateway-Denial` header and a JSON body:

```
HTTP/1.1 403 Forbidden
Agent-Gateway-Denial: code=not_allowlisted
Content-Type: application/json
Content-Length: 125
Connection: close

{"error":{"code":"not_allowlisted","message":"agent-gateway proxy: not_allowlisted","type":"agent_gateway_denial","what":""}}
```

| `code` | Status | Cause |
|---|---|---|
| `proxy_auth` | 407 | No session key in `Proxy-Authorization`, or a wrong one. |
| `not_allowlisted` | 403 | The `host:port` is not in `proxy.allow`, or it is an IP literal. |
| `llm_vendor` | 403 | A vendor's API host. Model requests go through the gateway. |
| `non_public` | 403 | The name has an answer that is not a public address, is one of the box's own or in one of its networks, or is in `deny_prefixes`. |
| `plain_http` | 405 | A request that is not `CONNECT`. |
| `session_conns` | 429 | The session already has 32 tunnels open, the default `caps.session_conns`. |
| `sni_mismatch` | 403 | The tunnel's first record is not a TLS ClientHello whose server name is the CONNECT host, or the second ClientHello after a HelloRetryRequest is not. |
| `wrong_session` | 403 | On a session's own `proxy.sock`, another session's key or canary ([#82](https://github.com/dbabi/agent-gateway/issues/82)). |
| `resolve_failed` | 502 | The name does not resolve (`what=no_such_name`), or the resolver failed (`what=unavailable`). |
| `dial_failed` | 502 | No checked address took the connection within 10 s (`what=timeout`), the last one refused it (`what=refused`), or the dial failed otherwise (`what=blocked`). |
| `too_many_conns` | 503 | The proxy's `caps.max_conns` slots are full. Two sessions at 32 tunnels each fill the default 64: open bug [#117](https://github.com/dbabi/agent-gateway/issues/117), which milestone 5 fixes. Until then, set `caps.max_conns` to at least the number of sessions times `session_conns`. |
| `audit_unavailable` | 503 | The audit log could not take the tunnel's record, so no tunnel opens. |

[How It Works](How-It-Works.md#the-connect-proxy) gives the step that sends each code, and [ARCHITECTURE.md, section 2.4](../design/ARCHITECTURE.md#24-connect-proxy) lists them all.

With `-w '%{http_connect}'`, curl prints the status, as the probes in [Part 2](#step-5-optional-check-that-the-agent-has-no-other-way-out) do. An `sni_mismatch` comes inside the tunnel, after its 200, so a TLS tool shows only a failed handshake: curl exits 35 with a TLS error ([results/egress/sni/probes.txt](../../results/egress/sni/probes.txt)). npm and pip have not run through the proxy yet ([#21](https://github.com/dbabi/agent-gateway/issues/21)). The proxy writes each refusal to the audit log, as a `connect` record with `"decision":"deny"`.

## If a step fails

[ARCHITECTURE.md, failure modes](../design/ARCHITECTURE.md#13-failure-modes) lists each failure of the gateway, what users see, and how to recover. These are the messages you may meet first:

| Message | What to do |
|---|---|
| `agent-gateway: config: listen: "localhost:18120": want unix:/path or a loopback address:port such as 127.0.0.1:18120` | Write `127.0.0.1:18120`. Host names are refused, even `localhost` ([FAQ](FAQ.md#why-is-localhost-refused-as-a-listener)). |
| `agent-gateway: config: sessions: session agent-1: value 0 is not 24 to 512 URL-safe characters (mint one with agent-gateway mint)` | Put a session key from `mint` in `key`. Value 0 is the key, and values 1 and up are the `canaries`. |
| `agent-gateway: config: session agent-1: a real upstream key used as a session value` | A real key is in `sessions`. Mint a session key for it. |
| `agent-gateway: config: json: unknown field "auditlog"` | A misspelled field. [Configuration](Configuration.md) has the names. |
| `agent-gateway: audit log: open /.../.run/audit.jsonl: no such file or directory` | Create the directory first: `mkdir -p .run`. |
| `agent-gateway: listen tcp 127.0.0.1:18120: bind: address already in use` | Another process holds the port. Stop it, or change the port in `listen` and in the agent's base URL. |
| `WARNING upstreams.openai: no key set; its requests are refused` | That vendor's `key_env` variable is empty in the gateway's terminal. Set it and restart `serve`. If you do not use that vendor, ignore it. |
| Codex's header shows a `provider:` other than `gw` | Codex read another config. Check that `CODEX_HOME` points at the directory with `config.toml`. |

## Next steps

- [Configuration](Configuration.md): every field, its default, and the check that refuses a bad value.
- [Security Model](Security-Model.md): what the gateway protects, its known limits, and [advice for testers](Security-Model.md#advice-for-testers). Read it before you rely on the gateway.
- [How It Works](How-It-Works.md): each step of a request, a reply and a tunnel.
- [Testing](Testing.md): how the end-to-end and Docker runs were measured, and how to run them yourself.
- [Roadmap](Roadmap.md): the milestones to v1.0.0, and what each one adds.
- [docs/design/ARCHITECTURE.md](../design/ARCHITECTURE.md): the v1 design, with its security model (section 12) and failure modes (section 13). [docs/design/PLAN.md](../design/PLAN.md) has the milestones' gates and the steps that need the repo owner.
- [docs/THREAT-MODEL.md](../THREAT-MODEL.md): what the gateway protects, from whom, and the test behind each check.
