# agent-gateway wiki

<img src="../../mascot/agent-gateway-mascot.png" alt="Yett, the agent-gateway mascot: a turquoise gatehouse tower with feet, a yellow canary on top and a gold key on a hook at its side" width="128">

> **Early alpha (v0). Do not use it to protect anything that matters yet.**
> It has run only with fake keys and stand-in upstreams. A run with real keys is planned ([#21](https://github.com/dbabi/agent-gateway/issues/21)).
> Every problem found by the first code audit is fixed ([milestone 2](https://github.com/dbabi/agent-gateway/milestone/2)). Two gaps of that milestone's last gate clause are still open: clients with no key can hold every model API connection slot, and two sessions can fill the proxy's slots. Milestone 5 fixes both ([#116](https://github.com/dbabi/agent-gateway/issues/116), [#117](https://github.com/dbabi/agent-gateway/issues/117)).
> [PLAN.md](../design/PLAN.md) has the state of each milestone's gate.

agent-gateway is a gateway between AI agents and the Anthropic and OpenAI APIs, with a CONNECT proxy for package registries.
Each agent holds only a placeholder session key, and the gateway adds the real key to each request it forwards.
It checks each request against closed schemas and caps, and it blocks canaries (decoy secrets) in requests and replies.

## Pages

| Page | What it covers |
|---|---|
| [Getting Started](Getting-Started.md) | Running it: build, mint a session key, write and check a config, and serve. Then Claude Code and Codex through it, the Docker quickstart, the proxy for npm and pip, and what a refusal looks like. |
| [Configuration](Configuration.md) | Every field of the JSON config file, with its default and the check that refuses a bad value. |
| [How It Works](How-It-Works.md) | The request path, the reply checks, the proxy and the audit log, step by step, with the code behind each step. |
| [Security Model](Security-Model.md) | What the gateway protects, the trust boundaries, what each check stops, the known limits, and each fix of the first code audit. The [threat model](../THREAT-MODEL.md) is its short form. |
| [Testing](Testing.md) | `scripts/check.sh` and the unit tests, the fuzz tests and the nightly fuzzing, the end-to-end run with Claude Code and Codex, the Docker quickstart run, the benchmarks and CI, and where each result is kept. |
| [Roadmap](Roadmap.md) | The nine milestones, the state of each and a summary of its gate, and the steps only the repo owner can take. It is the short form of [PLAN.md](../design/PLAN.md). |
| [Contributing](Contributing.md) | How a change goes from an issue to a merged pull request, and the rules every change follows. |
| [FAQ](FAQ.md) | Short answers: how it differs from similar tools, where the real keys live, and whether it is ready for production. |

New here? Start with [Getting Started](Getting-Started.md).
Before you rely on it, read [Security Model](Security-Model.md).
The v1 design is [ARCHITECTURE.md](../design/ARCHITECTURE.md), and the plan to v1.0.0 is [PLAN.md](../design/PLAN.md).

## In the repo

| File | What it holds |
|---|---|
| [README.md](../../README.md) | The summary, what works and what is not built yet, what was measured, how agent-gateway differs from similar projects, the quickstart, and short forms of the architecture, the security model and the roadmap. |
| [docs/design/ARCHITECTURE.md](../design/ARCHITECTURE.md) | The v1 design: each component and interface, each technical decision with its evidence, the security model (section 12), the failure modes (section 13), the build order and gates (section 14) and what v1 leaves out (section 15). |
| [docs/design/PLAN.md](../design/PLAN.md) | The plan to v1.0.0: where the build is, each milestone's gate and effort, the steps that need the repo owner, and the kill test. |
| [docs/THREAT-MODEL.md](../THREAT-MODEL.md) | What the gateway protects, who attacks it and what they want, the trust boundaries, the test behind each check, and the known limits. |
| [STATUS.md](../../STATUS.md) | The latest changes, and what works, each with its evidence. [PLAN.md](../design/PLAN.md) has what comes next and the steps that wait on the repo owner. |
| [DECISIONS.md](../../DECISIONS.md) | Each design decision and why, newest last. |
| [SECURITY.md](../../SECURITY.md) | How to report a vulnerability privately. Do not put the details in a public issue. |
| [`results/`](../../results/) | The commands and output behind every measured claim. |

## Words used in this wiki

| Word | Meaning |
|---|---|
| session key | The placeholder key that identifies one agent session. The agent sends it as its API key, and as its proxy password, and no vendor accepts it. A session is in the config file, or, on Linux, added over the admin socket while the gateway runs. `agent-gateway mint` makes a key. |
| real key | A vendor's API key. Only the gateway holds it. The gateway reads it from an environment variable (`key_env`) or a file (`key_file`), never from the config file itself. |
| canary | A decoy secret. Each session key is also a canary, and a session's `canaries` list adds more, such as a fake `GITHUB_TOKEN`. The gateway scans each model request's body and forwarded headers, and each reply, for the session's own canaries. A request with one gets 403 `canary`. A reply with one gets 502 `canary_reply`, or its stream is cut. The scan finds a canary as written, JSON-escaped, in base64 or hex, split by bytes outside `A-Z a-z 0-9 _ -`, split across lines numbered as `cat -n`, `nl` or `grep -n` number them, or in the text column of an `xxd` or `hexdump -C` dump. It is a detection aid, not a guarantee: a cipher, compression, a reversed string or other letters and digits between the pieces get past it. [Security Model](Security-Model.md#known-limits) lists the known limits. |
| closed schema | The objects a request may hold, each with a fixed set of fields. Any other field in those objects is refused. Some parts take any value by design, such as a client tool's `input_schema` or `parameters`, a tool call's `input`, and an allowed server tool's own settings, except those that name a container, files or a vector store, or hold a schema or a tools list. The canary scan still reads the whole body. |
| policy | The part of the config that opens what is refused by default, such as server tools (tools the vendor runs, like web search), URL images and MCP servers. It can also replace the model allowlist. Every session gets the default policy, or a named one of its own. |
| stand-in upstream | `cmd/fake-upstream`, a test server that answers like the vendors and checks the key the gateway adds. The end-to-end runs use it in place of the real APIs. |
| refusal | An error from the gateway. Its `Agent-Gateway-Denial` header names what was refused. |

Questions and bug reports: open an [issue](https://github.com/dbabi/agent-gateway/issues/new/choose).
