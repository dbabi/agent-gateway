# agent-gateway wiki

<img src="../../mascot/agent-gateway-mascot.png" alt="Yett, the agent-gateway mascot: a turquoise gatehouse tower with feet, a yellow canary on top and a gold key on a hook at its side" width="128">

> **Early alpha (v0). Do not use it to protect anything that matters yet.**
> It has run only with fake keys and stand-in upstreams. A run with real keys is planned ([#21](https://github.com/dbabi/agent-gateway/issues/21)).
> Problems found by the first code audit are still open, some of them high priority ([milestone 2](https://github.com/dbabi/agent-gateway/milestone/2)).

agent-gateway is a gateway between AI agents and the Anthropic and OpenAI APIs, with a CONNECT proxy for package registries.
Each agent holds only a placeholder session key, and the gateway adds the real key to each request it forwards.
It checks each request against closed schemas and caps, and it blocks canaries (decoy secrets) in requests and replies.

## Pages

| Page | What it covers |
|---|---|
| [Getting Started](Getting-Started.md) | Running it: build, mint a session key, write and check a config, and serve. Then Claude Code and Codex through it, the Docker quickstart, the proxy for npm and pip, and what a refusal looks like. |
| [Configuration](Configuration.md) | Every field of the JSON config file, with its default and the check that refuses a bad value. |
| [How It Works](How-It-Works.md) | The request path, the reply checks, the proxy and the audit log, step by step, with the code behind each step. |
| [Security Model](Security-Model.md) | What the gateway protects, the trust boundaries, what each check stops, and the known limits, with the open problems from the first code audit. |
| [Testing](Testing.md) | `scripts/check.sh` and the unit tests, the end-to-end run with Claude Code and Codex, the Docker quickstart run, the benchmarks and CI, and where each result is kept. |
| [Roadmap](Roadmap.md) | What is built, what is planned, what each milestone must show to be done, and the steps only the repo owner can take. |
| [Contributing](Contributing.md) | How a change goes from an issue to a merged pull request, and the rules every change follows. |
| [FAQ](FAQ.md) | Short answers: how it differs from similar tools, where the real keys live, and whether it is ready for production. |

New here? Start with [Getting Started](Getting-Started.md).
Before you rely on it, read [Security Model](Security-Model.md).

## In the repo

| File | What it holds |
|---|---|
| [README.md](../../README.md) | The summary, the quickstart, what was measured, and how agent-gateway differs from similar projects. |
| [STATUS.md](../../STATUS.md) | What works, with its evidence, what comes next, and what waits on the repo owner. |
| [DECISIONS.md](../../DECISIONS.md) | Each design decision and why, newest last. |
| [SECURITY.md](../../SECURITY.md) | How to report a vulnerability privately. Do not put the details in a public issue. |
| [`results/`](../../results/) | The commands and output behind every measured claim. |

## Words used in this wiki

| Word | Meaning |
|---|---|
| session key | The placeholder key that identifies one agent session in the config. The agent sends it as its API key, and no vendor accepts it. `agent-gateway mint` makes one. |
| real key | A vendor's API key. Only the gateway holds it. The gateway reads it from an environment variable (`key_env`) or a file (`key_file`), never from the config file itself. |
| canary | A decoy secret. Each session key is also a canary, and a session's `canaries` list adds more, such as a fake `GITHUB_TOKEN`. The gateway scans each model request's body and forwarded headers, and each reply, for the session's own canaries. A request with one gets 403 `canary`. A reply with one gets 502 `canary_reply`, or its stream is cut. The scan finds a canary as written, JSON-escaped, in base64 or hex, split by bytes outside `A-Z a-z 0-9 _ -`, split across lines numbered as `cat -n` numbers them, or in the text column of an `xxd` or `hexdump -C` dump. It is a detection aid, not a guarantee: a cipher, compression, a reversed string or other letters and digits between the pieces get past it. Open bugs leave more gaps. [Security Model](Security-Model.md#known-limits) lists them. |
| closed schema | The objects a request may hold, each with a fixed set of fields. Any other field in those objects is refused. Some parts take any value by design, such as a client tool's `input_schema` or `parameters`, and a tool call's `input`. Two open bugs leave more unchecked: `tool_choice.tools` ([#45](https://github.com/dbabi/agent-gateway/issues/45)) and an allowed server tool's own config ([#46](https://github.com/dbabi/agent-gateway/issues/46)). The canary scan still reads the whole body. |
| policy | The part of the config that opens what is refused by default, such as server tools (tools the vendor runs, like web search), URL images and MCP servers. It can also replace the model allowlist. |
| stand-in upstream | `cmd/fake-upstream`, a test server that answers like the vendors and checks the key the gateway adds. The end-to-end runs use it in place of the real APIs. |
| refusal | An error from the gateway. Its `Agent-Gateway-Denial` header names what was refused. |

Questions and bug reports: open an [issue](https://github.com/dbabi/agent-gateway/issues/new/choose).
