agent-gateway is early alpha (v0). It has run only with fake keys and stand-in upstreams.

This page covers how a change goes from an issue to a merged pull request, and the rules every change follows.
[AGENTS.md](../../AGENTS.md) holds the same steps and rules in short form.

## The short version

1. Find or open an issue.
2. Branch from `main` as `issue-<n>-<slug>`. Never push to `main`.
3. Run `scripts/check.sh`. It must pass.
4. If the change touches the request path, the schemas or the proxy, also run `scripts/e2e-cli.sh`.
5. Open a pull request with `Closes #<n>` in the body.
6. Squash merge when the `test` and `lint` checks are green.

## 1. Find or open an issue

Every change starts with a GitHub issue, docs changes too.
Look through the [open issues](https://github.com/dbabi/agent-gateway/issues) first.
[PLAN.md](../design/PLAN.md) puts them in order: each milestone's gate passes before the next one starts. Milestones 3 and 4 run now, and milestone 5 starts once both gates pass. The [Roadmap](Roadmap.md) sums up each milestone.

Blank issues are turned off. Use the Bug template or the Task template. Every field is required:

| Field | Bug | Task |
|---|---|---|
| What happened | What you did and what you saw, with the exact error. | Why the task exists: what is missing, or what prompted it. |
| Expected | What should have happened. | A checklist of what is true when the task is done. |
| Commit | The output of `git rev-parse --short HEAD`. Not `agent-gateway version`: no script, Dockerfile or CI job sets the version, so it prints `agent-gateway dev`. | The commit you looked at. |
| Suite or command | The command you ran, such as `agent-gateway serve -config gw.json`. | The test or command that proves the task is done. |
| Evidence path | Where the logs are, such as `results/e2e-cli/<run>/`. | Where the proof will go: a CI run, or a `results/` path in the pull request. |

The Bug template adds the `type/bug` label.
Title the issue `<area>: <what is wrong or missing>`, as the existing issues do, for example `gateway: decode JSON escapes split across two partial_json deltas`.

Never put a real key, a session key or a key file in an issue.
Report a security problem privately, as [SECURITY.md](../../SECURITY.md) says, not in an issue.

## 2. Branch

Branch from an up-to-date `main`:

```sh
git switch main
git pull
git switch -c issue-<n>-<slug>
```

`<n>` is the issue number. `<slug>` is a few lowercase words from its title, joined by hyphens, for example `issue-57-record-rewrites-corpus`.
If you have no write access to the repo, push the branch to your fork and open the pull request from there.

## 3. Test the change

Run the scripts from the repo root.

| Script | What it does | Needs | Output |
|---|---|---|---|
| `scripts/check.sh` | gofmt, `go vet`, `go test -race -count=1` and shellcheck. It stops at the first failure. | Go 1.26.11 or later, and shellcheck. A Go in `$HOME/sdk/go1.26.11/bin` comes first on `PATH`. | The terminal: `gofmt: ok`, `go vet: ok`, one `ok` line per package, then `shellcheck: ok`. |
| `scripts/e2e-cli.sh` | Runs Claude Code and Codex, unmodified, through the gateway against the stand-in upstream, which checks the key the gateway adds. Everything is on `127.0.0.1`, and every key is fake. | `claude` 2.1.333 and `codex` 0.172.0 exactly, Go, `curl`, `jq`, `nc`, `openssl`, and `shasum` or `sha256sum`. Ports 18120, 18121 and 18129 must be free, or set `GW_PORT`, `PROXY_PORT` and `UP_PORT` to free ones. | `results/e2e-cli/<UTC time>/`. The last line starts with `PASS:`. |
| `scripts/docker-quickstart.sh` | Runs the README quickstart in Docker, then probes the proxy, direct egress, a canary and a URL image. | An Apple M3 or later Mac on macOS 15 or later, with Lima. The script runs inside the VM that `scripts/vm/lima.yaml` defines. That file sets `nestedVirtualization: true`, which Lima supports only on such a Mac. The quickstart does not need it: on an older Apple Silicon Mac, delete that line first. CI's `docker` job runs it on a runner's own Docker. | The folder you name. Copy it to `results/docker-quickstart/<UTC time>/`. |
| `scripts/bench.sh` | Runs the gateway's benchmarks, with the host's load before and after. | Go | `results/bench/gateway-<UTC time>.txt` |

`<UTC time>` looks like `20261130T014605Z`, as `date -u +%Y%m%dT%H%M%SZ` prints it.

Which scripts to run:

| The change touches | Run |
|---|---|
| Anything | `scripts/check.sh`. It must pass. |
| The request path ([How It Works](How-It-Works.md#the-request-path)), the schemas (`internal/schema`) or the proxy (`internal/egress`) | Also `scripts/e2e-cli.sh`. Commit the folder it writes. |
| The proxy | Also `scripts/docker-quickstart.sh`. `scripts/e2e-cli.sh` sends nothing through the proxy. |
| The pinned CLI versions, or anything else that changes the replay corpus | `scripts/e2e-cli.sh -record`, as [below](#record-the-replay-corpus-again). |
| A claim that something is faster | Also `scripts/bench.sh`. Commit the file it writes. |

`scripts/e2e-cli.sh` runs each CLI with an empty HOME and `env -i`.
A wrapper script that needs your own HOME does not run that way.
Point `CLAUDE=` or `CODEX=` at the binary itself instead, for example `CLAUDE=/path/to/claude scripts/e2e-cli.sh`.

For the Docker quickstart, start the VM, then run the script inside it:

```sh
limactl start --name agent-gateway scripts/vm/lima.yaml
limactl shell agent-gateway bash /src/scripts/docker-quickstart.sh /tmp/agent-gateway-quickstart
```

`scripts/vm/lima.yaml` mounts the checkout read-only at `/src`, from a fixed path. If your checkout is somewhere else, change the `location` under `mounts` first.

[Testing](Testing.md) says what each script checks and where each result is kept.

### Record the replay corpus again

The replay corpus in `internal/schema/testdata/replay/` holds the two CLIs' requests, scrubbed of text.
Every `go test` checks it against the default policy.
`TestReplayPins` fails if the corpus was not recorded with the versions pinned at the top of `scripts/e2e-cli.sh`.
It also fails if `.github/workflows/ci.yml` does not read the pins from the script, or names a version itself, so the corpus, the script and CI's `e2e` job share one pin ([#13](https://github.com/dbabi/agent-gateway/issues/13)).

To move to new CLI versions:

1. Install the new `claude` and `codex`.
2. Set `CLAUDE_VERSION` and `CODEX_VERSION` at the top of `scripts/e2e-cli.sh`. For a new Codex version, also set `CODEX_SHA256` to the digest of `codex-x86_64-unknown-linux-musl.tar.gz` that `gh release view rust-v<version> -R openai/codex --json assets` gives, without its `sha256:`. CI's `e2e` job checks the download against it, and fails without the new digest.
3. Run `scripts/e2e-cli.sh -record`.
4. Check that the last line starts with `PASS:`. A run that fails is not recorded, so the corpus stays as it was. If the run passed but its new corpus failed `TestReplay`'s checks, the script ends with `FAIL: the run passed, but its replay corpus was not recorded (see above)`, and the corpus stays as it was too.
5. Run `scripts/check.sh`.

### What CI runs

CI ([`ci.yml`](../../.github/workflows/ci.yml)) runs on every pull request, on every push to `main`, once a week and on manual dispatch:

| Job | What it runs | Required to merge |
|---|---|---|
| `unit` | `go vet` and `go test -race -count=1`, on Linux amd64 and on Linux arm64 | Yes, through `test` |
| `test` | Passes only if both `unit` runs passed | Yes |
| `lint` | gofmt, `go vet`, staticcheck, shellcheck and govulncheck | Yes |
| `e2e` | `scripts/e2e-cli.sh` on Linux amd64, with the Claude Code and Codex it pins, after `test` passes. Its run directory is the run's artifact. | No |
| `docker` | Builds the image, runs `agent-gateway version` and checks that the image holds no `fake-upstream`, after `test` passes. Then runs `scripts/docker-quickstart.sh` on the runner's Docker; its output directory is the run's artifact. | No |

The [`fuzz` workflow](Testing.md#nightly-fuzzing) fuzzes every fuzz test for 30 minutes each night, and for 1 minute in a pull request that changes it. A crash uploads its input: commit it to the package's `testdata/fuzz/<fuzz test>/` with the fix.

`scripts/check.sh` runs neither staticcheck nor govulncheck.
To run them as CI does, use these commands. Each one downloads its tool first:

```sh
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
```

CI runs `scripts/e2e-cli.sh` ([#13](https://github.com/dbabi/agent-gateway/issues/13)) and `scripts/docker-quickstart.sh` ([#14](https://github.com/dbabi/agent-gateway/issues/14)) on each pull request, and keeps each one's output as an artifact of the run.
CI artifacts expire, so a link to a CI run alone does not keep the output under `results/`, as AGENTS.md asks: commit a `results/` folder of your own too. `scripts/ci-evidence.sh` will copy a CI run's artifacts under `results/ci/` ([#111](https://github.com/dbabi/agent-gateway/issues/111), milestone 3).

## 4. Open the pull request

Push the branch and open a pull request against `main`.
Title it like the issue: `<area>: <what changed>`.
A branch with one commit squashes to that commit's title. A branch with more squashes to the pull request's title.

Fill in the [template](../../.github/pull_request_template.md):

| Section | What to write |
|---|---|
| `Closes #` | The issue number. GitHub closes the issue when the pull request merges. |
| What changed | What the change does. |
| Tests run | Each command, the commit it ran on, and the result. Always `scripts/check.sh`. For the request path, the schemas or the proxy, also `scripts/e2e-cli.sh`, and `scripts/docker-quickstart.sh` if you ran it. |
| Evidence | The `results/` path or the CI run. Never attach a real key, a session key or an audit log from a run with real keys. |
| Risks | What could break, and what you did not test. |

## 5. Merge

A ruleset protects `main`:

| Rule | Effect |
|---|---|
| Pull request | Every change reaches `main` through a pull request. No approving review is needed, but every review conversation must be resolved. |
| Required checks | `test` and `lint` must pass, and the branch must be up to date with `main`. If `main` moved, update the branch and wait for CI again. |
| Merge method | Squash only. |
| Force push | Blocked. |
| Deletion | Blocked: `main` cannot be deleted. |
| Bypass | The repo's admin role can bypass the ruleset. AGENTS.md still forbids a push to `main`. |

After the merge, GitHub deletes the branch.

## Rules

These rules come from [AGENTS.md](../../AGENTS.md). They apply to code, tests, examples, scripts and docs.

| Rule | What to do | What checks it |
|---|---|---|
| Every listener binds a Unix socket or a loopback IP literal. No exceptions in code, tests or examples. | Use `unix:/path`, or a loopback IP and port such as `127.0.0.1:18120`. Never `0.0.0.0`, a LAN address or `localhost`. In tests, bind `127.0.0.1:0`, as `httptest.NewServer` does, or a socket under `/tmp`, as `cmd/agent-gateway/main_test.go` does. A socket path must stay under 104 bytes. | The config refuses any other listener. The binary checks again when it binds. |
| No real credentials anywhere: fake keys and stand-in upstreams only. Tests touch only this machine. | Make fake keys at run time, as `scripts/e2e-cli.sh` does. Send vendor and registry traffic to the stand-in upstream through `unsafe_test_hosts`, which maps a host name to loopback. Never use `unsafe_test_hosts` in production. | Nothing automatic. Only the repo owner runs with real keys ([#21](https://github.com/dbabi/agent-gateway/issues/21)). |
| Never put a real key, a session key or a canary in a log, an audit record, an error message or a committed test fixture. | Name a key by its fingerprint: the first 8 hex digits of its SHA-256, as `cmd/fake-upstream` and `scripts/e2e-cli.sh` do. | The audit log refuses to write a record that holds a configured key or canary. A request whose record fails is not forwarded (503). `scripts/e2e-cli.sh` fails if a file it saved holds a key. A refusal leaves out request bytes that hold one. |
| A claim that something works or is fast keeps its command and output under `results/`. | Commit the output with the change. Link its path from the README, STATUS.md, `docs/design/ARCHITECTURE.md`, `docs/design/PLAN.md`, `docs/THREAT-MODEL.md`, the wiki page or the pull request that makes the claim. | `TestThreatModel` fails when `docs/THREAT-MODEL.md` links a file that is not there, a `results/` path too. No test checks the other docs yet: [#132](https://github.com/dbabi/agent-gateway/issues/132) plans one, in milestone 8. |
| Code adapted from agentbox names its source file at the top. | Copy the code: agentbox's `internal/` packages cannot be imported from another module. Name the source and what changed in the file's top comment, as `internal/schema/schema.go` does: `// Adapted from agentbox internal/keys/schema.go (github.com/dbabi/agentbox, Apache-2.0, same owner): ...` | Nothing automatic. |

[docs/design/ARCHITECTURE.md](../design/ARCHITECTURE.md) holds the v1 design: each technical decision with its evidence, and what v1 leaves out (section 15).
[docs/design/PLAN.md](../design/PLAN.md) holds the order of work, the gates and the steps that need the repo owner.
[DECISIONS.md](../../DECISIONS.md) is the dated log behind them: each design decision and why, newest last.
Read them before you change a decision. For example, decision 1 keeps the code to the Go standard library, so a new dependency needs a DECISIONS entry of its own.

## Labels and the board

Each issue has one `type/` label, one `priority/` label, one `area/` label or more, and a milestone. The five issues for warmpool's egress, [#82](https://github.com/dbabi/agent-gateway/issues/82), [#83](https://github.com/dbabi/agent-gateway/issues/83), [#85](https://github.com/dbabi/agent-gateway/issues/85), [#97](https://github.com/dbabi/agent-gateway/issues/97) and [#98](https://github.com/dbabi/agent-gateway/issues/98), have no labels.
[Roadmap](Roadmap.md) lists the nine milestones, the state of each and a summary of its gate: the checks that must pass before it is done. [PLAN.md](../design/PLAN.md) and each [milestone's description](https://github.com/dbabi/agent-gateway/milestones) have the full gates.

| Label | Meaning |
|---|---|
| `type/feature` | A new component or capability. |
| `type/bug` | Something is wrong. |
| `type/chore` | Upkeep, tooling or process. |
| `type/docs` | Docs only. |
| `type/gate` | A milestone's gate fails, or a run it needs has not been done, such as the run with real keys ([#21](https://github.com/dbabi/agent-gateway/issues/21)). |
| `priority/high`, `priority/medium`, `priority/low` | Do first, do soon, do when free. |
| `blocked` | Waits on something else. |
| `needs-human` | Needs the repo owner or hardware. Agents hold no real keys, so the run with real keys is one. [PLAN.md, Needs you](../design/PLAN.md#needs-you) lists these steps, each with its time and a recommendation, and the [Roadmap](Roadmap.md#steps-only-the-repo-owner-can-take) sums them up. |

| Area label | Covers | Main paths |
|---|---|---|
| `area/gateway` | The model-API handler, key injection and the reply checks, such as the scan for a real key echoed in a reply, and the metrics | `internal/gateway`, `internal/session`, `internal/metrics` |
| `area/proxy` | The CONNECT proxy, DNS checks and pinned dialing | `internal/egress` |
| `area/schema` | The closed schemas, the policy and the replay corpus | `internal/schema` |
| `area/canary` | The canary scanner | `internal/canary` |
| `area/audit` | The audit log | `internal/audit` |
| `area/config` | The config file and the binary | `internal/config`, `cmd/agent-gateway` |
| `area/harness` | The end-to-end run, the Docker quickstart and the stand-in upstream | `scripts/`, `cmd/fake-upstream`, `examples/docker/`, `Dockerfile` |
| `area/ci` | GitHub Actions and lint | `.github/` |
| `area/docs` | The README, the wiki, the design, the threat model and the other docs | `*.md`, `docs/wiki/`, `docs/design/`, and `docs/threatmodel_test.go`, the test of the threat model |
| `area/mascot` | Yett, the mascot | `mascot/` |

The board is the GitHub project `agent-gateway` (project 5 of `dbabi`). Add each new issue to it: no workflow adds one, except a sub-issue of an issue on the board.
It is private, so only people the repo owner adds can see it.
Its Status field has five values:

| Status | Meaning |
|---|---|
| Backlog | Planned, not ready to start. |
| Ready | Can start now. |
| In progress | Someone is working on it. |
| In review | Its pull request is open. |
| Done | The issue is closed. |

No automation moves an item. Someone sets each Status by hand, Done included.

## Docs and the wiki

The wiki pages are the files in `docs/wiki/`.
Change them like code: an issue (`type/docs`, `area/docs`), a branch, `scripts/check.sh` and a pull request.
A docs change can fail `scripts/check.sh`: `go test` runs `TestThreatModel` ([#23](https://github.com/dbabi/agent-gateway/issues/23)).
`docs/wiki/Testing.md` must name, in backticks, each test that [docs/THREAT-MODEL.md](../THREAT-MODEL.md) names, and `docs/wiki/Security-Model.md`, SECURITY.md and README.md must each keep a link to THREAT-MODEL.md.
A test renamed or removed fails the check until THREAT-MODEL.md names the test that replaces it. Change THREAT-MODEL.md and the Security Model together.

- Link to another page by its file name, such as `Configuration.md`.
- Link to a repo file by its path from `docs/wiki/`, such as `../../README.md`.
- Make every relative link point to a file that exists.
- Link a measured claim to its output under `results/`. Mark a planned feature as planned, and link its issue.
- Write as agentbox's [docs standard](https://github.com/dbabi/agentbox/blob/main/docs/STYLE.md) asks: one idea per sentence, active voice, about 20 words or fewer, and no hype, superlatives or emoji. [Words used in this wiki](README.md#words-used-in-this-wiki) lists the terms.

[`.github/workflows/wiki.yml`](../../.github/workflows/wiki.yml) publishes the pages to the GitHub wiki ([#24](https://github.com/dbabi/agent-gateway/issues/24)).
It runs on each push to `main` that changes `docs/wiki/`, [`scripts/wiki-sync.py`](../../scripts/wiki-sync.py) or the workflow, and when started by hand. A merge that changes no such file does not run it.
The script makes `README.md` the wiki's Home, drops `.md` from links between pages, and turns links to other repo files into github.com URLs.
It fails on a relative link it can't turn into a page or a URL, such as one to a page that does not exist. It does not check that a linked repo file exists.
It writes `_Sidebar.md`, and a `_Footer.md` that says to edit `docs/wiki/` instead.
It replaces every page in the wiki, so an edit made in the wiki's web editor is lost at the next sync.
To see what it would publish, run it into a clone of the wiki, and push nothing: `python3 -I scripts/wiki-sync.py docs/wiki <clone> dbabi/agent-gateway`.
