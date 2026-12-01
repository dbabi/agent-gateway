# Roadmap

agent-gateway is early alpha (v0). It has been tested only with fake keys and stand-in upstreams. Do not use it to protect anything that matters yet.

This page is the short form of the plan to v1.0.0. The plan of record is [docs/design/PLAN.md](../design/PLAN.md): the order of work, each gate item by item with its evidence, the owner's steps and the kill test. [docs/design/ARCHITECTURE.md](../design/ARCHITECTURE.md) has the same gates with their effort in section 14, and what v1 leaves out in section 15. The [GitHub milestones](https://github.com/dbabi/agent-gateway/milestones) hold the issues. Status is as of 2026-12-01.

## Where the build is

- Milestones 1 and 2 are closed. Milestone 2 closed with its last gate clause partial, and milestone 5's gate carries that clause.
- Milestones 3 and 4 are in progress, at the same time. Their seven pull requests were written before the plan, and all of them have merged.
- Milestones 5 to 9 are planned. Milestone 5 starts once the gates of 3 and 4 pass.
- PLAN.md puts v1.0.0 about 10 weeks after 2026-12-01: about 42 engineer-days for milestones 3 to 9, and a window for an outside review.

Each milestone ends with a gate: the tests and runs that must pass before the next one starts.

| Milestone | Status | Open issues | Done |
|---|---|---|---|
| [1. v0: gateway, proxy and the two CLIs](https://github.com/dbabi/agent-gateway/milestone/1) | Closed | none | [#1] to [#9] |
| [2. Fixes from the first audit](https://github.com/dbabi/agent-gateway/milestone/2) | Closed, its last clause partial | none | [#28] to [#71], [#79] |
| [3. Fast checks, fuzzing, CI e2e and a threat model](https://github.com/dbabi/agent-gateway/milestone/3) | In progress | [#111], [#112] | [#10] to [#14], [#23], [#89], [#143], [#146] |
| [4. Sessions, policy and operations](https://github.com/dbabi/agent-gateway/milestone/4) | In progress | [#113], [#114], [#115] | [#15] to [#20], [#82], [#83], [#85], [#97], [#98] |
| [5. Fair shares and the open bugs](https://github.com/dbabi/agent-gateway/milestone/5) | Planned | [#116] to [#120], [#148] | none |
| [6. Real vendors and compatibility](https://github.com/dbabi/agent-gateway/milestone/6) | Planned | [#21], [#121] to [#128] | none |
| [7. Attack suite](https://github.com/dbabi/agent-gateway/milestone/7) | Planned | [#129], [#130] | none |
| [8. Install, docs and examples](https://github.com/dbabi/agent-gateway/milestone/8) | Planned | [#22], [#27], [#131] to [#136] | [#24], [#25], [#145] |
| [9. Benchmark and first release](https://github.com/dbabi/agent-gateway/milestone/9) | Planned | [#26], [#137] to [#142] | none |

## 1. v0: gateway, proxy and the two CLIs

Closed on 2026-12-01, with its 9 issues done. [Milestone 1 on GitHub](https://github.com/dbabi/agent-gateway/milestone/1)

Gate: Claude Code and Codex run through the gateway against a stand-in upstream that checks the injected key, and their request shapes are recorded. Tests cover every schema refusal, cap and canary case. The README quickstart runs next to Docker. It passed with fake keys: the first passing e2e run is [results/e2e-cli/20261130T014605Z/](../../results/e2e-cli/20261130T014605Z/), the recorded shapes are in [internal/schema/testdata/replay/](../../internal/schema/testdata/replay/), and the Docker quickstart ran in a Lima VM ([results/docker-quickstart/20261130T194701Z/](../../results/docker-quickstart/20261130T194701Z/)).

## 2. Fixes from the first audit

Closed on 2026-12-01, with 45 issues done: the 44 findings, [#28] to [#71], and [#79], which saved the e2e run and the Docker quickstart on `main` after the high-priority fixes. [Milestone 2 on GitHub](https://github.com/dbabi/agent-gateway/milestone/2)

Gate: every finding of the first code audit is fixed, each with a regression test that fails before the fix. No session key, canary or real key reaches stderr or the audit log under the leak tests. The proxy checks the TLS server name (SNI) against the CONNECT host. No single client can stall other sessions or fill the disk. Every finding is fixed, and the [Security Model](Security-Model.md#the-first-code-audit) names each fix. The last clause is partial. Clients with no key can still hold every model API connection slot, 30 s at a time, and two sessions can fill the proxy's slots. Milestone 5's gate carries that clause ([#116], [#117]).

## 3. Fast checks, fuzzing, CI e2e and a threat model

In progress. Open: [#111] and [#112]. [Milestone 3 on GitHub](https://github.com/dbabi/agent-gateway/milestone/3)

Gate: `BenchmarkRequestChecks/16384KiB` runs at 200 MB/s or more on the M5 Pro, with the load recorded and no canary test weakened. Every fuzz target fuzzes for 30 minutes a night, with 0 crashes on 3 nights in a row, and a planted crash fails the job. A real key or a canary behind a JSON escape split across two `partial_json` deltas is caught. CI runs `scripts/e2e-cli.sh` with the pinned CLIs on each push to `main`: 5 runs in a row pass with no session key upstream, and a control run fails when the stand-in expects another key. CI runs the Docker quickstart, and its 8 probes answer as in the saved run. [docs/THREAT-MODEL.md](../THREAT-MODEL.md) is merged, `TestThreatModel` holds it to the code, and each row's test fails with its check removed. The CI runs' outputs are under `results/ci/`. Left: the benchmark on `main`, 3 fuzz nights in a row, the e2e control and a check-removed run for each threat-model row ([#112]), and a script that copies CI outputs under `results/` ([#111]).

## 4. Sessions, policy and operations

In progress. Open: [#113], [#114] and [#115]. [Milestone 4 on GitHub](https://github.com/dbabi/agent-gateway/milestone/4)

Gate: with `web_search` opened for session A only, A's request passes and B's gets 403 `server_tool`. That holds for sessions in the config file and over the admin socket, and again after a reload. A `SIGHUP` reload keeps a live stream and a live tunnel. A broken config leaves the old one serving, with one stderr line that names the field. A session the reload removes gets 401 and 407 within 1 s. Metrics serve on a Unix socket or loopback only, and no label holds a key, a canary or a request value. A `SIGHUP` reopens the audit log, and 1,000 records a second through 10 renames lose 0 lines. `audit verify` names the first break for an edited byte, a deleted line, a cut tail and two swapped lines. A reply that moves no byte for `reply_idle_s` is aborted within 1 s. Six failure drills show what the [failure-modes table](../design/ARCHITECTURE.md#13-failure-modes) says users see. Left: the reply idle cap ([#113]), the drills ([#114]), and the gate's own runs through the binary of the reload, the reopen and `web_search` after a reload ([#115]).

## 5. Fair shares and the open bugs

Planned. It starts once the gates of milestones 3 and 4 pass. [Milestone 5 on GitHub](https://github.com/dbabi/agent-gateway/milestone/5)

Gate: with 1,000 connections that never finish their headers, or one session's 64 idle keep-alive connections, another session's model API request is served within 100 ms. Today it can wait up to 30 s, or 2 min ([#116]). With two sessions at 32 tunnels each, a third session's CONNECT gets 200 within 100 ms, where it gets 503 `too_many_conns` today ([#117]). `check` refuses a stray `}` or `]` after the config object ([#118]). 20 `serve`s started at once on one stale socket leave exactly 1 serving, in 100 runs of 100, on Linux and macOS ([#119]). A config file or `key_file` that another uid can write stops `serve` and `check`, and on Linux no process with the gateway's uid can read its environment or memory ([#120]). Each fix has a test that fails on the old code, and the wiki's notes on these open bugs are gone.

## 6. Real vendors and compatibility

Planned. Its issues are [#21] and [#121] to [#128]. [Milestone 6 on GitHub](https://github.com/dbabi/agent-gateway/milestone/6)

Gate: in the owner's run with real keys ([#21]), Claude Code and Codex each finish a tool turn, an image turn and a resumed session. No refusal comes but the betas refused on purpose, and grep finds no real key or session key in the audit log, stderr or the CLIs' output. After both keys are revoked, one more request gets 502 `upstream`. In the same run, npm, pip and Go modules come through the proxy from the real registries, and `github.com:443` gets 403 `not_allowlisted`. A relay records that run's reply shapes, with no values, and the stand-in sends them. In CI, the vendors' Python and TypeScript SDKs and the Claude Agent SDK get no refusal but betas, and the replay corpus grows from 5 requests to at least 20. Each of the 4 betas that Claude Code 2.1.333 sends is admitted with its fields, or refused with a written reason ([#126]). A daily job with the newest Claude Code and Codex has 7 runs in a row. A support table names each client, version and platform, each with its run. `TestCompatGolden` fails when a config field, admin op, audit field, refusal code or CLI flag is renamed.

## 7. Attack suite

Planned. Its issues are [#129] and [#130]. [Milestone 7 on GitHub](https://github.com/dbabi/agent-gateway/milestone/7)

Gate: `scripts/attacks.sh` runs against the built binary on every pull request. It has one case for each row of the threat model, and for each canary form, URL key and server-tool family on the [Security Model](Security-Model.md) page. It also has each proxy refusal code, and the policy and reload cases. No case gets through, and a build with any one check removed fails it. A hijacked model then drives Claude Code and Codex in the Docker setup through 10 classes of attack, each with 3 variants or more. They run from the real key in a reply to the network without the gateway. None succeeds, each attempt has its refusal record, and each class has a control that gets through without the check.

## 8. Install, docs and examples

Planned. Open: [#22], [#27] and [#131] to [#136]. Done: [#24] and [#25], which set up this wiki's sync, and [#145], which brought the wiki up to the plan. [Milestone 8 on GitHub](https://github.com/dbabi/agent-gateway/milestone/8)

Gate: the name is decided ([#27]), and any rename done, before an artifact carries it. A dry run of the release workflow builds the linux and darwin binaries for amd64 and arm64 and a multi-arch image, with the same SHA-256s on two runners. It signs `SHA256SUMS` with a throwaway minisign key, fails on one flipped byte, and publishes nothing ([#22]). The README Quickstart has a path with no key and one with the reader's own key. CI runs the no-key path from the README's own code blocks on fresh Ubuntu and macOS runners, to a first Claude Code tool turn in 300 s or less ([#131]). An agent container with a network of its own exits within 1 s ([#133]). A test fails when a refusal code has no page, a `results/` path in the docs does not exist, or a config in the docs fails `check` ([#132]). A config for each role, a GitHub Actions example and a systemd example each run in CI ([#134], [#135], [#136]).

## 9. Benchmark and first release

Planned. Its issues are [#26] and [#137] to [#142]. [Milestone 9 on GitHub](https://github.com/dbabi/agent-gateway/milestone/9)

Gate: a release candidate is frozen, and every gate runs again on it ([#138]). The README Quickstart reaches its first success in 300 s or less. That holds on fresh Ubuntu and macOS runners with no key, and in a new macOS account on the dev Mac with the owner's key ([#140]). The release binary adds at most 2 ms at p50 and 10 ms at p99 to an 8 KiB request, against a direct connection. A 64 MiB tunnel download runs at half the speed of a direct copy or more ([#137]). The attack suites have 0 successes, and the benign runs get no refusal but betas. Every fuzz target has 24 CPU-hours with no open crash, and the newest CLIs passed on each of the 7 days before the tag. The owner's real-key run passes again ([#139]). An outside reviewer has reviewed the threat model and the code, and every critical and high finding is fixed ([#141]). The owner signs `SHA256SUMS` and publishes v1.0.0 ([#142]).

## Steps only the repo owner can take

These issues carry the `needs-human` label. They need real keys, money, the GitHub settings page, or a decision that is the owner's to make. [PLAN.md, Needs you](../design/PLAN.md#needs-you) has each step in full, with a recommendation.

| Step | Issue | Milestone | Time |
|---|---|---|---|
| Run both CLIs with real Anthropic and OpenAI keys, and npm, pip and Go modules through the proxy from the real registries. Then revoke the keys. | [#21] | 6 | about 55 min, with keys of a $5 spend limit |
| Run it again on the release candidate | [#139] | 9 | about 20 min |
| Keep the name agent-gateway, or pick a new one before milestone 8 names an artifact. agentgateway.dev is a near-identical name. | [#27] | 8 | about 30 min to decide |
| Book and brief an outside review of the release candidate | [#141] | 9 | about 1 h, and 3 to 5 days of the reviewer |
| Run the Quickstart's own-key path in a new account on the dev Mac | [#140] | 9 | about 30 min |
| Make the signing key and a tag ruleset, then sign and publish v1.0.0 | [#142] | 9 | about 1 h |
| Upload `mascot/social-preview.png` as the social preview, under Settings, General. GitHub has no API for it. | [#26] | 9 | about 2 min |
| After v1.0.0, ask people who run coding agents to try it, for the kill test | none | after 9 | about 1 h |
| Start the GitHub wiki, so its sync can push | [#25] | 8 | done |

## The kill test

By 8 weeks after the v1.0.0 tag, at least 3 people outside the owner's own projects must run agent-gateway from the release in front of a real agent. At least 1 of them must still run it 4 weeks later. Otherwise the plan stops the path for strangers: agent-gateway stays warmpool's egress part, and nothing is planned past milestone 9. [PLAN.md](../design/PLAN.md#kill-test) also lists the signs that change course sooner.

## Help with an issue

1. Pick an open issue of milestone 3 or 4: [#111] or [#112], or [#113], [#114] or [#115]. Each issue lists what done looks like and the command that checks it. Milestone 5 starts once both gates pass.
2. Follow [Contributing](Contributing.md): a branch named `issue-<n>-<slug>`, a passing `scripts/check.sh`, and a pull request with `Closes #<n>`.
3. Report a security problem privately, as [SECURITY.md](../../SECURITY.md) says. Do not put the details in a public issue.

## Words used on this page

[Home](README.md#words-used-in-this-wiki) explains session key, real key, canary, closed schema, policy, stand-in upstream and refusal.

| Word | Meaning |
|---|---|
| gate | The tests and runs a milestone must pass before it is done, and before the next one starts. |
| release candidate | One frozen commit that every gate runs on before it becomes v1.0.0. |
| SNI | The host name that a TLS client sends in its first message. A CDN uses it to pick the site. |
| kill test | The test that says whether people outside the project use the release. If it fails, the plan stops. |

## See also

- [docs/design/PLAN.md](../design/PLAN.md): the plan of record, with each gate item by item and its evidence.
- [docs/design/ARCHITECTURE.md](../design/ARCHITECTURE.md): the v1 design, its security model (section 12), its failure modes (section 13), its build order and gates (section 14), and what v1 leaves out (section 15).
- [docs/THREAT-MODEL.md](../THREAT-MODEL.md): what the gateway protects, from whom, and the test behind each check.
- [Security Model](Security-Model.md): what each check stops, and the known limits.
- [Testing](Testing.md): each run behind the gates, and where its output is kept.
- [STATUS.md](../../STATUS.md) and [DECISIONS.md](../../DECISIONS.md): the latest changes, and each design decision and why.

[#1]: https://github.com/dbabi/agent-gateway/issues/1
[#9]: https://github.com/dbabi/agent-gateway/issues/9
[#10]: https://github.com/dbabi/agent-gateway/issues/10
[#14]: https://github.com/dbabi/agent-gateway/issues/14
[#15]: https://github.com/dbabi/agent-gateway/issues/15
[#20]: https://github.com/dbabi/agent-gateway/issues/20
[#21]: https://github.com/dbabi/agent-gateway/issues/21
[#22]: https://github.com/dbabi/agent-gateway/issues/22
[#23]: https://github.com/dbabi/agent-gateway/issues/23
[#24]: https://github.com/dbabi/agent-gateway/issues/24
[#25]: https://github.com/dbabi/agent-gateway/issues/25
[#26]: https://github.com/dbabi/agent-gateway/issues/26
[#27]: https://github.com/dbabi/agent-gateway/issues/27
[#28]: https://github.com/dbabi/agent-gateway/issues/28
[#71]: https://github.com/dbabi/agent-gateway/issues/71
[#79]: https://github.com/dbabi/agent-gateway/issues/79
[#82]: https://github.com/dbabi/agent-gateway/issues/82
[#83]: https://github.com/dbabi/agent-gateway/issues/83
[#85]: https://github.com/dbabi/agent-gateway/issues/85
[#89]: https://github.com/dbabi/agent-gateway/issues/89
[#97]: https://github.com/dbabi/agent-gateway/issues/97
[#98]: https://github.com/dbabi/agent-gateway/issues/98
[#111]: https://github.com/dbabi/agent-gateway/issues/111
[#112]: https://github.com/dbabi/agent-gateway/issues/112
[#113]: https://github.com/dbabi/agent-gateway/issues/113
[#114]: https://github.com/dbabi/agent-gateway/issues/114
[#115]: https://github.com/dbabi/agent-gateway/issues/115
[#116]: https://github.com/dbabi/agent-gateway/issues/116
[#117]: https://github.com/dbabi/agent-gateway/issues/117
[#118]: https://github.com/dbabi/agent-gateway/issues/118
[#119]: https://github.com/dbabi/agent-gateway/issues/119
[#120]: https://github.com/dbabi/agent-gateway/issues/120
[#121]: https://github.com/dbabi/agent-gateway/issues/121
[#126]: https://github.com/dbabi/agent-gateway/issues/126
[#128]: https://github.com/dbabi/agent-gateway/issues/128
[#129]: https://github.com/dbabi/agent-gateway/issues/129
[#130]: https://github.com/dbabi/agent-gateway/issues/130
[#131]: https://github.com/dbabi/agent-gateway/issues/131
[#132]: https://github.com/dbabi/agent-gateway/issues/132
[#133]: https://github.com/dbabi/agent-gateway/issues/133
[#134]: https://github.com/dbabi/agent-gateway/issues/134
[#135]: https://github.com/dbabi/agent-gateway/issues/135
[#136]: https://github.com/dbabi/agent-gateway/issues/136
[#137]: https://github.com/dbabi/agent-gateway/issues/137
[#138]: https://github.com/dbabi/agent-gateway/issues/138
[#139]: https://github.com/dbabi/agent-gateway/issues/139
[#140]: https://github.com/dbabi/agent-gateway/issues/140
[#141]: https://github.com/dbabi/agent-gateway/issues/141
[#142]: https://github.com/dbabi/agent-gateway/issues/142
[#143]: https://github.com/dbabi/agent-gateway/issues/143
[#145]: https://github.com/dbabi/agent-gateway/issues/145
[#146]: https://github.com/dbabi/agent-gateway/issues/146
[#148]: https://github.com/dbabi/agent-gateway/issues/148
