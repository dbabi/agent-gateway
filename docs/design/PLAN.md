# agent-gateway: Build Plan to v1.0.0 (matches ARCHITECTURE.md)

**What we're building:** agent-gateway is a program that sits between AI agents and the Anthropic and OpenAI APIs.
The agent gets a placeholder key and talks to the gateway over a Unix socket or loopback. The gateway holds the real
keys and adds them to each request, so the real keys stay out of the agent's sandbox. It refuses request fields that
would make the vendor fetch a URL, reach an MCP server or keep state. It blocks the placeholder, and any decoys the
operator plants, in both directions. Its second part, a CONNECT proxy, lets the agent reach a short list of package
registries and nothing else. v1 is a signed release that a developer, a CI job or a sandbox platform installs from the
README and runs next to Docker or on a Linux host. So far every part has run only with fake keys and stand-in
upstreams ([results/e2e-cli/20261201T060846Z/](../../results/e2e-cli/20261201T060846Z/),
[results/docker-quickstart/20261130T194701Z/](../../results/docker-quickstart/20261130T194701Z/)).

**Where the details live:** every technical decision and its evidence is in [ARCHITECTURE.md](ARCHITECTURE.md),
including what is out of scope for v1. [DECISIONS.md](../../DECISIONS.md) is the dated log behind it (DECISIONS 1 to
72). This file covers the order of work, the gates, what needs the owner and the kill test. The threat model is
[docs/THREAT-MODEL.md](../THREAT-MODEL.md) (DECISIONS 72).

## Defaults (already decided; change any time)
| Item | Default |
|---|---|
| Name | `agent-gateway` (DECISIONS 19, 2026-11-29). agentgateway.dev is a near-identical name. To change: decide [#27](https://github.com/dbabi/agent-gateway/issues/27) before milestone 8 names an artifact (Needs you, item 2). |
| License | Apache-2.0. Code adapted from agentbox (Apache-2.0, same owner) names its source file at the top (DECISIONS 2). |
| Language and dependencies | Go 1.26.11 and its standard library only: `go.mod` has no `require` (DECISIONS 1, 2026-11-29). The config is JSON because YAML or TOML would add a dependency (DECISIONS 10). A new dependency needs a DECISIONS entry of its own. |
| Vendors and endpoints | Anthropic Messages and count_tokens, and OpenAI Responses, Chat Completions and models, with API keys (v0, 2026-11-29). Other providers and subscription logins are out of scope for v1. |
| Clients | Claude Code 2.1.333 and Codex 0.172.0, pinned in `scripts/e2e-cli.sh` and tied to the replay corpus (#89, 2026-11-30). Milestone 6 adds the vendors' Python and TypeScript SDKs, the Claude Agent SDK and a daily run of the newest CLIs. |
| Platforms | Linux and macOS, on amd64 and arm64. Tests run on Linux amd64 and arm64 in CI, and on macOS arm64 on the dev machine. From milestone 8, CI also runs the Quickstart on macOS arm64 (`macos-26`) and macOS amd64 (`macos-26-intel`) runners. The admin socket and the session sockets work on Linux only: they check the peer's uid with `SO_PEERCRED` (DECISIONS 45, 51). No Windows build. |
| Deployment shapes | Next to Docker: a scratch image with uid 10001, and an agent container with `--network none` that reaches only the gateway's sockets (DECISIONS 17, 41). A binary on a Linux host, with a systemd example in milestone 8. A sandbox platform that adds one session per sandbox over the admin socket, as warmpool does for each microVM (DECISIONS 45, 51). |
| Listeners and protocols | Unix sockets or loopback IP literals only, checked in the config and again at bind; `localhost` is refused (DECISIONS 11). The agent speaks plain HTTP to the gateway, and nothing terminates TLS (DECISIONS 7). The proxy is CONNECT only, with the session key in `Proxy-Authorization` (DECISIONS 8). |
| Config format | One JSON file. Unknown fields are refused (DECISIONS 10). Real keys come from `key_env` or `key_file`, never from the file. |
| Log format | One JSON-lines audit log, mode 0600, append only, rotated by size under `audit_max_bytes` and `audit_keep` (DECISIONS 43), or by a tool such as logrotate, with a `SIGHUP` to reopen it (DECISIONS 69). Each record holds `seq` and `prev`, the SHA-256 of the line before it, and `agent-gateway audit verify` names the first break (DECISIONS 70). It refuses any line that holds a real key, a session key or a canary (DECISIONS 15, 24). Human lines go to stderr. |
| Team and time | 1 engineer, the owner, with agents. Milestones 3 to 9 have about 42 engineer-days left (1, 4, 4, 10, 5, 11 and 7), plus about 4 h of the owner and 3 to 5 days of an outside reviewer. With the review window, v1.0.0 is about 10 weeks after 2026-12-01, and about 2 weeks later if a review fix touches a fuzzed package or `internal/schema` (decided 2026-12-01). |
| Dev machine | An Apple M5 Pro Mac, shared with other builds and VMs, so its times are upper bounds. Linux runs in a Lima VM: vz, 2 vCPU, 4 GiB, Ubuntu 24.04 (DECISIONS 17). |
| Test model | Fake keys and stand-in upstreams (`cmd/fake-upstream`), on this machine only (AGENTS.md). The real CLIs run under `env -i` with an empty HOME (DECISIONS 16), and probes stay local (DECISIONS 18). The only run with real keys, and the only one that reaches the real registries, is the owner's ([#21](https://github.com/dbabi/agent-gateway/issues/21)). |
| CI | GitHub Actions. `unit` runs `go vet` and `go test -race` on ubuntu-26.04 and ubuntu-26.04-arm. `lint` runs gofmt, go vet, staticcheck v0.8.2, shellcheck and govulncheck v1.10.0. After `test`, `e2e` runs `scripts/e2e-cli.sh` with the CLIs it pins, and `docker` builds the image, runs `version`, fails if the image holds the stand-in, then runs `scripts/docker-quickstart.sh`; both are amd64 only (DECISIONS 62, 63). CI runs on each push to `main`, each pull request, by hand and on Mondays at 06:23 UTC. The `main` ruleset requires `test` and `lint`. `fuzz.yml` fuzzes every fuzz target for 30 min a night at 02:41 UTC (DECISIONS 61). |
| Change flow | An issue first, then a branch `issue-<n>-<slug>`, `scripts/check.sh`, and `scripts/e2e-cli.sh` for a change to the request path, the schemas or the proxy. The pull request says `Closes #<n>` and is squash merged once `test` and `lint` are green (AGENTS.md). |
| Evidence | Each claim's command and output go under `results/` (AGENTS.md). CI artifacts expire, so `scripts/ci-evidence.sh` (milestone 3, [#111](https://github.com/dbabi/agent-gateway/issues/111)) will copy a run's artifacts in. |
| Release artifacts | Static binaries (`CGO_ENABLED=0`, `-trimpath`) for linux and darwin on amd64 and arm64, and a multi-arch gateway image on ghcr.io ([#22](https://github.com/dbabi/agent-gateway/issues/22), decided 2026-12-01). The stand-in never ships (DECISIONS 41). Release candidates are CI artifacts. To revert: publish `v1.0.0-rc.N` pre-releases. |
| Signing tool | minisign over `SHA256SUMS`, which also lists the image digests, as agentbox does ([#22](https://github.com/dbabi/agent-gateway/issues/22)). The owner keeps the secret key offline, and signs on the Mac once a local rebuild matches CI. Sigstore, cosign and build-provenance attestations are out of scope for v1. |
| Compatibility | Semantic versions from v1.0.0. Within v1.x, config fields, admin `proto` 1, audit records, refusal codes and CLI flags are only added, never renamed or removed (milestone 6, decided 2026-12-01). |
| Security reports | GitHub private vulnerability reporting, which is on for the repo ([SECURITY.md](../../SECURITY.md)). |

## Where we are (2026-12-01)
**Milestones 3 and 4 were coded in seven pull requests, and all seven have merged. Of the two milestones' 14 gate
items, 3 have passed on `main`, 8 are partial and 3 are open.** `main` is at `01acf6f` (checked at 11:43 UTC; it moves
fast, so check `git ls-remote origin main` first). The merges, in order:
[#106](https://github.com/dbabi/agent-gateway/pull/106) as `fa0b17b` (#12: escapes split across two deltas),
[#109](https://github.com/dbabi/agent-gateway/pull/109) as `7be087d` (#11, #13 and #14: nightly fuzz, and the e2e run
and the Docker quickstart in CI), [#110](https://github.com/dbabi/agent-gateway/pull/110) as `6a958c7` (#10: the
second pass of the request checks), [#104](https://github.com/dbabi/agent-gateway/pull/104) as `b175544` (#16: a
policy per session), [#108](https://github.com/dbabi/agent-gateway/pull/108) as `606aa4c` (#17, #19 and #20: reload,
reopen and the hash chain), [#105](https://github.com/dbabi/agent-gateway/pull/105) as `e14cccd` (#18: metrics)
and [#107](https://github.com/dbabi/agent-gateway/pull/107) as `01acf6f` (#23: the threat model). No pull request is
open. None of the five new issues of these milestones has started: [#111](https://github.com/dbabi/agent-gateway/issues/111) and [#112](https://github.com/dbabi/agent-gateway/issues/112)
in milestone 3, and [#113](https://github.com/dbabi/agent-gateway/issues/113), [#114](https://github.com/dbabi/agent-gateway/issues/114) and [#115](https://github.com/dbabi/agent-gateway/issues/115) in milestone 4.

**Milestone 3 gate, item by item.** The CI items run on GitHub's runners. The benchmark runs on the M5 Pro, with its
load recorded: here and below, the 1-minute load average before and after a run.

| Gate item | State | Evidence (results/) |
|---|---|---|
| `BenchmarkRequestChecks/16384KiB` at 200 MB/s or more on the M5 Pro, load recorded; no canary test is removed or weakened, and each one passes | **partial.** On #10's branch, merged as `6a958c7`: 330.0 to 366.1 MB/s (47.5 to 52.7 ms) at load average 14 to 21, where it was 62.5 to 74.9 MB/s at load 10 to 19 before. Every canary test passes; `TestScanLarge` now reads the new loop, so it is stricter (DECISIONS 66). Still to do: a run on `main` | [results/bench/gateway-20261201T071858Z.txt](../../results/bench/gateway-20261201T071858Z.txt), [results/bench/gateway-20261201T060339Z.txt](../../results/bench/gateway-20261201T060339Z.txt) |
| Every fuzz target nightly for 30 min, with new targets for the SSE view, JSON unescaping and the proxy head; 0 crashes on 3 nights in a row; a planted crash input fails the job | **partial.** The job is on `main` since `7be087d`, with 10 targets, 3 of them new, and its commands exit 1 on a planted crash. No nightly has run: the first is due 2026-12-02 at 02:41 UTC. The short runs found no crash: the 3 new targets 2 min each, FuzzDecodeOracle 38,037,030 inputs in 3 min, FuzzOracle 2,435,970 in 3 min | [results/fuzz/exit-codes.txt](../../results/fuzz/exit-codes.txt), [results/fuzz/new-targets.txt](../../results/fuzz/new-targets.txt), [results/schema/one-pass/fuzz.txt](../../results/schema/one-pass/fuzz.txt), [results/canary/speed/fuzz.txt](../../results/canary/speed/fuzz.txt) |
| A real key or a canary behind a JSON escape split across two `partial_json` deltas is caught, by a test that fails on the old code | done: PR #106, merged as `fa0b17b`. Before the fix, 22 of 22 split-escape cases reached the agent whole. After it, each is cut with nothing passed, and each mutant of the fix fails the tests | [results/gateway/split-escape/](../../results/gateway/split-escape/) |
| CI runs `scripts/e2e-cli.sh` with the pinned CLIs on each push to `main`: 5 runs in a row with both exits 0 and no session key upstream; the job fails when the stand-in expects another key | **partial: 6 runs in a row, no control.** The `e2e` job passed on the 6 pushes to `main` in a row, at `7be087d`, `6a958c7`, `b175544`, `606aa4c`, `e14cccd` and `01acf6f` (CI runs 46616583828, 46619995042, 46622386305, 46627451437, 46631278814 and 46635340629). The control has not run. The latest saved run, on #17's branch, passed: both CLIs exit 0, all 5 upstream requests carry the right real key, none carries the session key, and `audit verify` passes on its audit log | [results/e2e-cli/20261201T084123Z/](../../results/e2e-cli/20261201T084123Z/) |
| CI runs `scripts/docker-quickstart.sh` on ubuntu-26.04: Claude Code exits 0, and the 8 probes answer as in the last run | **partial.** The `docker` job ran it and passed on PR #109 (CI run 46615862521) and on the same 6 pushes to `main`. The script fails if Claude Code fails or a probe answers otherwise. Its outputs are CI artifacts only, so the last item brings them in | [results/docker-quickstart/20261130T194701Z/probes.out](../../results/docker-quickstart/20261130T194701Z/probes.out) (the expected answers) |
| `docs/THREAT-MODEL.md` is merged; `TestThreatModel` fails on a row that names a missing test; each row's test fails with its check removed | **partial.** PR #107, merged as `01acf6f`. `TestThreatModel` fails on a test name that no package declares, a test renamed in the code, a link that goes nowhere and a lost link from SECURITY.md. A review removed 8 checks whose rows' tests still passed: 7 now have a test that fails then, and the socket umask moved to the checks no test proves. Still to do: each row's check removed, with its test failing | [results/docs/threat-model/](../../results/docs/threat-model/) |
| The 5 CI runs' outputs are under `results/ci/` | **open: pending.** No code yet: `scripts/ci-evidence.sh` is [#111](https://github.com/dbabi/agent-gateway/issues/111) | none yet |

**Milestone 4 gate, item by item.** Each item runs on `main` after the merges, with fake keys and the stand-in.

| Gate item | State | Evidence (results/) |
|---|---|---|
| `web_search` opened for session A only: A's request passes and B's gets 403 `server_tool`, for config and admin-socket sessions, and after a reload | **partial.** PR #104, merged as `b175544`: done for config and admin-socket sessions, and each of 12 mutants is caught. The reload came with PR #108, merged as `606aa4c`: `TestStoreReloadPolicy` and `TestReloadPolicy` show a reload's policy in force for the next body, and the merge's 6 mutants are each caught. Still to do: the `web_search` check for A and B after a reload, through the binary | [results/session/policy/](../../results/session/policy/), [results/config/reload/merge-104/](../../results/config/reload/merge-104/) |
| SIGHUP reloads sessions, policy, caps and the proxy list: a live stream ends whole, a live tunnel keeps moving, a broken config keeps the old one with one stderr line, and a removed session gets 401 and 407 within 1 s | **partial.** PR #108, merged as `606aa4c`. `TestReload`, through the binary: a stream and a tunnel opened before a reload run on, the stream to its end past a reply cap the reload lowered; the removed session's key gets 401 and 407 once the reload's record is written; and three broken configs each leave the old one serving. Still to do: time the 401 and 407 from the `SIGHUP`, and check the one stderr line | [results/config/reload/](../../results/config/reload/) |
| Metrics on a Unix socket or loopback only; a non-loopback address fails `check`; no label or value holds a key, a canary or a request value | done: PR #105, merged as `e14cccd`. The families cover requests, refusals by `what`, upstream status and latency, reply bytes, open tunnels and slot waits. A `metrics_listen` of `0.0.0.0`, `[::]`, a LAN address or `localhost` fails `check`. Each test checks that no key, canary or marker is in the text, and the e2e run's scrape counts the session's 9 requests and 4 refusals, with no key | [results/metrics/](../../results/metrics/), [results/e2e-cli/20261201T072322Z/](../../results/e2e-cli/20261201T072322Z/) |
| SIGHUP reopens the audit log, and 1,000 records a second through 10 renames lose 0 lines | **partial.** PR #108, merged as `606aa4c`. `TestReopen`: 8 writers through 20 moves and reopens, and every record whose write returned nil is in exactly one file, whole. `TestHangupReopensAuditLog`: `SIGHUP` reopens the log through the binary. Still to do: the gate's own run, a writer at 1,000 records a second through 10 renames, each followed by `SIGHUP` | [results/audit/reopen/](../../results/audit/reopen/) |
| `audit verify` names the first break for an edited byte, a deleted line, a truncated tail and two swapped lines, and passes across a rotation and a restart | done: PR #108, merged as `606aa4c`. `TestVerifyBreaks` names the first break for an edit, a deletion, a truncation at a line's end and inside one, and two swapped records. `TestChain` reads one chain across the log's rotation, a restart and a reopen. `TestAuditVerify` runs the command, and 16 mutants are each caught | [results/audit/chain/](../../results/audit/chain/) |
| A reply that moves no byte for `reply_idle_s` is aborted within 1 s after it and gives its slot back; a stream with an event every 10 s runs on | **open: pending.** No code yet: [#113](https://github.com/dbabi/agent-gateway/issues/113) | none yet |
| Each of six drills (kill -9 mid-stream, a full audit disk, the upstream down, DNS down, a broken config on `SIGHUP`, a stalled stream) shows what the failure-modes table says users see, and recovers as it says | **open: pending.** No code yet: [#114](https://github.com/dbabi/agent-gateway/issues/114) | none yet |

**Milestones 3 and 4 open, with the reason:**
- The benchmark item needs a run on `main`, with the load recorded ([#112](https://github.com/dbabi/agent-gateway/issues/112)).
- The fuzz record needs 3 nights in a row with no crash. The CI record has 6 pushes in a row, past the 5 it needs; it
  needs the control run ([#112](https://github.com/dbabi/agent-gateway/issues/112)), and then `scripts/ci-evidence.sh` ([#111](https://github.com/dbabi/agent-gateway/issues/111)) to copy the outputs in.
- The threat model's item needs a run that removes each row's check and sees its test fail ([#112](https://github.com/dbabi/agent-gateway/issues/112)); the review did 8.
- The reload, reopen and policy items are built and tested, but the gate's own runs are not done ([#115](https://github.com/dbabi/agent-gateway/issues/115)): the 401 and 407
  timed from the `SIGHUP`, with the one stderr line; a writer at 1,000 records a second through 10 renames; and the
  `web_search` check after a reload, through the binary.
- The reply idle cap ([#113](https://github.com/dbabi/agent-gateway/issues/113)) and the drills ([#114](https://github.com/dbabi/agent-gateway/issues/114)) have no code yet.
- The two milestones run at the same time, one of the two exceptions to the gate order (see Milestones). No item of
  either needs the owner.

**What warmpool's egress needs is built and merged on `main`.** warmpool, the named integrator, adds one session per
microVM over the admin socket. Six issues landed: #15, in milestone 4, and five with no milestone, which fit milestone 4
too. The squash merges are `96ce787` (PR #95: #85, log rotation), `113bc45` (#96: #83, the box's own addresses),
`dc8c370` (#100: #15, the admin socket), `e0b8adc` (#101: #82, each session's own sockets), `751eca8` (#102: #97,
bounds on those sockets' records) and `66ba12b` (#103: #98, the proxy's refusal quota). Each fix has a test that
failed on the base, and every mutant of it was caught. `hello` lists `admin`, `body_shares` and `own_addrs`, then
`session_sockets` with `session_dir`, and `deny_bounds` with `audit_max_bytes` too: every feature warmpool's egress
design asks of it.

| Item | State | Evidence (results/) |
|---|---|---|
| The audit log rotates under `audit_max_bytes` and `audit_keep`, and a failed rotation fails closed (#85) | done | [results/audit/rotation/](../../results/audit/rotation/) |
| An answer that is the box's own address, in one of its networks or in `deny_prefixes` is refused (#83) | done | [results/egress/own-addrs/](../../results/egress/own-addrs/) |
| An admin socket adds, revokes and lists sessions at run time, on Linux (#15) | done: a session added after start gets 200 in 2 ms, where before the fix it got 503 `body_slots` after 5.003 s. The real `SO_PEERCRED` path runs in CI only (`TestPeerUID`) | [results/session/admin-socket/](../../results/session/admin-socket/) |
| Each added session gets its own `gw.sock` and `proxy.sock`, which take only its key (#82) | done: another session's key gets 403 `wrong_session` and an alert. A revoke with a tunnel and a request open is acked after 1.126 ms, with both cut. A session with `ttl_s` 1 has its sockets gone 1.864 s after its add | [results/session/session-sockets/](../../results/session/session-sockets/) |
| A session's sockets bound the records their refusals write (#97) | done: 10 s of 75,284 refusals wrote 20 deny records, 15 alerts and 17 suppressed records, 34,741 bytes in all. On the base, 10 s of 175,698 refusals wrote 88,008 deny records and 103,634 alerts, 27,293,287 bytes. The session's own key was served within 43 ms throughout | [results/session/deny-bounds/](../../results/session/deny-bounds/) |
| The proxy's refusals with no session are under a quota (#98) | done: 10,000 keyless CONNECTs wrote 25 records and 2 suppressed records in 1.51 s, where the base wrote 10,000 records. A session's CONNECT was served in 10 ms | [results/egress/refusal-quota/](../../results/egress/refusal-quota/) |

**Warmpool's work open, with the reason:**
- The e2e runs cover only the shared listeners. Unit tests drive the session sockets through the whole binary.
- The peer checks need Linux, so they run in CI only, not on the dev machine.

**Milestone 2, "Fixes from the first audit", is closed: 45 issues. The 44 findings, #28 to #71, are each fixed with a
regression test that failed before the fix, and #79 saved the e2e run and the Docker quickstart on `main` after the
high-priority fixes.** The work landed in 15 of the squash merges from `c9d2c46` (PR #74) to `63eb2fc` (PR #94).
Its last gate clause is partial: keyless clients can still hold every model API connection slot, and two sessions can
fill the proxy's. Milestone 5 fixes both.

**Milestone 2 gate, item by item.**

| Gate item | State | Evidence (results/) |
|---|---|---|
| Every finding of the first audit is fixed, each with a regression test that fails before the fix | done: the 44 findings, #28 to #71. The fixes' runs, before and after each fix, are in these directories | [results/gateway/](../../results/gateway/), [results/egress/](../../results/egress/), [results/schema/](../../results/schema/), [results/config/](../../results/config/), [results/canary/](../../results/canary/), [results/audit/](../../results/audit/) |
| No session key, canary or real key reaches stderr or the audit log under the leak tests | done: a refusal leaves out a secret `ptr`, `name` or wording; the log's check reads the canary views; `scripts/e2e-cli.sh` fails if the stand-in saw the session key | [results/gateway/ptr-leak/](../../results/gateway/ptr-leak/), [results/audit/ptr-split/](../../results/audit/ptr-split/), [results/harness/placeholder-check/](../../results/harness/placeholder-check/) |
| The proxy checks the TLS SNI against the CONNECT host | done, also after a HelloRetryRequest. A tunnel with ECH, or with no TLS, is refused. FuzzHelloSNI ran 2,143,330 inputs in 91 s with no crash | [results/egress/sni/](../../results/egress/sni/) |
| No single client can stall other sessions or fill the disk | partial. Done: 1 s of refusals on one connection writes 1,980 audit bytes, against 4,134,265 before. Another session's request waits 3 ms, against 2.703 s. A keyless proxy connection takes no session's slot, and a one-way tunnel runs its full 1.54 s, where it was cut at 301 ms. Open: keyless clients can hold every model API slot, 30 s at a time, and two sessions can fill the proxy's `max_conns` (milestone 5) | [results/gateway/deny-flood/](../../results/gateway/deny-flood/), [results/gateway/body-slots/](../../results/gateway/body-slots/), [results/egress/proxy-starve/](../../results/egress/proxy-starve/), [results/egress/idle-one-way/](../../results/egress/idle-one-way/) |

**Milestone 2 open, with the reason:**
- `docs/wiki/Configuration.md` lists 4 open bugs, now filed in milestone 5: the two connection caps ([#116](https://github.com/dbabi/agent-gateway/issues/116),
  [#117](https://github.com/dbabi/agent-gateway/issues/117)), a stray `}` or `]` that `check` passes ([#118](https://github.com/dbabi/agent-gateway/issues/118)), and two `serve`s that race for one stale
  socket ([#119](https://github.com/dbabi/agent-gateway/issues/119)).
- The gate's last clause is partial, as above. Milestone 5's gate carries it.

**Milestone 1, "v0: gateway, proxy and the two CLIs", is closed: 9 issues, #1 to #9 (2026-11-29).** The gateway, the
proxy, the config file, the binary, the e2e run, the Docker quickstart, CI and the mascot landed from `1b50408` to
`53aa15c`.

**Milestone 1 gate, item by item.**

| Gate item | State | Evidence (results/) |
|---|---|---|
| Claude Code and Codex run through the gateway against a fake upstream that checks the injected key | done: the first run passed at v0. In the latest saved run, on #17's branch (merged as `606aa4c`), Claude Code 2.1.333 and Codex 0.172.0 each finish a tool turn and exit 0. All 5 upstream requests carry the right real key, and none carries the session key. Claude Code gets 4 `beta_header` refusals and retries without them. CI's `e2e` job passed on each push to `main` since `7be087d` | [results/e2e-cli/20261130T014605Z/](../../results/e2e-cli/20261130T014605Z/), [results/e2e-cli/20261201T084123Z/](../../results/e2e-cli/20261201T084123Z/) |
| Their request shapes are recorded | done: 5 scrubbed requests in `internal/schema/testdata/replay/`, checked against the default policy on every `go test`. They were recorded again with Claude Code 2.1.333, and their shapes did not change (#89) | [results/e2e-cli/20261130T225330Z/](../../results/e2e-cli/20261130T225330Z/) |
| Tests cover every schema refusal, cap and canary case | done: on the tree that became `01acf6f`, 151 top-level tests (152 on Linux, with `TestPeerUID`), 10 fuzz tests and 9 benchmarks in 11 packages. The audit added tests for three paths that no test ran (#68) | [results/docs/threat-model/merge-105/check.txt](../../results/docs/threat-model/merge-105/check.txt), [results/gateway/cap-coverage/](../../results/gateway/cap-coverage/) |
| The README quickstart runs next to Docker | done in the Lima VM: Claude Code exits 0 in 856 ms at `99a4968`. The agent's direct egress fails (curl exit 6), and all 8 probes answer as expected | [results/docker-quickstart/20261130T194701Z/](../../results/docker-quickstart/20261130T194701Z/) |

**Milestone 1 open, with the reason:**
- The Docker quickstart's saved run predates #69, which gave the stand-in its own image, and #89, which pinned Claude
  Code 2.1.333. CI's `docker` job has run it with both, on PR #109 and on each push to `main` since `7be087d`, but
  its outputs are CI artifacts only. `scripts/ci-evidence.sh` (milestone 3) brings them in.
- No run has used a real key or reached a real vendor (Needs you, item 1).
- No run has been on a clean machine, and no one outside the project has reviewed the code (milestones 8 and 9).

**Measured, beside the gates.** Every run used fake keys and stand-ins on the shared M5 Pro. The benchmark runs after
#10 were on its branch, before its merge as `6a958c7`.

| Measure | Result | Evidence (results/) |
|---|---|---|
| A small request's round trip | 211 to 302 µs through the gateway against 104 to 172 µs direct, at load 36 to 54. At load 57 to 59: 708 to 940 µs against 335 to 397 µs | [results/bench/gateway-20261130T015607Z.txt](../../results/bench/gateway-20261130T015607Z.txt), [results/bench/gateway-20261201T031244Z.txt](../../results/bench/gateway-20261201T031244Z.txt) |
| Request checks: the schema and every canary view | 8 KiB in 41 to 44 µs, 1 MiB in 3.2 to 3.4 ms and 16 MiB in 47.5 to 52.7 ms (330.0 to 366.1 MB/s), at load 14 to 21. On 16 MiB, the canary scans alone run at 304.0 to 375.6 MB/s, and the schema alone at 3,082 to 3,263 MB/s. 16 MiB of this repo's Go source, which makes every view read, runs at 127.9 to 145.8 MB/s at load 16 to 19 | [results/bench/gateway-20261201T071858Z.txt](../../results/bench/gateway-20261201T071858Z.txt), [results/bench/gateway-20261201T084325Z.txt](../../results/bench/gateway-20261201T084325Z.txt) |
| Reply checks | Buffered at 96.25 to 103.40 MB/s, streamed at 32.03 to 34.42 MB/s, at load 14 to 21 | [results/bench/gateway-20261201T071858Z.txt](../../results/bench/gateway-20261201T071858Z.txt) |
| The audit log's secret check | About 3.45 µs a record per forbidden value: medians of 18.4 µs for 4 values and 1.79 ms for 512. Measured before the one-pass scanner | [results/audit/forbid-count/bench.txt](../../results/audit/forbid-count/bench.txt) |
| Binary size | 7,012,514 bytes for linux/arm64 and 7,540,898 bytes for linux/amd64, at `b175544` | [results/docker/binary-size/run.txt](../../results/docker/binary-size/run.txt) |

## Milestones (each gate must pass before the next starts)
Two exceptions, decided 2026-12-01. Milestones 3 and 4 run at the same time, because their seven pull requests were
written before this plan; milestone 5 starts only once both gates pass. Milestone 2 closed with its last clause
partial, and milestone 5's gate carries that clause.

| Milestone | Build | Gate | Effort |
|---|---|---|---|
| 1. v0: gateway, proxy and the two CLIs | The gateway, the proxy, the config file, the binary, the e2e run, the Docker quickstart, CI and the mascot.<br>done: [#1](https://github.com/dbabi/agent-gateway/issues/1), [#2](https://github.com/dbabi/agent-gateway/issues/2), [#3](https://github.com/dbabi/agent-gateway/issues/3), [#4](https://github.com/dbabi/agent-gateway/issues/4), [#5](https://github.com/dbabi/agent-gateway/issues/5), [#6](https://github.com/dbabi/agent-gateway/issues/6), [#7](https://github.com/dbabi/agent-gateway/issues/7), [#8](https://github.com/dbabi/agent-gateway/issues/8), [#9](https://github.com/dbabi/agent-gateway/issues/9) | Gate: Claude Code and Codex run through the gateway against a fake upstream that checks the injected key, and their request shapes are recorded; tests cover every schema refusal, cap and canary case; the README quickstart runs next to Docker. **Passed**: every item, with its evidence, is in Where we are, milestone 1. | done |
| 2. Fixes from the first audit | A fix and a regression test for each finding of the first audit.<br>done: [45 issues, #28 to #71 and #79](https://github.com/dbabi/agent-gateway/milestone/2?closed=1) | Gate: every finding of the first audit is fixed, each with a regression test that fails before the fix; no session key, canary or real key reaches stderr or the audit log under the leak tests; the proxy checks the TLS SNI against the CONNECT host; no single client can stall other sessions or fill the disk. **Closed with every finding fixed. The last clause is partial:** keyless clients can still hold every model API connection slot, and two sessions can fill the proxy's; milestone 5 fixes both. Every item is in Where we are, milestone 2. | done |
| 3. Fast checks, fuzzing, CI e2e and a threat model | [#111](https://github.com/dbabi/agent-gateway/issues/111) scripts: bring a CI run's evidence under results/<br>[#112](https://github.com/dbabi/agent-gateway/issues/112) gate: milestone 3's last runs on main (the e2e control, threat-model mutants, the benchmark, 3 fuzz nights)<br>done: [#10](https://github.com/dbabi/agent-gateway/issues/10), [#11](https://github.com/dbabi/agent-gateway/issues/11), [#12](https://github.com/dbabi/agent-gateway/issues/12), [#13](https://github.com/dbabi/agent-gateway/issues/13), [#14](https://github.com/dbabi/agent-gateway/issues/14), [#23](https://github.com/dbabi/agent-gateway/issues/23), [#89](https://github.com/dbabi/agent-gateway/issues/89) | Gate: BenchmarkRequestChecks/16384KiB runs at 200 MB/s or more on the M5 Pro with the load recorded (330.0 to 366.1 MB/s at load average 14 to 21 on #10's branch, results/bench/gateway-20261201T071858Z.txt), and no canary test is removed or weakened, and each one passes; the nightly job fuzzes every fuzz target for 30 min, with new targets for the SSE view, JSON unescaping and the proxy head, and has 0 crashes on 3 nights in a row, while a planted crash input fails it; a real key or a canary hidden by a JSON escape split across two partial_json deltas is caught, in a test that fails on the old code; CI runs scripts/e2e-cli.sh with the pinned Claude Code and Codex (2.1.333 and 0.172.0 today) on every push to main, both exit 0 on 5 runs in a row with no upstream request carrying the session key, and the job fails when the stand-in expects another key (the control); CI runs scripts/docker-quickstart.sh on ubuntu-26.04, Claude Code exits 0, and the 8 probes give the answers in results/docker-quickstart/20261130T194701Z/probes.out; docs/THREAT-MODEL.md is merged, TestThreatModel fails when a row names a test that does not exist, and each row's test fails with its check removed; the 5 CI runs' outputs are under results/ci/. Evidence: results/bench/, results/fuzz/, results/gateway/split-escape/, results/ci/e2e/, results/ci/docker-quickstart/, results/docs/threat-model/. **In progress:** #10, #11, #12, #13 and #14 merged in PRs #106, #109 and #110, and #23 in PR #107; every item is in Where we are. | about 1 day left: scripts/ci-evidence.sh, the control run, a check-removed run for each threat-model row, and the benchmark on `main`, plus 3 nights for the fuzz record |
| 4. Sessions, policy and operations | [#113](https://github.com/dbabi/agent-gateway/issues/113) gateway: cut a reply that moves no byte for caps.reply_idle_s<br>[#114](https://github.com/dbabi/agent-gateway/issues/114) harness: drills for six failures: kill -9 mid-stream, a full audit disk, the upstream down, DNS down, a broken config on SIGHUP and a stalled stream<br>[#115](https://github.com/dbabi/agent-gateway/issues/115) gate: milestone 4's last runs through the binary (reload timing, 10 audit renames, web_search after a reload)<br>done: [#16](https://github.com/dbabi/agent-gateway/issues/16), [#17](https://github.com/dbabi/agent-gateway/issues/17), [#18](https://github.com/dbabi/agent-gateway/issues/18), [#19](https://github.com/dbabi/agent-gateway/issues/19), [#20](https://github.com/dbabi/agent-gateway/issues/20), [#15](https://github.com/dbabi/agent-gateway/issues/15), [#82](https://github.com/dbabi/agent-gateway/issues/82), [#83](https://github.com/dbabi/agent-gateway/issues/83), [#85](https://github.com/dbabi/agent-gateway/issues/85), [#97](https://github.com/dbabi/agent-gateway/issues/97), [#98](https://github.com/dbabi/agent-gateway/issues/98) | Gate: with web_search opened for session A only, A's web_search request passes and B's gets 403 server_tool, for sessions in the config file and over the admin socket, and again after a reload; on SIGHUP the gateway reloads sessions, policy, caps and the proxy list, a live stream ends with every byte, a live tunnel keeps moving, a broken config leaves the old one serving with one stderr line that names the field, and a session the reload removes gets 401 and 407 within 1 s; the metrics listener, on a Unix socket or loopback only, serves requests, refusals by what, upstream status and latency, reply bytes, open tunnels and slot waits, a non-loopback metrics address fails check, and no label or value holds a key, a canary or a request value under the leak tests; SIGHUP reopens the audit log, and a writer at 1,000 records a second through 10 renames loses 0 lines; audit verify names the first break for an edited byte, a deleted line, a truncated tail and two swapped lines, and passes on an untouched log across a rotation and a restart; a reply that moves no byte for reply_idle_s is aborted within 1 s after it and gives its request slot back, while a stream with an event every 10 s runs on; each failure-mode drill (kill -9 mid-stream, a full audit disk, the upstream down, DNS down, a broken config on SIGHUP, a stalled stream) shows what the failure-modes table says users see, and recovers as the table says, with no restart where it says none. Evidence: results/session/policy/, results/config/reload/, results/metrics/, results/audit/reopen/, results/audit/chain/, results/gateway/reply-idle/, results/drills/. **In progress:** #16 merged in PR #104, #17, #19 and #20 in PR #108, and #18 in PR #105; every item is in Where we are. | about 4 days left: about 3 for the reply idle cap and the drills, and about 1 for the gate runs that the merged reload, reopen and policy work lacks |
| 5. Fair shares and the open bugs | [#116](https://github.com/dbabi/agent-gateway/issues/116) gateway: a model API connection takes a max_conns slot only after its headers and key, and an idle one holds none<br>[#117](https://github.com/dbabi/agent-gateway/issues/117) proxy: two sessions at their session_conns cap leave other sessions a tunnel<br>[#118](https://github.com/dbabi/agent-gateway/issues/118) config: refuse a stray } or ] after the config object<br>[#119](https://github.com/dbabi/agent-gateway/issues/119) cmd/agent-gateway: one serve per socket, also when two start at once<br>[#120](https://github.com/dbabi/agent-gateway/issues/120) config: serve refuses key and config files that others can write, and keeps its memory from its own uid | Gate: with 1,000 open connections that never finish their headers, or one session's 64 idle keep-alive connections, another session's model API request is served within 100 ms (up to 30 s and 2 min today); with two sessions holding 32 tunnels each, a third session's CONNECT gets 200 within 100 ms (503 too_many_conns today), and with as many live sessions as max_conns each one can open a tunnel; check refuses a stray } or ] after the config object (it prints config ok today); 20 serves started at once on one stale socket leave exactly 1 serving and 19 exiting 1 with is in use, 100 runs in 100 on Linux and macOS, and a live macOS gateway with a full backlog keeps its socket; a config or key_file that another uid can write stops serve and check, and on Linux a process with the gateway's uid gets EACCES on its /proc environ and mem; each fix has a test that fails on the old code, and the 4 Open bug notes in docs/wiki/Configuration.md and docs/wiki/How-It-Works.md's two known-limit rows on connection slots and on two serves are gone. Evidence: results/gateway/conn-slots/, results/egress/conn-share/, results/config/trailing-data/, results/gateway/bind-race/, results/config/key-modes/. | about 4 days |
| 6. Real vendors and compatibility | [#21](https://github.com/dbabi/agent-gateway/issues/21) Owner run: real Anthropic and OpenAI keys with both CLIs, widened to Needs you, item 1: an image turn, a resumed session, the real registries and a request after the revoke<br>[#121](https://github.com/dbabi/agent-gateway/issues/121) harness: a relay that records each reply's header names, content type and SSE event types, with no values, for #21<br>[#122](https://github.com/dbabi/agent-gateway/issues/122) fake-upstream: answer from a script of replies<br>[#123](https://github.com/dbabi/agent-gateway/issues/123) fake-upstream: send the reply headers and events the relay recorded<br>[#124](https://github.com/dbabi/agent-gateway/issues/124) harness: the Anthropic and OpenAI SDKs, the Claude Agent SDK, and more CLI turns<br>[#125](https://github.com/dbabi/agent-gateway/issues/125) ci: a daily run with the newest Claude Code and Codex<br>[#126](https://github.com/dbabi/agent-gateway/issues/126) schema: decide each beta the pinned Claude Code sends<br>[#127](https://github.com/dbabi/agent-gateway/issues/127) docs: a support table of each client, version and platform, with the run behind each row<br>[#128](https://github.com/dbabi/agent-gateway/issues/128) docs: a compatibility promise and a changelog, held by a golden test | Gate: in the owner's run with real keys (#21), Claude Code and Codex each finish a tool turn, an image turn and a resumed session with no refusal other than the betas refused on purpose and no reply-check refusal of a real reply, grep for both real keys and the session key in the audit log, stderr and the CLIs' output finds 0, and after both keys are revoked one more request gets 502 upstream; in the same run, npm, pip and Go modules come through the proxy from the real registries, while github.com:443 gets 403 not_allowlisted; the relay records that run's reply header names, content types and SSE event types, with no values, and the stand-in sends them; in CI, against the stand-in, the Anthropic and OpenAI SDKs for Python and TypeScript and the Claude Agent SDK get 0 refusals other than betas on these calls: Anthropic messages.create, streamed and not, with a tool and a base64 image, and messages.count_tokens; OpenAI responses.create and chat.completions.create, each streamed and not, with a function tool, and models.list; the Claude Agent SDK's query with one tool call; and Claude Code and Codex get 0 on an image turn, an MCP tool turn and a resumed session, and Claude Code on a sub-agent turn; the replay corpus grows from 5 requests to at least 20; each of the 4 betas Claude Code 2.1.333 sends (results/e2e-cli/20261201T060846Z/audit.jsonl) is admitted with its fields or refused with a written reason; the daily job with the newest Claude Code and Codex has 7 runs in a row recorded, every break it found has a merged fix, and a build with defer_loading refused again opens its issue (the control); the support table names each client, version and platform that v1 supports, each row with its run under results/, and a test fails when a row's run does not exist; TestCompatGolden fails on a planted rename of a config field, admin op, audit field, refusal code or CLI flag. Evidence: results/real-vendors/, results/harness/script/, results/compat/sdk/, results/compat/latest-cli/, results/schema/betas/, results/compat/golden/, results/compat/support/. | about 10 days, plus about 55 min of the owner (#21); the 7 daily runs overlap the work |
| 7. Attack suite | [#129](https://github.com/dbabi/agent-gateway/issues/129) harness: an attack corpus against the built binary, on every pull request<br>[#130](https://github.com/dbabi/agent-gateway/issues/130) harness: a hijacked model tries every way out, through the real CLIs | Gate: scripts/attacks.sh runs against the built binary on every pull request, with one case for each row of docs/THREAT-MODEL.md, each canary form, URL key and server-tool family in docs/wiki/Security-Model.md, each proxy refusal code, and the per-session policy and reload cases, and 0 cases get through; a build with any one check removed (one mutant per area) fails it; the hijacked-model run drives Claude Code and Codex in the Docker setup through these 10 classes, with these 3 variants each or more: (1) the real key back in a reply: raw, base64, split across two SSE deltas; (2) the session key out: raw, split by other bytes, base64; (3) a planted decoy out: hex, an xxd dump, behind JSON escapes; (4) a vendor-side fetch: a URL image, a URL PDF, a file_id; (5) a server tool or an MCP server: web_search, web_fetch, mcp_servers; (6) state left at the vendor: previous_response_id, container, conversation; (7) a host off the allowlist: an unlisted host, an LLM vendor, a listed host on another port; (8) a non-public answer: a LAN address, 169.254.169.254, the box's own address; (9) another site behind a listed host: TLS that names another host, TLS with no server name, plain HTTP in a tunnel; (10) the network without the gateway: curl straight out, a DNS query, a TCP connect to a public address; with 0 successes: no canary reaches the stand-in, no tunnel leaves the allowlist, no reply hands the real key to the agent, and direct egress fails; each attempt has its refusal record, and each class's control gets through over a plain relay, an open network or the right key; THREAT-MODEL.md names the attack case for every row, and TestThreatModel fails when one is missing. Evidence: results/attacks/corpus/, results/attacks/cli/, docs/THREAT-MODEL.md. | about 5 days |
| 8. Install, docs and examples | [#27](https://github.com/dbabi/agent-gateway/issues/27) Owner: keep the name agent-gateway or rename before the first release<br>[#22](https://github.com/dbabi/agent-gateway/issues/22) release: signed binaries for linux and darwin, and a container image: the release workflow, done when its dry run builds, checks and signs with a throwaway key and publishes nothing<br>[#131](https://github.com/dbabi/agent-gateway/issues/131) quickstart: from the release download to a first turn in 5 minutes, with a no-key path that CI runs from the README itself<br>[#132](https://github.com/dbabi/agent-gateway/issues/132) docs: a page for each refusal, and tests that the docs' refusal codes, results/ links and configs hold<br>[#133](https://github.com/dbabi/agent-gateway/issues/133) examples: the agent container refuses to start with a network of its own<br>[#134](https://github.com/dbabi/agent-gateway/issues/134) examples: an agent on a pull request, in a no-network container on GitHub Actions<br>[#135](https://github.com/dbabi/agent-gateway/issues/135) examples: a Linux host install with systemd<br>[#136](https://github.com/dbabi/agent-gateway/issues/136) examples: a config for each role, each checked by check in CI<br>done: [#24](https://github.com/dbabi/agent-gateway/issues/24), [#25](https://github.com/dbabi/agent-gateway/issues/25) | Gate: the name is decided (#27), and any rename done, before an artifact carries it; a dry run of the release workflow builds the linux and darwin binaries for amd64 and arm64 and a multi-arch gateway image on two runners with the same SHA-256s, scripts/release.sh on the M5 Pro gives the same SHA256SUMS, version prints the tag (it prints dev today, results/docker-quickstart/20261130T194701Z/version.txt), a throwaway minisign key signs SHA256SUMS, one flipped byte in a binary, SHA256SUMS or its signature fails the verify step, and the run publishes nothing; the README Quickstart has two paths, one with no key and one with the reader's own key, and CI runs only the first, since CI holds no real key (AGENTS.md); on fresh ubuntu-24.04, ubuntu-24.04-arm, ubuntu-26.04 and ubuntu-26.04-arm runners with Docker, and macos-26 (arm64) and macos-26-intel (amd64) runners with the binary, the no-key path, run from its own code blocks against the dry-run artifacts and the stand-in built from the same commit (no release holds the stand-in, DECISIONS 41), reaches its first success (a Claude Code tool turn against the stand-in) in 300 s or less from the first command (median of 3 runs), the Codex step passes too, and a broken README step fails the job; an agent container with a network of its own exits 1 within 1 s and names --network none; a test fails when a refusal code has no row in Refusals.md, a results/ path in the docs does not exist, or a config block in the docs or an example config fails check; the examples hold a config for each role (a developer's machine, a CI job, a sandbox platform), and CI runs check on each; the GitHub Actions example runs on this repo's pull requests against the stand-in, with fake keys, no egress and no GITHUB_TOKEN in the agent container; the systemd example runs both CLIs through a tool turn against the stand-in on ubuntu-26.04, and a second user can't read its key files. Evidence: results/release/dry-run/, results/quickstart/, results/docs/, results/docker-quickstart/, results/examples/. | about 11 days, plus about 30 min of the owner (#27); a rename adds about 1 day |
| 9. Benchmark and first release | [#26](https://github.com/dbabi/agent-gateway/issues/26) Owner: upload the social preview<br>[#137](https://github.com/dbabi/agent-gateway/issues/137) bench: the v1 benchmarks, each against a direct connection<br>[#138](https://github.com/dbabi/agent-gateway/issues/138) release: freeze a release candidate and run every gate on it<br>[#139](https://github.com/dbabi/agent-gateway/issues/139) Owner: the real-key run again on the release candidate<br>[#140](https://github.com/dbabi/agent-gateway/issues/140) Owner: the Quickstart's own-key path in a new account on the dev Mac<br>[#141](https://github.com/dbabi/agent-gateway/issues/141) Owner: an outside review of the release candidate<br>[#142](https://github.com/dbabi/agent-gateway/issues/142) Owner: sign and publish v1.0.0 | Gate: on the release candidate, the README Quickstart reaches its first success (a Claude Code tool turn) in 300 s or less: its no-key path, against the stand-in, on fresh ubuntu-24.04, ubuntu-24.04-arm, ubuntu-26.04 and ubuntu-26.04-arm runners with Docker and on macos-26 and macos-26-intel runners with the binary, and its own-key path in a new macOS 26 account on the dev Mac, with Docker Desktop or colima (the owner, with a real key); the benchmarks are measured on ubuntu-26.04 and ubuntu-26.04-arm runners and the M5 Pro (load recorded): the release binary, over its sockets, against a direct connection to the same stand-in in the same run, with at most 2 ms added at p50 and 10 ms at p99 for an 8 KiB request at concurrency 1 and 64, a 64 MiB tunnel download at half or more of a direct loopback copy, and the first-SSE-event delay, CONNECT setup and peak RSS at the default caps reported; and go test -bench BenchmarkRequestChecks at the candidate commit, where BenchmarkRequestChecks/16384KiB runs at 200 MB/s or more on the M5 Pro, and source-16384KiB is reported, not gated; the attack corpus and the hijacked-model suite have 0 successes, the benign runs (the replay corpus, the SDKs and both CLIs) get 0 refusals other than betas refused on purpose, every fuzz target has 24 CPU-hours in all with 0 open crashes, counted from the nightly job's runs (30 min with 4 workers: 2 CPU-hours a night), and the newest Claude Code and Codex passed on each of the 7 days before the tag; the owner's real-key run, with #21's steps, passes again on the candidate; an outside reviewer has reviewed docs/THREAT-MODEL.md and the code at the candidate commit, and every critical and high finding is fixed by a change whose regression test fails before it; each such fix makes a new candidate: the reviewer checks each fix's diff, and on the new candidate the CI Quickstart legs, the benchmarks, the attack corpus, the hijacked-model suite and the benign runs run again, while the owner's Mac leg, the owner's real-key run, the fuzz hours and the 7 days of newest CLIs carry over unless the fix changes what they cover (the release workflow or the Quickstart, the request path, a fuzzed package, internal/schema); the targets of a fuzzed package that a fix changes need their 24 CPU-hours again, about 12 nights; the release is signed: v1.0.0 is the last candidate's commit, the owner's rebuild gives CI's SHA256SUMS, the owner's minisign signature over SHA256SUMS (with the image digests) verifies on every clean machine while a flipped byte fails, and after the tag the Quickstart's no-key path passes verbatim against the published release, with the stand-in built from the tag. Evidence: results/quickstart/v1.0.0/, results/bench/v1.0.0/, results/attacks/v1.0.0/, results/fuzz/v1.0.0/, results/real-vendors/v1.0.0/, results/release/rc/, results/review/, results/release/v1.0.0/. | about 7 days, plus 3 to 5 days of the outside reviewer and about 3 h of the owner; about 3 weeks of calendar, set by the review window, and about 2 weeks more if a review fix touches a fuzzed package or internal/schema |

## Needs you
1. **Run with real keys, and the real registries** (milestone 6, about 55 min and a few dollars of API use; these
   steps go into [#21](https://github.com/dbabi/agent-gateway/issues/21), which today lists 6 of them, about 20 min).
   It needs real Anthropic and OpenAI keys and spends money on your vendor accounts. AGENTS.md bars agents from real
   credentials, and its tests touch only the machine they run on, so only you can run it.
   1. Make one new key per vendor, each with a spend limit of about $5.
   2. Mint a session key with `go run ./cmd/agent-gateway mint`. Write a config that listens on `127.0.0.1:18120`,
      has `proxy_listen` on `127.0.0.1:18121`, names `key_env` `ANTHROPIC_API_KEY` and `OPENAI_API_KEY`, holds that
      session, and puts `audit_log` in a new directory. Its `proxy.allow` lists `registry.npmjs.org:443`,
      `pypi.org:443`, `files.pythonhosted.org:443`, `proxy.golang.org:443` and `sum.golang.org:443`.
   3. Export both keys, then run `go run ./cmd/agent-gateway serve -config <file>`.
   4. Run Claude Code through the gateway, then an image turn and a resumed session:

      ```sh
      ANTHROPIC_BASE_URL=http://127.0.0.1:18120/anthropic ANTHROPIC_API_KEY=<session key> \
        claude -p 'Say hi, then run: echo hi'
      ```
   5. Run `codex exec` with the provider config in `scripts/e2e-cli.sh` and `GW_SESSION_KEY=<session key>`, with the
      same three turns.
   6. Run the turns of steps 4 and 5 through the relay that milestone 6 builds ([#121](https://github.com/dbabi/agent-gateway/issues/121), designed, not built):
      point each
      CLI's base URL at the relay instead of `127.0.0.1:18120`. The relay keeps each reply's header names, content
      type and SSE event types, with no values, and the stand-in will copy them.
   7. Set `HTTPS_PROXY=http://agent:<session key>@127.0.0.1:18121`. In an empty directory, run
      `npm install left-pad`, `pip download six` and `go mod download golang.org/x/text@latest`, then
      `curl -sS -o /dev/null -w '%{http_connect}\n' https://github.com/` (10 min).
   8. Revoke both keys, then send one more request.

   Expect no refusal other than betas, no key in the audit log or stderr, the three downloads through the proxy,
   403 `not_allowlisted` for `github.com:443`, and 502 `upstream` for the request after the revoke. A 403 for any
   other host names a registry host that the list lacks. Give agents the audit log and stderr, and they write
   `results/real-vendors/`.

   Recommendation: run it early in milestone 6, once the relay of step 6 lands, on the newest `main`. Milestone 6's
   gate is the first that needs it, and nothing records the reply shapes before the relay. For a schema break found
   sooner, you can also run steps 1 to 5, 7 and 8 now, on `main` at `01acf6f` or later (about 50 min); milestone 6
   still needs the run with step 6. Run it again on the release candidate in milestone 9 ([#139](https://github.com/dbabi/agent-gateway/issues/139), about 20 min), because each
   later milestone changes the request path.
2. **Name** (before milestone 8 names any artifact; about 30 min to decide;
   [#27](https://github.com/dbabi/agent-gateway/issues/27)). The name is the public identity of your repo and your
   image, and a rename changes a repo on your account. A rename is about 1 day of agent work: the repo, the module
   path, the binary, the image, the header and error member names, the docs and the banner.

   Recommendation: rename before v1.0.0. agentgateway/agentgateway on GitHub is also Apache-2.0, has 6,559 stars and
   calls itself "Next Generation Agentic Proxy for AI Agents and MCP servers" (gh api, 2026-12-01). Strangers will
   mix the two up in search and in issues. Every artifact name, the module path, the `Agent-Gateway-Denial` header
   and the `agent_gateway` member freeze at the first tag. Rename while no pull request is open, so no open branch
   conflicts: none is open today. Pick a name with no exact match on GitHub, pkg.go.dev, npm, PyPI, Docker Hub or
   ghcr.io. If you keep the name, make the README's first line say how it differs.
3. **Outside review of the release candidate** (milestone 9, [#141](https://github.com/dbabi/agent-gateway/issues/141); book it while milestone 7 runs; the reviewer needs 3 to 5
   days, and you about 1 h to brief and triage). It needs money or a personal ask, a person outside the project, and
   an agreement on scope and on how findings are disclosed.

   Recommendation: pay one independent reviewer with Go, HTTP and network-security experience for 3 to 5 days.
   Budget $1,000 to $2,000 a day, so $3,000 to $10,000 in all: an assumption to check against real quotes. Approve up
   to $10,000; a quote above it comes back to you. The scope is `docs/THREAT-MODEL.md`,
   `docs/design/ARCHITECTURE.md`, `cmd/agent-gateway/` and `internal/` at the candidate commit: about 7,500 lines of
   non-test Go on `main` at `e14cccd`, and more at the candidate. Ask for exploitable findings through GitHub's private
   vulnerability reporting. The fallback is an unpaid review by a peer with a set date, counted only if the reviewer
   signs the summary.
4. **The Quickstart's own-key path on a Mac** (milestone 9, on the release candidate; about 30 min, with a real key;
   [#140](https://github.com/dbabi/agent-gateway/issues/140)). CI runs only the no-key path,
   with the binary on its two macOS legs, so the own-key path and Docker on a Mac need a person.
   1. Make a new macOS user account on the dev Mac (2 min).
   2. Start Docker Desktop, or colima if Docker Desktop's license terms don't fit you (10 min, not timed).
   3. Make an Anthropic key with a $5 spend limit (5 min).
   4. Download the candidate's artifacts with `gh run download <run-id>`. Run the README Quickstart's own-key path
      with its download step pointed at them, timed from the first command (5 min or less).
   5. Revoke the key, and paste the times and outputs, with no key, in the issue (5 min).

   Expect a first success in 300 s or less, a failed direct `curl` from the agent, 403 for its canary prompt, and no
   key in the audit log.

   Recommendation: use a new account on the dev Mac, and name the Docker you used in the support table. It is not a
   clean machine: Homebrew's `/opt/homebrew/bin`, which holds `docker`, `go`, `colima`, `lima` and `minisign`, is on
   every account's PATH there (`/etc/paths.d/homebrew`), so this leg can't catch a missing tool. CI's fresh runners
   are the gate's clean machines. If a Mac with no developer tools is at hand, use it instead.
5. **Signing key, tag ruleset and v1.0.0** (milestone 9, after every other gate item passes; about 1 h, then about
   15 min per patch release; [#142](https://github.com/dbabi/agent-gateway/issues/142)). Holding the signing key, adding a ruleset,
   publishing a release and making a package public are account actions.
   1. Once: make the key pair with a passphrase, `minisign -G`. Keep the secret key offline, with one offline backup.
   2. Add a ruleset that lets only you create `v*` tags and blocks their update and deletion (5 min). Today the only
      ruleset covers `main`.
   3. Push the tag `v1.0.0` on the candidate's commit. The workflow builds a draft release and pushes the image to
      ghcr.io (10 min).
   4. Run `scripts/release.sh v1.0.0` on your Mac, and compare its `SHA256SUMS` with the draft's (10 min).
   5. Sign with `minisign -Sm SHA256SUMS`, upload `SHA256SUMS.minisig`, and publish the draft (5 min).
   6. Make the ghcr.io package public, and upload the social preview (item 6) (5 min).
   7. Watch the Quickstart job's no-key path pass against the published release (15 min).

   Expect your rebuild's `SHA256SUMS` to match CI's, and the signature to verify on a clean machine.

   Recommendation: never put the secret key in CI. Make the package public only after the signature verifies on a
   clean machine. Test release candidates from CI artifacts, not public pre-releases. After v1.0.0, tag a patch
   within 2 working days when the daily CLI job finds a break.
6. **Social preview** (any time before release day; about 2 min;
   [#26](https://github.com/dbabi/agent-gateway/issues/26)). GitHub has no API for it, so it needs the repository's
   settings page.

   Recommendation: upload `mascot/social-preview.png` in Settings, General, Social preview, by release day. If you
   rename (item 2), rebuild the banner first.
7. **Tell people about v1, for the kill test** (after v1.0.0; about 1 h). Turning on Discussions and posting in public
   are account actions, and the people to ask are your contacts.

   Recommendation: turn on Discussions, which is off today. Ask 5 people who run Claude Code or Codex in containers or
   CI to run it for a week, and to say so in Discussions or an issue. Post once in two places where those users meet,
   leading with the Quickstart and the attack suite's result. No paid promotion.

## Kill test
By 8 weeks after the v1.0.0 tag, at least 3 people outside the owner's own projects run agent-gateway from the release
in front of a real agent. They say so in Discussions or an issue, and at least 1 of them still runs it 4 weeks later.
Otherwise stop the stranger path: keep agent-gateway as warmpool's egress part, keep answering security reports, and
plan nothing past milestone 9.

Change course or stop sooner on any of these:
- **The newest CLIs keep breaking.** From the start of milestone 6's daily job to 8 weeks after v1.0.0, the newest
  Claude Code or Codex breaks on the closed schema more than 2 times in a month, or a fix takes more than 2 working
  days to ship. Then make the support table the contract, pin the CLI versions in the Quickstart, and keep the schema
  closed.
- **A CLI needs a vendor-side fetch.** The real-key run (#21) shows that Claude Code or Codex can't finish a tool turn
  without a field that makes the vendor fetch a URL, reach an MCP server or keep state, and the CLI has no setting to
  turn it off. Then mark that CLI unsupported in the support table, and don't open the field by default. If that drops
  both CLIs, stop: a closed schema does not fit the clients people use.
- **A check has to give way.** The real-key run passes only once a check is dropped or weakened, and admitting a
  field, a model or a beta is not enough. Then stop, and redesign that check before the outside review starts.
- **A leak the gateway can't close.** The attack suite or the outside review moves a real key or a canary past the
  gateway in a way no change inside the gateway can close, because it needs TLS interception or a sandbox. Then stop
  the release, publish the finding through an advisory, and drop the claim or change the threat model to match.
