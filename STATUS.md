# Status

Updated 2026-12-01. v0 is done and public at https://github.com/dbabi/agent-gateway. CI (unit on amd64 and arm64, lint,
docker build and the Docker quickstart, #14, and `scripts/e2e-cli.sh` on Linux with the pinned CLIs, #13) runs on
every push, and the `main` ruleset requires `test` and `lint`. A nightly workflow fuzzes every fuzz test for 30 minutes
(#11). The 12 high-priority findings of the first audit (#28 to #39) are fixed (PRs #74 to #78), and so are the medium-priority #41 to #50, #51 (caps past
their most are refused), #52 (a second `serve` no longer takes a running gateway's socket), #53 (shutdown keeps its
10 s budget with every connection slot held), #55, #56 and #57 (`scripts/e2e-cli.sh -record` records only a passing
run), each with a regression test that failed before its fix, and so are #40 and #54. Of the low-priority ones, #68 is
fixed: the value-count cap, a wait for a full body slot and the proxy's refusal when its audit log is down each have a
test now (`results/gateway/cap-coverage/`). So is #69: the gateway image holds the gateway alone, and the stand-in has
a build target of its own. So is #71: `scripts/e2e-cli.sh` fails if the stand-in saw the session key in any request
(`results/harness/placeholder-check/`). So are #62 (`FuzzValidate` fuzzes the default policy) and #63 (a tool search
item must say who ran it, and a recorded Codex search turn pins both search items). So are #64 (a DNS lookup is
rooted, so no search domain answers for it), #65 (a listener named twice is refused) and #66 (`check` refuses a config
that cannot serve), each with a regression test that failed before its fix, and #70 (each `TestParseRefuses` case is
refused for its own reason). So are #58 (the body slots bound the canary scans), #59 (each vendor gets only its own
beta header) and #60 (a body that can't be read gets 400 and a record, and an upstream error that quotes a secret
stays off stderr), each with a regression test that failed before its fix, and the test gaps #61 (the reply tests
cover both vendors, and every line of the reply relay) and #67 (`TestCaps` needs its 408, and a stream outlives the
body timeout). No other finding is open in
[milestone 2](https://github.com/dbabi/agent-gateway/milestone/2). #98, found while testing #85, is fixed too: the
proxy's refusals with no session, such as a 407 to a CONNECT with no key, are under the model API's quota on refusals
before a session, so a flood of them no longer turns the audit log over (`results/egress/refusal-quota/`). Of what
warmpool's egress needs, #85, #83, #15, #82 and #97 are done: the audit log rotates under `audit_max_bytes` and
`audit_keep`, so its size is bounded (`results/audit/rotation/`); a DNS answer that is one of the box's own addresses,
in the network of one of its global addresses, or in the new `deny_prefixes` is refused (`results/egress/own-addrs/`);
on Linux, an admin socket adds, revokes and lists sessions while the gateway runs (`results/session/admin-socket/`,
`results/audit/forbid-count/bench.txt`); with `session_dir`, each session added there gets its own two sockets, which
take only its key (`results/session/session-sockets/`); and those sockets bound the records their refusals and alerts
write (`results/session/deny-bounds/`). Its `hello` lists `admin`, `body_shares` and `own_addrs`, then `session_sockets`
with `session_dir`, and `deny_bounds` with `audit_max_bytes` too: every feature warmpool's egress design asks of it.
Of milestone 3, #12 is fixed: the joined stream view decodes a JSON escape split across two `partial_json` deltas,
and holds the events while one is open (`results/gateway/split-escape/`).
Its review's two fixes: a clean stream with a split escape must arrive whole, before its end, and a Chat call's name
repeated beside each arguments delta no longer splits them (`results/gateway/review-fixes/12-mutants.txt`).
Of milestone 4, #15, #82 and #97 are done (above), and so is #16: a session in the config file, or one added over the
admin socket, may name one of the config's `policies`, and every other session gets `policy`
(`results/session/policy/`).
Of the operations work, #17, #19 and #20 are done: a `SIGHUP` reloads the config file's sessions, the policy each
names, the default policy, caps and proxy allowlist, while live streams and tunnels run on and the admin socket's
sessions stay (`results/config/reload/`), and it first reopens the audit log, so logrotate can rotate it with no lost
line (`results/audit/reopen/`); and the audit records are hash-chained, across rotation and reopen, and
`agent-gateway audit verify` reports the first break (`results/audit/chain/`).
Of milestone 5, #18 is done too: with `metrics_listen`, a Unix socket or loopback, the gateway serves Prometheus metrics,
and no label holds a key, a canary or a request value (`results/metrics/`).
Of milestone 6, #23 is done: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) names the assets, the attackers and their
goals, the trust boundaries, the tests that prove each check, the checks no test proves yet, and the known limits, and
`TestThreatModel` fails if it names a test that does not exist (`results/docs/threat-model/`).
Work is tracked in issues and on the project board; the wiki is synced from `docs/wiki`.

## What works (each item measured, with evidence under results/)

- **Claude Code 2.1.332 and Codex 0.172.0 through the gateway**, against `cmd/fake-upstream`, which checks the
  injected key. Both CLIs ran a tool turn and exited 0, and all 4 upstream requests carried the real key. The first
  run with the script's check that no request carried the session key (#71), on the branch for #85, passed:
  `results/e2e-cli/20261201T032018Z/`.
  Evidence: `scripts/e2e-cli.sh` and `results/e2e-cli/20261130T014605Z/`; again on main 99a4968, after the
  high-priority fixes: `results/e2e-cli/20261130T194608Z/`. Every run there was on macOS: CI's `e2e` job (#13) runs
  the script on Linux, with Claude Code from npm and Codex from its GitHub release at the pinned versions, and keeps
  each run as the CI run's artifact. No CI run of it has happened yet. Its key check deletes every run file that holds
  a key, not just the first (`results/ci/key-scrub/e2e.txt`).
- **The replay corpus** (`internal/schema/testdata/replay/`, 5 scrubbed requests) passes the default policy on every
  `go test`. `TestReplayPins` ties it to the CLI versions pinned in `scripts/e2e-cli.sh`, and checks that CI's `e2e`
  job reads its pins there (`results/ci/e2e/`).
- **Tests cover every schema refusal, cap and canary case**: URL image and PDF (both vendors), `mcp_servers`,
  `container`, `previous_response_id`, `background`, file ids, server tools (both vendors, inside Codex namespaces,
  search results and `tool_choice.tools`, state named in an allowed one's config, and each family's blocks and items on
  a later turn), unknown fields and betas (with the vendor's wording), models, `max_tokens`, bad JSON, depth, value
  count, encodings, body and gunzipped-body caps, read timeout, reply caps (buffered and streamed), per-session request
  and tunnel caps, bodies checked at once (a second body waits for the slot), the box-wide connection cap, and listener
  limits. Canaries are tested raw, split, split across numbered lines (`cat -n`, `nl`, `grep -n` with context lines), in
  `xxd` (`-e` too) and `hexdump -C` dumps (also after a piped command), base64, hex, JSON-escaped (also with the escape
  split across two `partial_json` deltas), in a forwarded header, in a tool input, in a reply body, and in a stream, and
  behind each JSON escape that can change its hex. The one-pass scanner is fuzzed against the one it replaced
  (`results/canary/one-pass/`, `results/canary/speed/`), and so is the one-pass JSON decode
  (`results/schema/one-pass/`). The real key is tested reflected in a body, base64, hex, the other forms the canary
  scan reads, a header (its name too, and split across two), split across SSE events, and JSON-escaped with the escape
  split across two deltas. A buffered reply that is not UTF-8, which an SDK could read as UTF-16, is refused, and so is
  a type with another charset. The audit log is checked for secret values, and an audit failure fails closed, in the
  gateway and in the proxy. The log rotates at its size cap, and a rotation that fails fails closed too
  (`results/audit/rotation/`). Run `scripts/check.sh` (`results/check-20261130.txt`).
- **The Docker quickstart from README.md, measured in a Lima VM**: Claude Code in a `--network none` container reached
  the stand-in only through the gateway's sockets, and the proxy and gateway probes all answered as expected. Re-run
  on main 99a4968 with the SNI check (#36): TLS that names the allowlisted host passes, plain HTTP in a tunnel is
  refused (`not_tls`). Evidence: `scripts/docker-quickstart.sh` and `results/docker-quickstart/20261130T194701Z/`. The VM was deleted afterwards. To run it again:
  `limactl start --name agent-gateway scripts/vm/lima.yaml`, then the command at the top of the script. It is due a
  run: since #69 the stand-in runs from its own image (`docker build --target fake-upstream`), which no run has built.
  CI's `docker` job now runs the script after each push and on each pull request, on the runner's own Docker (#14),
  and keeps its output as the CI run's artifact. No CI run of it has happened yet. Its key check does the same, and
  runs again at the script's exit, however it ends (`results/ci/key-scrub/docker.txt`).
- **Sessions at run time, over the admin socket** (Linux, #15): a session is added with the caller's key, listed,
  served on the model API and the proxy, and refused at once after its revoke or its TTL. No added key reaches the
  audit log, and a peer outside `admin_uids` gets no reply. Evidence: `results/session/admin-socket/` (#15's tests, six
  mutants each caught, a session added after start got 503 `body_slots` before the fix), and an e2e run on the branch,
  `results/e2e-cli/20261201T033306Z/`. The real `SO_PEERCRED` path runs in CI only (`TestPeerUID`, Linux).
- **Each added session's own sockets** (Linux, #82): with `session_dir`, a session's add makes its `gw.sock` and
  `proxy.sock` before it is acked. They take only that session's key, one request per connection, from a peer in
  `relay_uids`. Another session's key or canary, also a revoked one, gets 403 `wrong_session` and an alert record; any
  other key gets 401 or 407. A revoke unlinks both and cuts their tunnel and request in flight before its ack, in about
  1 ms. Evidence: `results/session/session-sockets/` (the new tests failed on the base, where any live key worked on any
  listener; 12 mutants each caught) and the e2e run `results/e2e-cli/20261201T044512Z/`, which covers the shared
  listeners only: the session sockets are tested by the unit tests, through the whole binary.
- **Deny bounds on each session's sockets** (#97): the records of its refusals, and their DENY lines, come 10 at once
  and then 1 a second, and its alerts, `wrong_session` alerts and canary refusals, as many again, apart, so 401s can't
  hide a key replay or an exfiltration attempt. A suppressed record a second counts the rest. 10 s of flood on one
  session's sockets, about 75,000 refusals, wrote 20 deny records, 15 alerts and 17 suppressed records, where the base
  wrote 88,008 records and 103,634 alerts, and the session's own key was served within 43 ms throughout. Evidence:
  `results/session/deny-bounds/` (12 mutants each caught) and the e2e run `results/e2e-cli/20261201T053639Z/`, which
  covers the shared listeners only.
- **Fuzzing** (#11): ten fuzz tests. Three are new with #11, for the SSE view (`FuzzSSEText`), JSON unescaping
  (`FuzzUnescapeJSON`) and the proxy's request head (`FuzzProxyHead`), and one with #10, for the one-pass JSON decode
  (`FuzzDecodeOracle`). Each of #11's three caught a mutant of the code it fuzzes, and fuzzed for 2 minutes on 4
  workers with no crash (`results/fuzz/`). `.github/workflows/fuzz.yml` fuzzes every one for 30 minutes a night from
  the last night's corpus: a crash fails the run and uploads its input. Its first nightly run is still to come. The
  review of #11 found two holes its fuzzers could not see, now fixed: a stream line behind a BOM, which Claude Code
  reads and the view did not, so a key split around one reached it whole, now cuts the stream; and a proxy refusal
  whose target spells a key keeps its record, without the target. Each fuzzer now fails on its hole
  (`results/fuzz/review/`).
- **A policy per session** (#16): `policies` names more policies, each whole, with the checks `policy` gets. A config
  session names one by `policy`, and so does a `session.add`; every other session gets `policy`. With the default
  closed, web_search and web_fetch's beta pass for a session whose policy opens them and are refused for the others,
  and a session's zero policy refuses what an open default allows. Evidence: `results/session/policy/` (the new tests
  failed on the base, where one policy covered every session; 12 mutants each caught, the 4 that drop a field of the
  parsed policy since `TestParsePolicies` checks every field). No e2e run covers it: the CLIs' runs use the default
  policy only.
- **Config reload on `SIGHUP`** (#17): the file's sessions, the policy each names, the default policy, the proxy
  allowlist and the caps but `max_conns` and `session_sockets_conns` apply to what starts after it. A stream and a
  tunnel opened before it run on, the stream past the reply cap the reload lowered, and a session added over the admin
  socket is served throughout, on its own sockets too. The policy, a session's own too, applies to every body that is
  in after it, and a request whose session ended while its body came is refused before the vendor gets it. A file
  that is no JSON, changes `max_conns`, or names the added session is refused whole, and so is one that changes
  `policies`, which takes a restart. Evidence: `results/config/reload/` (`TestReload` timed out waiting for the reload
  on the base; 16 mutants each caught; the review's fixes, 10 mutants each caught, `review-fixes.txt`; the merge with
  #16, 6 mutants each caught, `merge-104/`) and the e2e run `results/e2e-cli/20261201T084123Z/`, which sends no
  `SIGHUP`, and whose audit log `audit verify` reads as one chain. Limit: a reload that replaces a leaked key lets the
  streams and tunnels it opened run on, so the FAQ's steps restart `serve` too.
- **The audit log reopens on `SIGHUP`** (#19), for logrotate: 8 writers wrote through 20 moves and reopens, with the
  log's own rotation on and off, and every record whose write returned nil was in exactly one file, whole; the files
  the log rotated itself stayed under its cap. A reopen that can't open the file fails every record until it can.
  Through the whole binary, the records after the `SIGHUP`, its reload's first, go to the new file. Evidence:
  `results/audit/reopen/` (on the base, no file came back at the path in 5 s; 7 mutants each caught).
- **A hash chain over the audit log** (#20): each record holds a `seq` and the SHA-256 of the line before it, across
  the log's own rotation, a reopen and a restart, and `agent-gateway audit verify` reads the files oldest first and
  names the first break: an edited record, a removed one, records swapped, a file cut at a line's end and then written
  again, a file cut inside a line, a missing old file. A record a full disk cuts short is cut off the file, so the
  next one is whole. It costs about 85 bytes and 0.8 us a record. Evidence: `results/audit/chain/` (on the base the
  records hold no chain and there is no `audit verify`; 16 mutants each caught; `bench.txt`; the review's fixes, 10
  mutants each caught, `review-fixes.txt`). Limits: the chain has no key, so whoever can write the files can write a
  new one. A start goes on from the files as it finds them, so a change made while the gateway is stopped shows only
  on stderr, where its `audit: opened` line does not repeat the `audit: closed` line of the stop before.
- **Prometheus metrics** (#18): with `metrics_listen`, a Unix socket or loopback, `GET /metrics` gives Prometheus's text
  format: requests, refusals by `what` (every one, also those a quota keeps out of the audit log, and each stream cut
  after its 200, by its alert's reason), upstream answers by status with a histogram of the time to their head, reply
  bytes, open tunnels, waits for a body slot, and each live session's requests, refusals and tunnels by its name. A test
  puts the session key, a decoy and a marker in a request's path, query, key, beta, model and body, and in a CONNECT's
  key, host and TLS server name, and no label may hold one or leave its closed set. A scrape checks a session's name
  against the audit log only after the forbidden values change, so scrapes in a loop take no lock that requests wait on:
  with 64 live sessions and 128 tombs, one scrape took 5.3 to 7.1 ms before and takes 78 to 120 µs now. Evidence:
  `results/metrics/` (the tests on the base, where four packages don't build and the binary refuses `metrics_listen`;
  after the fix; the review's fixes before and after in `review/`; 23 mutants each caught) and the e2e run
  `results/e2e-cli/20261201T072322Z/`, whose scrape counts the session's requests and refusals as its audit records do.
- **Benchmarks** (`scripts/bench.sh`, `results/bench/`): about 0.1 ms added per small request. Request checks of a
  16 MiB body that still holds an escape after one JSON decode, so gets a third scan
  ([#32](https://github.com/dbabi/agent-gateway/issues/32)), run at 330 to 366 MB/s on a host at load average 14 to
  21, past the 200 MB/s that [#10](https://github.com/dbabi/agent-gateway/issues/10) asks for, and 4.4 to 5.9 times as
  fast as before (62.5 to 74.9 MB/s at load 10 to 19): the JSON is decoded in one pass, and each canary view reads the
  body in a loop of its own (DECISIONS 66, `results/bench/gateway-20261201T071858Z.txt`, `results/canary/speed/`).

## Next (in priority order)

1. **Run against the real vendors**, once the owner provides keys. Everything so far used fake keys and stand-ins.

## Blocked / for the owner

- **Social preview**: upload `mascot/social-preview.png` in Settings, General
  ([#26](https://github.com/dbabi/agent-gateway/issues/26)); GitHub has no API for it.
- **Real keys**: the run with real vendor keys ([#21](https://github.com/dbabi/agent-gateway/issues/21)).
- **Name**: agentgateway.dev is an existing project with a near-identical name. Keep the name or rename before
  publishing?
- **KVM**: nested virtualization works here. The Lima VM (vz, `nestedVirtualization: true`) had `/dev/kvm`. This
  project needs no KVM run, so none are queued for the x86 PC.
