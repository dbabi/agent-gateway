# Agent instructions

These rules apply to Codex, Claude and every other agent working in this repository.

## Changes

1. Every change starts with a GitHub issue.
2. Branch from `main` as `issue-<n>-<slug>`. Never push to `main`.
3. Run `scripts/check.sh` (gofmt, go vet, go test -race, shellcheck). It must pass.
4. A change to the request path, the schemas or the proxy also runs `scripts/e2e-cli.sh`. If the replay corpus
   changes, record it again with `scripts/e2e-cli.sh -record`.
5. Open a pull request with `Closes #<n>` in the body.
6. Merge only when the `test` and `lint` jobs are green. Squash merge.

## Rules

- Every listener binds a Unix socket or a loopback IP literal. No exceptions in code, tests or examples.
- No real credentials anywhere: fake keys and stand-in upstreams only. Tests touch only this machine.
- Never put a key, a session key or a canary value in a log, an audit record, an error message or a test fixture
  that is committed.
- A claim that something works or is fast keeps its command and output under `results/`.
- Code adapted from agentbox names its source file at the top.
