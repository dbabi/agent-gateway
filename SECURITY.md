# Security policy

agent-gateway is early alpha (v0). It has been tested only with fake keys and stand-in upstreams. Do not use it to
protect anything that matters yet.

## Reporting a vulnerability

Report security problems privately. Do not put any details in a public issue.

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**, or go straight to `https://github.com/dbabi/agent-gateway/security/advisories/new`.

What the gateway protects, from whom, the test that proves each check, and its known limits are in the
[threat model](docs/THREAT-MODEL.md). [README.md](README.md) and [DECISIONS.md](DECISIONS.md) have the detail. A report
that finds a way past one of the stated limits is still welcome. Examples: a request shape that makes a vendor fetch a
URL, a canary or real-key encoding the scanners miss, or a proxy target that reaches a non-public address.
