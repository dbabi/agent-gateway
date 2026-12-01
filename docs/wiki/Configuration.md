# Configuration

agent-gateway is early alpha (v0). It has been tested only with fake keys and stand-in upstreams. Do not use it to protect anything that matters yet.

agent-gateway reads one JSON config file.
Both `agent-gateway check` and `agent-gateway serve` take its path as `-config`.
This page lists every field, with its type, its default and the check that refuses a bad value.

- The file is one JSON object. An unknown field is refused, so a misspelled field cannot pass unseen.
- Real keys never go in the file. Each upstream names an environment variable or a file that holds its key.
- `check` and `serve` run the same checks. `serve` starts only when they all pass.

## Status

| Part | State |
|---|---|
| The config file and the checks on this page | Built, with unit tests in [internal/config/config_test.go](../../internal/config/config_test.go). [Testing](Testing.md) has the results. |
| Changing the config while the gateway runs | Built: `SIGHUP` reloads the sessions, the policy each names, their caps, the default policy, the proxy allowlist and most caps, with no live stream or tunnel cut ([#17](https://github.com/dbabi/agent-gateway/issues/17)). See [Reload on `SIGHUP`](#reload-on-sighup). Everything else takes a restart, `policies` too. |
| A policy per session | Built: [`policies`](#policies) names more policies, and a session in the config file, or one the admin socket adds, may name one of them ([#16](https://github.com/dbabi/agent-gateway/issues/16)). Every other session gets `policy`. |
| Sessions added while the gateway runs, with a time limit | Built, on Linux: the [admin socket](#the-admin-socket) adds, revokes and lists sessions, each with an optional TTL ([#15](https://github.com/dbabi/agent-gateway/issues/15)). Added sessions live in memory only. |
| Sockets of each added session's own, which take only its key | Built, on Linux: with [`session_dir`](#session-sockets-session_dir-and-relay_uids), each session the admin socket adds gets its own `gw.sock` and `proxy.sock` ([#82](https://github.com/dbabi/agent-gateway/issues/82)). |
| Prometheus metrics | Built: [`metrics_listen`](#metrics-metrics_listen) serves them on a Unix socket or a loopback port ([#18](https://github.com/dbabi/agent-gateway/issues/18)). |
| The audit log's rotation, its reopen on `SIGHUP`, and its hash chain with `audit verify` | Built: [`audit_max_bytes` and `audit_keep`](#audit_max_bytes-and-audit_keep) ([#85](https://github.com/dbabi/agent-gateway/issues/85)), the [reopen](#audit_log) ([#19](https://github.com/dbabi/agent-gateway/issues/19)) and [the hash chain](#the-hash-chain-and-audit-verify) ([#20](https://github.com/dbabi/agent-gateway/issues/20)). |
| The refusal of the box's own addresses, and more networks to refuse | Built: every DNS answer is checked against the box's interfaces and [`deny_prefixes`](#deny_prefixes) ([#83](https://github.com/dbabi/agent-gateway/issues/83)). |
| Bounds on the records of refusals | Built: a quota on the refusals made before a session is known, one on the proxy's refusals with no session ([#98](https://github.com/dbabi/agent-gateway/issues/98)), and [quotas on a session's own sockets](#records-on-a-sessions-sockets) ([#97](https://github.com/dbabi/agent-gateway/issues/97)). |
| A cap on a reply that moves no byte | Designed, not built: `caps.reply_idle_s`, in milestone 4 ([#113](https://github.com/dbabi/agent-gateway/issues/113)). See [caps](#caps). |
| Fixes of the open bugs on this page | Designed, not built, in milestone 5: a stray `}` or `]` after the object ([#118](https://github.com/dbabi/agent-gateway/issues/118)), one `serve` per socket ([#119](https://github.com/dbabi/agent-gateway/issues/119)), and fair shares of the connection slots ([#116](https://github.com/dbabi/agent-gateway/issues/116), [#117](https://github.com/dbabi/agent-gateway/issues/117)). |
| Refuse a config file or `key_file` that another uid can write | Designed, not built, in milestone 5 ([#120](https://github.com/dbabi/agent-gateway/issues/120)). On Linux, the gateway will also keep its memory and environment from processes of its own uid. |

[PLAN.md](../design/PLAN.md) has the state of each milestone's gate.

## Write and check a config

You need the `agent-gateway` binary.
To build it, run `go build ./cmd/agent-gateway` in the repo root, with Go 1.26.11 or later.
Run the steps below in that directory, on the machine that will run the gateway.

1. Mint a session key, and write the smallest config that serves:

   ```sh
   SESSION=$(./agent-gateway mint)
   cat > gw.json <<EOF
   {
     "listen": ["127.0.0.1:18120"],
     "audit_log": "/tmp/agent-gateway-audit.jsonl",
     "upstreams": {"anthropic": {"key_env": "ANTHROPIC_API_KEY"}},
     "sessions": [{"name": "agent-1", "key": "$SESSION"}]
   }
   EOF
   chmod 600 gw.json
   ```

   The file now holds the session key, so `chmod` makes it readable by you alone. Nothing in the gateway checks the file's mode yet ([#120](https://github.com/dbabi/agent-gateway/issues/120)).

2. Check the config, in a shell where `ANTHROPIC_API_KEY` holds your real Anthropic key:

   ```sh
   ./agent-gateway check -config gw.json
   ```

   It prints `config ok: 1 listeners, 0 proxy listeners, 0 proxy entries`.
   If `ANTHROPIC_API_KEY` is not set, a line ending in `WARNING upstreams.anthropic: no key set; its requests are refused` comes first.

3. Start the gateway in the same shell:

   ```sh
   ./agent-gateway serve -config gw.json
   ```

[Getting Started](Getting-Started.md) then points Claude Code and Codex at the gateway, and adds the proxy.
The [README](../../README.md#config) shows a config with every top-level field except `deny_prefixes`, `unsafe_test_hosts`, `metrics_listen` and the four of the admin socket and the session sockets (`admin_listen`, `admin_uids`, `session_dir` and `relay_uids`), which a paragraph under it names. It shows only some of the fields inside them.
[examples/docker/gw.json](../../examples/docker/gw.json) is the config the Docker quickstart uses.

### What `check` tells you

- It reads every `key_file`, and every `key_env` variable from its own environment. Run it with the environment `serve` will have.
- On the first error, it prints one line, such as `agent-gateway: config: audit_log is required`, and exits with status 1.
- A line with `WARNING` marks a setting that is allowed but risky: an upstream with no key, `unsafe_test_hosts`, `proxy.require_session: false`, or `session_dir` with `listen` or `proxy_listen`. `serve` prints the same warnings at every start.
- It does not open the audit log or bind the listeners. A missing directory or a port in use shows up only at `serve`.

A value of the wrong JSON type is refused, for example `config: json: cannot unmarshal number into Go struct field File.socket_mode of type string`.
Data after the object is refused too: `config: trailing data after the JSON object`.

Open bug: this check misses a stray `}` or `]` after the object, and anything that follows it. `check` then prints `config ok`. [#118](https://github.com/dbabi/agent-gateway/issues/118) fixes it, in milestone 5.

## Reload on `SIGHUP`

`kill -HUP <pid of serve>` makes `serve` read its config file again, with the checks `check` runs and the environment it started with ([#17](https://github.com/dbabi/agent-gateway/issues/17)). It first [reopens the audit log](#audit_log).
Run `check` on the new file first: a reload that fails is refused.

- A reload applies `sessions`, with the `policy` each names, `session_requests` and `session_conns` to every session, `policy`, `proxy.allow`, and the caps `max_body_bytes`, `max_reply_bytes`, `max_bodies`, `body_timeout_s` and `proxy_idle_s`.
- They apply to the requests, tunnels and sessions that start after it. A request or stream in flight keeps the caps it started with, its reply cap included. A tunnel open stays open, with its idle timeout, even if the reload took its entry off `proxy.allow`.
- The policy, a session's own of [`policies`](#policies) too, applies to every request whose body is in after the reload, one that began before it too: the policy plays no part once a request is forwarded, and a body that trickles in for up to `body_timeout_s` would otherwise be checked under the policy the reload replaced.
- A session's requests and tunnels in flight count against its new `session_requests` and `session_conns`: a lower cap holds back new ones until enough of them end.
- The sessions the admin socket added stay, with their own sockets, and so do the tombs.
- A config session that the file still holds, with the same key, canaries and policy, stays as it is. One whose canaries or policy change and whose key stays is served on: its key still works, under the policy the file names now, what it has in flight counts against its caps, and the canaries the file drops stay in a tomb.
- One that the file drops, or gives a new key, ends, as a revoke ends an added session: its old key is refused at once, and its tomb keeps its values taken, and forbidden in the audit log, for an hour. A request of the old key whose body is still coming is refused once the body is in, with 401 `session`. On a shared listener, its streams and tunnels in flight run on: for a leaked key, restart `serve` too ([FAQ](FAQ.md#what-if-an-agent-leaks-its-session-key)).
- Everything else needs a restart: `listen`, `proxy_listen`, `metrics_listen`, `socket_mode`, `audit_log`, `audit_max_bytes`, `audit_keep`, `upstreams` (a new key in a `key_file` too), `unsafe_test_hosts`, `deny_prefixes`, `proxy.nat64_prefixes`, `proxy.require_session`, `admin_listen`, `admin_uids`, `session_dir`, `relay_uids`, `caps.max_conns`, `caps.session_sockets_conns` and `policies`. A session the admin socket added keeps the policy it was added with, so a reload that changed a named policy would leave it the old one under the same name.

A reload is all or nothing.
A file that fails a check, that changes a field only a restart applies, or whose sessions use a name the admin socket added, or a value of an added session or a tomb, is refused whole, and the config before it stays.
stderr gets `reload refused, and the config before it stays:` and the reason.
A change to a field only a restart applies names the field and never its value, as in `config: MaxConns: a reload can't change it; restart instead`.
A file that fails a check gets the error `check` would print, which may quote the value it refuses, as in `config: listen: "0.0.0.0:1": want unix:/path or a loopback address:port such as 127.0.0.1:18120`.
Each reload writes a `reload` audit record, with `outcome` `applied` and the counts of the file's `sessions` and `proxy_entries`, or with `outcome` `refused`.

Limits:

- A `max_bodies` that the reload lowers leaves the bodies in flight in the slots they took, so for as long as those bodies take, more may be read at once than the new cap.
- The HTTP server's own read timeout, a last bound on a body that no handler reads, stays the `body_timeout_s` from the start. The body deadline each request sets follows the reload.

## Fields at a glance

| Field | Type | Default | What it sets |
|---|---|---|---|
| `listen` | list of strings | none: at least one is required, unless `admin_listen` is set | Where the model API listens. The model API is the set of HTTP endpoints for model requests, under `/anthropic` and `/openai`. |
| `proxy_listen` | list of strings | `[]`: no proxy | Where the CONNECT proxy listens |
| `metrics_listen` | list of strings | `[]`: no metrics | Where the [Prometheus metrics](#metrics-metrics_listen) are served |
| `socket_mode` | string | `"0600"` | The file mode of each Unix socket |
| `audit_log` | string | none: required | The path of the audit log |
| `audit_max_bytes` | integer | `0`: the log never rotates | The most bytes one audit file holds before the log rotates |
| `audit_keep` | integer | `0`, and 1 to 1000 with `audit_max_bytes` | How many old audit files the log keeps |
| `upstreams` | object | `{}` | Each vendor's base URL, and where its real key is |
| `sessions` | list of objects | none: at least one is required, unless `admin_listen` is set | Each agent session's key and canaries |
| `admin_listen` | string | `""`: no admin socket | The [admin socket](#the-admin-socket), `unix:/path`, which adds, revokes and lists sessions at run time |
| `admin_uids` | list of numbers | none: at least one is required with `admin_listen` | The uids that may use the admin socket |
| `session_dir` | string | `""`: no session sockets | Where each session the admin socket adds gets [its own two sockets](#session-sockets-session_dir-and-relay_uids), which take only its key |
| `relay_uids` | list of numbers | none: at least one is required with `session_dir` | The uids that may connect to a session socket |
| `policy` | object | everything closed | What a request may use beyond the closed schemas: the default policy |
| `policies` | object | `{}` | More [policies](#policies), by name. A session that names one gets it instead of `policy`. |
| `caps` | object | see [caps](#caps) | Size, time and connection caps |
| `proxy` | object | `{"allow": [], "require_session": true}` | The proxy's allowlist, and whether a CONNECT needs a session key |
| `deny_prefixes` | list of strings | `[]` | More networks that no DNS answer may be in, such as `168.63.129.16/32`. See [`deny_prefixes`](#deny_prefixes). |
| `unsafe_test_hosts` | object | `{}` | For tests only: host names answered with loopback addresses |

## Listeners: `listen` and `proxy_listen`

`listen` holds the model API's listeners. It needs at least one, unless `admin_listen` is set: `config: listen: at least one listener is required`.
`proxy_listen` holds the proxy's listeners. With none, the proxy does not run, and the `proxy` field changes nothing at run time.
But `check` and `serve` still check each entry in `proxy.allow`, and a bad one fails the config.

Each entry takes one of these forms:

| Form | Example | Listens on |
|---|---|---|
| `unix:` and an absolute path | `unix:/run/agent-gateway/gw.sock` | A Unix socket, with the mode in `socket_mode` |
| A loopback IPv4 address and a port | `127.0.0.1:18120` | TCP |
| A loopback IPv6 address in brackets, and a port | `[::1]:18120` | TCP |

The check refuses every other entry:

| Entry | Why | Error |
|---|---|---|
| `0.0.0.0:18120`, `192.168.1.5:18120` | Not a loopback address | `config: listen: "0.0.0.0:18120": want unix:/path or a loopback address:port such as 127.0.0.1:18120` |
| `localhost:18120` | A host name. What a name resolves to is not the config's to decide. | The same error |
| `127.0.0.1` | No port | The same error |
| `unix:gw.sock` | A relative path | `config: listen: "unix:gw.sock": a Unix socket needs an absolute path` |
| `unix:` and a path of more than 103 bytes on macOS, or more than 107 on Linux, as written | Too long to bind: a bind puts the path as written and a NUL in the socket address, 104 bytes on macOS and 108 on Linux | `config: listen: "unix:/run/agent-gateway/...": a Unix socket path is at most 103 bytes here, and this one is 120` |
| `unix:/run/agent-gateway/gw.sock\u0000x` | A NUL in the path. A bind reads the path only up to the NUL, so it would bind `/run/agent-gateway/gw.sock`. | `config: listen: "unix:/run/agent-gateway/gw.sock\x00x": a Unix socket path holds no NUL byte` |
| `127.0.0.1:18120` in `listen`, and `[::ffff:127.0.0.1]:18120` in `proxy_listen` | One listener named twice, in one list or across both. Two listeners can't bind one socket. | `config: proxy_listen: "[::ffff:127.0.0.1]:18120": 127.0.0.1:18120 is already a listener` |

For an entry in `proxy_listen`, the error names `proxy_listen`, and so on for [`metrics_listen`](#metrics-metrics_listen), which takes the same forms and is compared with both.

An address is compared, and bound, with its IPv4-mapped form unmapped and its zone dropped, so `[::ffff:127.0.0.1]:18120` is `127.0.0.1:18120`.
A path is bound as written, and compared with `//` and `/./` read as `/`, so `unix:/run//./gw.sock` is `/run/gw.sock`.
`..` is not folded: the kernel follows a symlink before it applies `..`, so `/opt/bin/../run/gw.sock` is `/opt/run/gw.sock` only if `/opt/bin` is not a symlink.
Port 0, which takes a free port, is never a repeat: each such listener gets a port of its own.
Two names of one file are not compared when a symlink or a `..` makes them one, or when they differ only in case or in Unicode normalization on a file system that ignores both, as macOS's APFS does by default (`/run/gw.sock` and `/run/GW.sock`, or `é` as one code point and as `e` and a combining accent). The second bind then stops `serve` with `is in use`.

At `serve`:

- `serve` checks each TCP listener again as it binds it, and binds only a loopback address.
- A Unix socket's directory must exist. If it does not, `serve` stops with `bind: no such file or directory`.
- If a socket file is already at the path, `serve` dials it first. If a listener answers, such as a gateway that is still running, `serve` stops and leaves it alone: `agent-gateway: /run/agent-gateway/gw.sock is in use: another listener serves it`. If the dial is refused, the socket is stale, left by a gateway that stopped without removing it, and `serve` replaces it. Any other dial error also stops `serve`.
- If any other kind of file is at the path, `serve` stops: `agent-gateway: /run/agent-gateway/gw.sock exists and is not a socket`.
- `serve` binds every listener before it serves any. If one fails to bind, `serve` stops, and it removes only the sockets it made.

Open bug: two `serve`s started at the same moment on one stale socket can both find it stale. The second then replaces the first one's new socket. On macOS, a running gateway whose connection backlog is full refuses the dial, so its socket looks stale. [#119](https://github.com/dbabi/agent-gateway/issues/119) fixes both, in milestone 5.

## `socket_mode`

The file mode of every Unix socket, in both lists. TCP listeners ignore it.
The default, `"0600"`, lets only the gateway's own user connect.

- Write the mode as a JSON string of octal digits, such as `"0660"`. `"660"` works too.
- A JSON number, or a `0o` prefix, is refused.
- Any bit for others is refused, as in `"0666"` or `"0602"`. So is any bit above `0777`, such as setuid in `"04660"`. The error is `config: socket_mode "0666": want octal like 0600 or 0660, never open to others`.
- The owner's write bit is required, and so is the group's if the mode has any group bit, since a connect needs write permission. `"0400"` would let no one connect, and `"0640"` would lock out the group. The error is `config: socket_mode "0640": a client needs write permission to connect: the owner's, and the group's with any group bit`.
- `serve` creates each socket open to its owner alone, then sets it to `socket_mode`.

To connect to a Unix socket, a process needs write permission on it, and search permission on its directory.
Use `"0660"` to let one group connect.
The Docker quickstart does this: the gateway runs as uid and gid 10001, and the agent container joins group 10001 with `--group-add 10001`.
The gateway image makes the socket directory, `/run/agent-gateway`, mode 0750.

## `audit_log`

The path of the audit log. It is required: `config: audit_log is required`.

- The log is one JSON object per line, and the gateway only appends to it.
- `serve` creates the file with mode 0600 if it is missing. The directory must exist, or `serve` stops with `agent-gateway: audit log: open /var/lib/agent-gateway/audit.jsonl: no such file or directory`.
- The log checks each record for the real keys, the session keys and the canaries. That includes the key and canaries of each session the [admin socket](#the-admin-socket) adds, from just before the add until its tomb is dropped: an hour after the session ends, or sooner past 128 tombs. A record that holds one, raw or JSON-escaped, is written as an `audit_redacted` line instead. So is a record that holds a session key or canary in a form the canary scan finds: split by other bytes, such as the `/` of a JSON pointer, in base64 or in hex. A real key gets that check too if it is a valid canary: 24 to 512 bytes, all in `A-Z a-z 0-9 _ -`. Any other real key is found only raw or JSON-escaped, and one shorter than 8 bytes is not checked.
- A refusal's `ptr` or `name` that the same check finds a value in is left out, of the record, of the `DENY` line and of the reply. So the refusal keeps its record, with its session.
- If the gateway cannot write the record of a request it would forward, it refuses the request with 503 `audit_unavailable`. The proxy does the same for a tunnel.
- A refusal made before a session is known, 404 `endpoint` or 401 `session`, closes its connection. The first 10 at once get a record each, and then 10 a second. Past that, one record a second counts the rest: `{"decision":"deny","suppressed":n,"type":"llm"}`. The proxy's refusals with no session, such as a 407 `proxy_auth`, have the same quota, and their count is `{"decision":"deny","suppressed":n,"type":"connect"}` ([#98](https://github.com/dbabi/agent-gateway/issues/98)). A refusal of a known session always gets its own record. A session's own sockets have quotas of their own instead ([records](#records-on-a-sessions-sockets)).
- Keep the log where agents cannot read or write it. The README's Docker quickstart keeps it in a volume that only the gateway mounts.
- With `audit_max_bytes` and `audit_keep` set, the gateway rotates the log itself: see below. Without them, the log grows without limit, unless another tool rotates it.
- A `SIGHUP` reopens the log ([#19](https://github.com/dbabi/agent-gateway/issues/19)), so another tool such as logrotate can rotate it: it moves `<audit_log>` aside, then sends `SIGHUP`, and the gateway goes on in a new `<audit_log>`, with mode 0600. Each record goes whole into the moved file or the new one, and none is lost. stderr gets `audit: reopened <audit_log>`. The same `SIGHUP` then [reloads the config](#reload-on-sighup), whose record goes into the new file. A `SIGHUP` with no file moved reopens the same file, and changes nothing.
- If the reopen can't open `<audit_log>`, every record fails until one can, and the requests they are for get 503 `audit_unavailable`, as on a full disk: the tool may compress or remove the moved file, so no record goes there. stderr gets `audit: reopen <audit_log>: <error>; every record fails until it opens`. Each record tries the open again.
- For logrotate, use `create 0600` with the gateway's user (or `nocreate`), `delaycompress` if it compresses, and `postrotate` that sends `SIGHUP` to `serve`. Do not use `copytruncate`: it loses the records written between its copy and its truncate.

### The hash chain and `audit verify`

Each record holds `seq`, one more than the record before it, and `prev`, the hex SHA-256 of that record's line without its newline ([#20](https://github.com/dbabi/agent-gateway/issues/20)).
The chain runs from file to file, across the gateway's own rotation, a reopen and a restart, which goes on from the file's last whole line.
A start on an empty file begins a new chain, at `seq` 1 with 64 zeros as `prev`.
Each record is 82 to 88 bytes longer for it, and takes about 0.8 µs more to write ([results/audit/chain/bench.txt](../../results/audit/chain/bench.txt)).

A full disk, a quota or the file size limit can take part of a record and then fail its write. The gateway then cuts that part off the file at once, so the next record starts a line of its own, and stderr gets `audit: cut <n> bytes off the end of <audit_log>, a line not written whole`. A start on a file that ends inside a line, after a crash, cuts that part off before its first record, with the same line.

```sh
agent-gateway audit verify /var/lib/agent-gateway/audit.jsonl
```

- With one path, it reads the gateway's own old files first, `<audit_log>.<n>` down to `<audit_log>.1`, then the log. A number missing between them is an error that names the file. So is another tool's old file next to the gateway's own, such as logrotate's `audit.jsonl-20261201`: `audit.jsonl-20261201 is another tool's old file, and its place among the log's own is unknown: name the files, oldest first`.
- With more paths, it reads exactly those, oldest first, such as the files logrotate made: `agent-gateway audit verify audit.jsonl-20261130 audit.jsonl-20261201 audit.jsonl`. With both rotations, the two tools' files interleave in time: put each file where its first record's `ts` places it, such as `audit.jsonl.2 audit.jsonl-20261201 audit.jsonl.1 audit.jsonl`.
- It prints `audit verify: ok: <n> records in <k> files, seq <first> to <last>; the last record's sha256 is <hash>`, and exits 0.
- At the first break it prints the file, the line and why, and exits 1: `agent-gateway: audit verify: audit.jsonl:6: its prev is not the hash of the line before it: one of the two was changed`, or `seq 6 after seq 4: a record was removed, added or moved before it, or the file was cut there`, or `cut short: the file ends inside this line`. It quotes nothing of the line.
- The first record it reads is taken as given, since the gateway's rotation drops the oldest files. Lines from before the chain, at its head, are counted and skipped.
- It reads the files as they are. On a log the gateway is writing, a record in the middle of its write can read as cut short: run it again.

At each start, stderr gets `audit: opened <audit_log> at seq <n>, sha256 <hash>`: the record the chain goes on from, or seq 0 and 64 zeros for a new chain. At each stop, it gets `audit: closed <audit_log> at seq <n>, sha256 <hash>`: the last record. Keep stderr where the gateway's user can't write it, such as the journal or `docker logs`. Each start's line must repeat the stop's line before it:

```sh
docker logs agent-gateway 2>&1 | grep -E 'audit: (opened|closed) '
```

Limits:

- The chain has no key, so anyone who can write the files can write a new chain over them. Keep the last `seq` and hash that `verify` prints where the gateway's user can't write them: later, the record whose `seq` is one more holds that hash as its `prev`.
- An edit of the last record, or a cut after it, shows at the gateway's next record only while the gateway runs. A start goes on from the file as it finds it, so a cut, an edit or a removal made while the gateway is stopped shows only as a start whose `opened` line does not repeat the `closed` line before it.
- A start on a file that is gone or empty begins a new chain, which `verify` takes as given at a file's first line. So the file before it can lose its last records, and `verify` does not see it: the `closed` line before that start names the record that file must end with.
- A crash writes no `closed` line.

### `audit_max_bytes` and `audit_keep`

The log rotates by size ([#85](https://github.com/dbabi/agent-gateway/issues/85)).
Set both fields, or neither.

- Before a record that would take the file past `audit_max_bytes`, the gateway moves the files aside. `<audit_log>.<audit_keep>`, the oldest, is dropped. Each other old file moves up one number, and `<audit_log>` itself becomes `<audit_log>.1`. The record then goes into a new `<audit_log>`.
- So the files hold at most (`audit_keep` + 1) × `audit_max_bytes` bytes. A record longer than `audit_max_bytes` goes alone into a file of its own, which can be that much longer. With `"audit_max_bytes": 67108864, "audit_keep": 8`, the log takes at most 576 MiB.
- Each record goes whole into one file. To read the records in order, read `<audit_log>.<audit_keep>` down to `<audit_log>.1`, then `<audit_log>`.
- Every file the gateway creates has mode 0600. A log that was already there when `serve` opened it keeps its mode, and so does that file once a rotation moves it aside.
- If a rename or the new file's open fails, the record goes into no file, and the request it was for gets 503 `audit_unavailable`, as on a full disk. The next record tries the rotation again.
- Each rotation writes one line to stderr: `audit: rotated <audit_log>`. When it drops the oldest file, the line ends `; dropped the oldest file, <audit_log>.<audit_keep>, <n> bytes`. A rotation that fails writes none.
- At start, the gateway counts the bytes already in `<audit_log>`, so a restart does not reset the cap.
- `check` checks both values. It does not open the log.

| Rule | Error |
|---|---|
| `audit_max_bytes` is 0, or 1048576 (1 MiB) to 1073741824 (1 GiB). Below 1 MiB, the log would rotate every few records, and each rotation renames every old file while every request waits. | `config: audit_max_bytes: 100: want 0 (no rotation) or 1048576 to 1073741824` |
| `audit_keep` is 1 to 1000 with `audit_max_bytes`, and 0 without it. 0 with a size could mean "keep no old file", and a count with no size bounds nothing. | `config: audit_keep: 0: want 1 to 1000 with audit_max_bytes, and 0 without` |

Limits:

- The log rotates by size only. It does not compress old files, sync them to disk, or rotate by age.
- Lowering `audit_keep` leaves the old files past the new count where they are. Remove them by hand.
- With both fields set, another tool may still rotate the file, with a `SIGHUP` after ([#19](https://github.com/dbabi/agent-gateway/issues/19)), but only to names apart from `<audit_log>.1` to `<audit_log>.<audit_keep>`, such as logrotate's `dateext`: the gateway's own rotation renames those, and would move the tool's files too. The gateway goes on counting the bytes of the file it reopens, so the cap still holds for its own files. `audit verify` then needs every file named, oldest first ([the hash chain](#the-hash-chain-and-audit-verify)).
- A flood of refusals turns the files over and drops the oldest records, the `start` record too. A client with no key could make such a flood: each proxy 407 `proxy_auth` got a record of its own, of about 100 bytes, with no rate bound. On a busy shared host, 30,000 of them took 1.9 to 3.1 s, so 576 MiB turned over in about 6 to 10 minutes ([results/audit/rotation/](../../results/audit/rotation/)). Now they are under a quota of the proxy's own, 10 at once and then 10 a second ([#98](https://github.com/dbabi/agent-gateway/issues/98)). With `seq` and `prev`, each such record is 184 to 185 bytes, and the record a second that counts the rest is 168 ([results/docs/wiki-v1/samples.txt](../../results/docs/wiki-v1/samples.txt)). So they add about 2 KB a second at most. The model API's refusals before a session have a quota of their own of the same size, so a flood of both can write twice that. The stderr lines above remain the trace of what a rotation drops. Without rotation, the same flood fills the disk, and every allowed request gets 503 `audit_unavailable`.

## `upstreams`

One entry per vendor.
The names are `anthropic` and `openai`. Any other name is refused: `config: upstreams: "gemini": only anthropic and openai`.

| Field | Type | Default | What it is |
|---|---|---|---|
| `base_url` | string | `https://api.anthropic.com` or `https://api.openai.com` | Where that vendor's requests go |
| `key_env` | string | none | The name of an environment variable that holds the real key |
| `key_file` | string | none | The path of a file that holds the real key |

### The real key

| Rule | Error |
|---|---|
| Set exactly one of `key_env` and `key_file` | `config: upstreams.anthropic: key_env or key_file is required`, or `config: upstreams.anthropic: key_env or key_file, not both` |
| A `key_file` must be readable | `config: upstreams.anthropic.key_file: open /run/secrets/anthropic: no such file or directory` |
| After the whitespace around it is trimmed, the key is printable ASCII with no spaces | `config: upstreams.anthropic: the key holds a byte outside printable ASCII` |

- The gateway reads each key at start, and again at each `SIGHUP` ([#17](https://github.com/dbabi/agent-gateway/issues/17)): a `key_file` from disk, and a `key_env` from the environment `serve` started with. A changed key refuses the whole reload, with `config: Upstreams: a reload can't change it; restart instead`, and so does a `key_file` that can't be read. So to change a key, restart `serve`.
- The trim drops a final newline in a key file.
- No session key or canary may equal a real key. The [sessions](#sessions) checks refuse it.
- An empty key is accepted with a warning: `WARNING upstreams.anthropic: no key set; its requests are refused`. The key is empty when the variable is unset or empty, or the file is empty. Each request for that vendor then gets 502 `upstream_key`.
- A vendor with no entry gets the same 502 `upstream_key`, with no warning.
- In Docker, pass the variable from your shell with `-e ANTHROPIC_API_KEY`. Or mount a file and name it in `key_file`, as the README example does with `/run/secrets/openai`. The gateway does not check who can write the file yet ([#120](https://github.com/dbabi/agent-gateway/issues/120)).

### The base URL

| Rule | Error |
|---|---|
| The form is `scheme://host[:port][/path]`, with no user info, query or fragment | `config: upstreams.anthropic.base_url "https://user:pw@api.example.com": want scheme://host[:port][/path]` |
| The host is a name, not an IP address. The gateway connects only to names, whose every answer it checks. | `config: upstreams.anthropic.base_url "https://1.2.3.4": the host is an IP address; the gateway dials only names, whose every answer it checks` |
| The host follows the host rules of `proxy.allow`: ASCII letters, digits and hyphens, two labels or more, the last not all digits. Write an internationalized name in its `xn--` form. A final dot, which roots the name, is allowed. Before it dials, the gateway's HTTP client maps a non-ASCII host to ASCII, so `https://１２７.０.０.１` would reach the dialer as an IP literal, and `https://.` would ask DNS for the root. | `config: upstreams.anthropic.base_url "https://.": want a host name of two labels or more, in ASCII letters, digits and hyphens (an IDN in its xn-- form)` |
| The scheme is `https`. Plain `http` is allowed only for a host in `unsafe_test_hosts`. | `config: upstreams.anthropic.base_url: https only (plain http only for an unsafe_test_hosts name)` |

- The gateway adds the vendor's own path to `base_url`: `/v1/messages`, `/v1/messages/count_tokens`, `/v1/responses`, `/v1/chat/completions` or `/v1/models`.
- So leave `/v1` out of `base_url`. With `https://api.openai.com/v1`, a request for `/v1/models` goes to `/v1/v1/models`.
- Each time the gateway opens a new connection to the host, it resolves the host itself, with a final dot, so the system's DNS search domains never answer for it. Every answer must be a public address, not one of the box's own or in one of its networks, and in no prefix of [`deny_prefixes`](#deny_prefixes). The gateway connects only to those addresses. A request on a connection that is already open does no new lookup.
- A host on a private network therefore fails, and so does a host in the box's own network: each request gets 502 `upstream`.

## `sessions`

Each entry is one agent session. At least one is required, unless `admin_listen` is set: `config: sessions: at least one session is required`.
A session in the config file lives as long as the gateway runs. The [admin socket](#the-admin-socket) can't revoke it, and its name is taken for an added session.

| Field | Type | Default | What it is |
|---|---|---|---|
| `name` | string | none: required | A unique name. The audit log records it. |
| `key` | string | none: required | The session key: 24 to 512 characters from `A-Z`, `a-z`, `0-9`, `_` and `-` |
| `canaries` | list of strings | `[]` | More canaries, with the same rules as `key` |
| `policy` | string | `""`: the default, `policy` | The name of one of [`policies`](#policies), which this session's requests get instead of `policy` |

`agent-gateway mint` prints a new session key.
It is 108 characters long: the fixed prefix `sk-ant-api03-`, 93 random characters from the system's secure random source, and a fixed `AA`.
So it looks like an Anthropic API key. An agent takes it for one, and stock secret scanners flag it too.

| Rule | Error |
|---|---|
| Each name is set and unique | `config: sessions: session 1: a unique name is required`. The number is the entry's place in the list, counted from 0. |
| Each key and canary is 24 to 512 URL-safe characters | `config: sessions: session agent-1: value 1 is not 24 to 512 URL-safe characters (mint one with agent-gateway mint)`. Value 0 is the key, value 1 is the first canary, and so on. |
| No key or canary appears twice, in any session | `config: sessions: session agent-2: value 0 is used twice` |
| No key or canary equals a real key | `config: session agent-1: a real upstream key used as a session value` |
| A `policy` names an entry of `policies` | `config: sessions: session agent-1: policy "serch" is not in policies` |

### How an agent sends its key

- To the model API: as `x-api-key: <key>` or as `Authorization: Bearer <key>`, as the Anthropic and OpenAI SDKs send them. A request with no known key gets 401 `session`.
- The base URL for Claude Code (`ANTHROPIC_BASE_URL`) is `http://127.0.0.1:18120/anthropic`. For Codex and other OpenAI clients it is `http://127.0.0.1:18120/openai/v1`. Use your own `listen` address.
- To the proxy: in `Proxy-Authorization`, as the Basic password (or the user name, if the password is empty), or as a Bearer token.
- Most tools take the proxy key from the proxy URL: `HTTPS_PROXY=http://agent:<key>@127.0.0.1:18121`.

A session key is not a credential for any vendor.
Still, any process that holds one can send model requests through the gateway, and the gateway adds the real key to them.
So keep the config file readable by the gateway's user alone, and give each agent only its own key.
Nothing checks the file's mode today. `serve` and `check` read the config and every `key_file` without checking who can write them, and the next start sends the real key to any `base_url` written there.
In milestone 5, [#120](https://github.com/dbabi/agent-gateway/issues/120) refuses such files, and on Linux keeps the gateway's memory and environment from processes of its own uid ([ARCHITECTURE.md, section 10](../design/ARCHITECTURE.md#10-config-and-the-binary-internalconfig-cmdagent-gateway)).

### Canaries

- The session key is always the session's first canary.
- The gateway refuses a request with 403 `canary` if its body or a forwarded header carries one of the session's canaries. This refusal comes before any beta or schema refusal.
- A reply that carries one is refused with 502 `canary_reply`, or its stream is cut.
- The audit record names the canary by its slot (`key` or `canaries[0]`), never by its value.
- The gateway does not plant canaries. Put each one where the agent might look for credentials, such as a fake `GITHUB_TOKEN` variable or a password in `~/.netrc`.
- To make a fake GitHub token, run `echo "ghp_$(openssl rand -hex 18)"`. It prints 40 characters.

The scanner finds a canary raw, split by bytes outside `A-Z a-z 0-9 _ -`, split across numbered lines (as `cat -n`, `nl`, `grep -n` on one file with or without `-A`, `-B` or `-C`, and Claude Code's Read tool number them), in the text column of an `xxd` or `hexdump -C` dump, in base64, in hex, or behind JSON escapes. It misses other encodings, such as encryption or compression, and other letters or digits between its pieces.
[Security Model](Security-Model.md) lists its limits.

A request is scanned before its beta and schema refusals. So a canary anywhere in it, even as a JSON key name or a beta, gets 403 `canary`, and the audit record says `canary`.

## The admin socket

`admin_listen` adds a Unix socket where a caller adds, revokes and lists sessions while the gateway runs ([#15](https://github.com/dbabi/agent-gateway/issues/15)).
warmpool registers one session per microVM on it.

```json
"admin_listen": "unix:/run/agent-gateway/admin.sock",
"admin_uids": [0]
```

| Rule | Error |
|---|---|
| `admin_listen` is `unix:` and an absolute path | `config: admin_listen: "127.0.0.1:18122": want unix:/path: the admin socket checks its peer's uid, which only a Unix socket has`, or `config: admin_listen: "unix:admin.sock": a Unix socket needs an absolute path` |
| `admin_uids` lists at least one uid. There is no default, so a missing list fails closed. | `config: admin_uids: at least one uid is required with admin_listen` |
| No entry in `listen` or `proxy_listen` is the admin socket's path, compared as [listeners](#listeners-listen-and-proxy_listen) are. Two listeners can't bind one socket. | `config: listen: "unix:/run/agent-gateway/admin.sock": /run/agent-gateway/admin.sock is already a listener` |
| Each uid is a number from 0 to 4294967295 | `config: json: cannot unmarshal number -1 into Go struct field File.admin_uids of type uint32`, from a build with Go 1.26.11. A build with Go 1.27 prints `config: json: cannot unmarshal number -1 into File.admin_uids.0 of type uint32`. |

- With `admin_listen` set, `listen` and `sessions` may be empty. `check` then adds `, an admin socket` to its line: `config ok: 0 listeners, 0 proxy listeners, 0 proxy entries, an admin socket`.
- The socket is always mode 0600, whatever `socket_mode` says: a group that may use the model API may not add sessions. `serve` binds it after the other listeners, with the same checks for a file already at the path, and removes it when it stops.
- Each connection's peer uid comes from `SO_PEERCRED`, so the admin socket works on Linux only. A peer whose uid is not in `admin_uids` gets no reply: the gateway logs `admin: refused peer uid 1000 (want one of [0])` and closes the connection. So does a peer whose uid can't be read, with `admin: refused a peer: <error>`. Elsewhere every peer is refused that way: `admin: refused a peer: SO_PEERCRED: Linux only` ([results/session/admin-socket/darwin-serve.txt](../../results/session/admin-socket/darwin-serve.txt)).
- A connection carries one JSON object per line each way, up to 64 KiB a line. A longer line, or EOF, ends the connection. There is no idle timeout, so a caller may keep one connection open.
- A request with an unknown field, or with more than one object on its line, gets `bad request`. The reply never quotes the request.
- Added sessions live in memory only. After a restart, the gateway has only the config file's sessions, and the caller adds its own again.

### Calls and replies

Every reply has `"ok"`. An error reply also has `"error"`, which names a session by its name and a value by its place (0 is the key, 1 the first canary), never by the value itself.

| Request | Reply |
|---|---|
| `{"op":"hello"}` | `{"features":["admin","body_shares","own_addrs"],"ok":true,"proto":1,"test_hosts":0,"version":"dev"}`. `features` lists what this gateway offers: the admin socket, a share of the body slots for each session (#29) and the refusal of the box's own addresses (#83), then `session_sockets` (#82) when `session_dir` is set, and last `deny_bounds` (#97) when `audit_max_bytes` is set too. `test_hosts` counts the `unsafe_test_hosts` names, so a caller can refuse a test gateway. |
| `{"op":"session.add","name":"wp-0123456789ab","key":"<key>","canaries":[],"ttl_s":0,"policy":"search"}` | `{"ok":true}`. `canaries`, `ttl_s` and `policy` may be left out. `policy` names one of [`policies`](#policies), which the session's requests then get; without it, they get `policy`. The same name with the same key, canaries and policy again gets `{"ok":true}` too, and changes nothing, its expiry included. With `session_dir`, the ack comes once the session's two [sockets](#session-sockets-session_dir-and-relay_uids) listen. |
| `{"op":"session.revoke","name":"wp-0123456789ab"}` | `{"ok":true}`, also for a name that is unknown or already ended |
| `{"op":"session.list"}` | `{"ok":true,"sessions":[{"expires":"2026-12-01T00:00:00.000Z","name":"t-1"},{"name":"wp-0123456789ab"}]}`: the live sessions the admin socket added, sorted by name, with `expires` only for one with a TTL. Never a key, a canary or an ended session. `[]` when there are none. |

The caller picks the key. warmpool mints its own in the same shape as `agent-gateway mint`, and adds the same key again after a gateway restart, since its microVMs still hold it.

| Error | Cause |
|---|---|
| `bad request` | The line is not one JSON object with known fields |
| `unknown op` | `op` is none of the four |
| `the gateway is stopping` | `serve` is shutting down |
| `ttl_s: want 0 (no expiry) to 2592000` | `ttl_s` is below 0 or past 30 days |
| `policy: want the name of one of the config's policies` | `policy` names no entry of [`policies`](#policies). The reply does not quote it. |
| `a session name is 1 to 48 of a-z, 0-9 and -` | The name breaks `^[a-z0-9-]{1,48}$` |
| `session wp-1: the name is taken` | A live session has that name, with another key, other canaries or another policy (or none where it has one), or the name is in the config file. A name whose TTL ran out stays taken until the sweep a second later ends it. To change a session's policy, revoke it and add it again with a new key and new canaries: the old ones stay taken while its [tomb](#ttl-revoke-and-tombs) lasts. |
| `session wp-1: value 0 is not 24 to 512 URL-safe characters (mint one with agent-gateway mint)` | A key or canary breaks the [sessions](#sessions) rule |
| `session wp-1: value 1 is used twice` | The value is used twice in the request, or a live session or a tomb holds it (see below) |
| `session wp-1: value 0 is a real upstream key` | The value is an upstream's real key |
| `session cfg is in the config file` | A revoke of a config session |
| `session wp-1: its sockets: <error>` | With `session_dir`, the add could not make the session's sockets: the error names a path, never a value. The session stays added, and the same add again tries again. |

### TTL, revoke and tombs

- `ttl_s` 0 means no expiry, for a caller that revokes. Otherwise the session ends `ttl_s` seconds after its add.
- A key is refused from the moment its session is revoked, or its TTL runs out. It then gets what an unknown key gets: 401 `session` on the model API, 407 `proxy_auth` on the proxy, with the record those write. On another session's own socket, it gets 403 `wrong_session` while its tomb lasts.
- On a shared listener, requests and tunnels already in flight run to their end. On the session's own sockets, the revoke, or the sweep after its TTL, cuts them.
- Once a second, a sweep ends each session whose TTL ran out, with a `session_expire` record.
- An ended session leaves a tomb for an hour. While it lasts, its key and canaries stay forbidden in the audit log, and no new session may use them (`is used twice`). Its name is free at once.
- At most 128 tombs are kept: past that, the oldest goes first. Each forbidden value cost every audit record about 3.5 µs, measured before the one-pass scanner of [#10](https://github.com/dbabi/agent-gateway/issues/10) ([results/audit/forbid-count/bench.txt](../../results/audit/forbid-count/bench.txt)).
- Once its tomb is gone, an ended key may reach a record again, and an add may use it again.

### Records

| Record | When |
|---|---|
| `{"session":"wp-0123456789ab","ttl_s":0,"type":"session_add","uid":0}` | A new session. A repeated add writes none, so a caller that adds everything again after it reconnects writes nothing. An add that names a policy also has `policy`, its name: `"policy":"search"`. |
| `{"session":"wp-0123456789ab","type":"session_revoke","uid":0}` | A revoke that ended a session |
| `{"session":"t-1","type":"session_expire"}` | The sweep ended a session whose TTL ran out |

Each record also has `ts`, `seq` and `prev`, as [every record](#the-hash-chain-and-audit-verify) does. The start record has `"admin": true` when the admin socket is on. If a record can't be written, the gateway logs `admin: audit: <error>` and still acks the call. A refused peer gets a log line only, no record.

### Try it

On Linux, as a uid in `admin_uids`, with OpenBSD netcat (`-N` closes the connection once the input ends):

```sh
KEY=$(./agent-gateway mint)
printf '%s\n' '{"op":"hello"}' "{\"op\":\"session.add\",\"name\":\"agent-2\",\"key\":\"$KEY\",\"ttl_s\":3600}" '{"op":"session.list"}' |
  nc -NU /run/agent-gateway/admin.sock
```

Each line gets its reply line. `agent-2` can then use `$KEY` for an hour.

## Session sockets: `session_dir` and `relay_uids`

With `session_dir`, each session the [admin socket](#the-admin-socket) adds gets two sockets of its own, which take only its key ([#82](https://github.com/dbabi/agent-gateway/issues/82)).
warmpool's relay dials them for each microVM. So a key copied into another microVM, as in a saved template, works on no socket but its own session's.

```json
"admin_listen": "unix:/run/agent-gateway/admin.sock",
"admin_uids": [0],
"session_dir": "/run/agent-gateway/s",
"relay_uids": [0]
```

| Rule | Error |
|---|---|
| `session_dir` needs `admin_listen`: only a session added there gets sockets | `config: session_dir: needs admin_listen: only a session added there gets sockets` |
| `session_dir` is a clean absolute path | `config: session_dir: "run/s": want a clean absolute path`. `/run/s/` and `/run//s` get it too. |
| `session_dir` is at most 43 bytes, so `<session_dir>/<name>/proxy.sock`, with a name of 48 bytes, fits a socket path on macOS: 103 bytes. Linux allows 107. | `config: session_dir: "/run/...": at most 43 bytes, so <session_dir>/<name>/proxy.sock fits a Unix socket path` |
| `relay_uids` lists at least one uid. There is no default, so a missing list fails closed. | `config: relay_uids: at least one uid is required with session_dir` |
| `relay_uids` only with `session_dir` | `config: relay_uids: only with session_dir` |
| Each uid is a number from 0 to 4294967295 | `config: json: cannot unmarshal number -1 into Go struct field File.relay_uids of type uint32`, from a build with Go 1.26.11. A build with Go 1.27 prints `config: json: cannot unmarshal number -1 into File.relay_uids.0 of type uint32`. |

- With `listen` or `proxy_listen` set too, `check` and `serve` warn: `WARNING session_dir with listen or proxy_listen: a session added over the admin socket is also taken on those listeners, by its key alone`. warmpool sets neither.
- `serve` makes `session_dir`, mode 0700, if it is missing. Its parent must exist. It and each session's dir in it must be a dir, not a symlink, owned by the gateway's uid, with no bits for its group or others. If not, `serve` stops, or the add fails, with `<dir>: want a dir, not a symlink, owned by this uid, mode 0700`.
- So only root and the gateway's own uid can reach a session socket. A uid in `relay_uids` that is neither can't connect.
- `hello` lists `session_sockets` in `features`, and `deny_bounds` too when `audit_max_bytes` is set: then the session sockets' records are bounded, and so is the log.

### What a session's sockets do

- `session.add` makes `<session_dir>/<name>/`, mode 0700, then `gw.sock` and `proxy.sock` in it, mode 0600 whatever `socket_mode` says, made under umask 0177. It acks only once both listen, so a dial after the ack is taken.
- A dir that a crash left is used again, and so is a stale socket in it. A repeated add of the same session changes nothing.
- `gw.sock` serves the model API and `proxy.sock` the CONNECT proxy, with the shared listeners' checks.
- Each serves one request per connection. Every reply on `gw.sock` has `Connection: close`. So each request costs the relay a new connection, and its rate of new connections bounds the requests and refusals too.
- Each connection's peer uid comes from `SO_PEERCRED`, on Linux only: elsewhere every peer is refused. A peer whose uid is not in `relay_uids` gets its connection closed, with no byte back. The gateway logs `<socket>: refused peer uid 1000 (want one of [0])`, or `<socket>: refused a peer: <error>` when the uid can't be read.

A request must carry the session's own key, while the session is live:

| Key | `gw.sock` | `proxy.sock` |
|---|---|---|
| The session's own key | served | served |
| A key or canary of another session, live or in its tomb, a config session's too | 403 `wrong_session`, and an `alert` record | 403 `wrong_session`, and an `alert` record |
| Any other key, or none: a real key, a minted one, the session's own decoy, its own key once it has ended | 401 `session` | 407 `proxy_auth`, whatever `require_session` says |

- The 403 names no session. The `alert` record names both: `{"live":true,"owner":"wp-2","reason":"wrong_session","socket":"wp-1","type":"alert","where":"gw.sock"}`, with `id` too on `gw.sock`. `live` is false for a session in its tomb.
- The refusal's own record has `socket` and no `session`: on `proxy.sock`, `{"code":"wrong_session","decision":"deny","session":"","socket":"wp-1","type":"connect"}`. Every later refusal on either socket names the socket too, with the session.
- A revoke unlinks both sockets, closes every connection they took, requests and tunnels in flight too, and removes the dir, all before its ack. The sweep a second does the same for a session past its TTL.
- When `serve` stops, `gw.sock` drains its requests in flight with the shared listeners. Tunnels end at the exit. Both sockets are unlinked, and the empty dirs stay.

Caps:

- Each session socket is a listener, so `caps.max_conns` (64) caps each one's connections at once.
- `caps.session_sockets_conns` (512) caps the connections across every session socket together. A connection takes a slot of it only once it has come and its peer has passed, so an idle socket holds none.
- The session sockets have a proxy of their own, so their tunnels take none of the shared proxy's `max_conns` slots. `session_conns` still caps each session's tunnels.

### Records on a session's sockets

A session's two sockets share two quotas on the records they write ([#97](https://github.com/dbabi/agent-gateway/issues/97)), so its relay can't fill the log, and needn't bound it:

| Quota | Records | Bound |
|---|---|---|
| Refusals | The record of every other refusal on the session's sockets, before its key matched or after, and its `DENY` line. On `gw.sock` this takes the place of the quota on refusals before a session is known. | 10 at once, then 1 a second |
| Alerts | Its `wrong_session` alerts and their `ALERT` lines, and the records of its canary refusals, 403 `canary` and 502 `canary_reply`, with their `DENY` lines. Apart from the refusals' quota, so a flood of 401s can't hide a key replay or an exfiltration attempt. | 10 at once, then 1 a second |

- A record past its quota is not written, only counted. Each second in which one was, a record holds the count: `{"n":4127,"socket":"wp-1","type":"suppressed"}` for refusals, and `{"n":3550,"of":"alerts","socket":"wp-1","type":"suppressed"}` for alerts, each with a line such as `DENY suppressed=4127 refusals on session wp-1's sockets, past 10 at once and then 1 a second`.
- The refusals still go out in full: only their records are counted.
- A revoke, the sweep after a TTL and the stop write the last counts. The stop writes them before its stop record.
- Ten seconds of flood on one session's sockets, about 75,000 refusals, wrote 20 deny records, 15 alerts and 17 suppressed records, about 35 KB, while the session's own key was served within 43 ms ([results/session/deny-bounds/after.txt](../../results/session/deny-bounds/after.txt)). That run predates the hash chain ([#20](https://github.com/dbabi/agent-gateway/issues/20)). With its 82 to 88 more bytes a record, the same 52 records would take about 39 KB.

## Metrics: `metrics_listen`

`metrics_listen` lists where the gateway serves its metrics on `GET /metrics`, in Prometheus's text format, version 0.0.4 ([#18](https://github.com/dbabi/agent-gateway/issues/18)).
It takes the forms of [`listen`](#listeners-listen-and-proxy_listen), with the same errors, and a Unix socket gets `socket_mode`.
With none, the default, there are no metrics.

```json
"metrics_listen": ["127.0.0.1:9464"]
```

Any other path or method gets 404. Each listener has its own cap of `caps.max_conns` connections at once.

| Metric | Type | Labels | What it counts |
|---|---|---|---|
| `agent_gateway_requests_total` | counter | `vendor`, `endpoint` | Model API requests to one of its endpoints, such as `endpoint="/v1/messages"`. A request to any other path is a refusal, `what="endpoint"`, and no request. Claude Code's `HEAD` probe is neither. |
| `agent_gateway_denials_total` | counter | `vendor`, `what` | Model API refusals, by the `what` of their `Agent-Gateway-Denial` header. Every refusal counts, also one whose audit record a quota left out. So does a stream cut after its 200, which no header names, by the `reason` of its alert record: `reflect` (the real key; a reply refused for it before the head counts as `upstream`, its header's `what`), `canary_reply`, `reply_bytes`, `event_lines` or `event_bytes`. |
| `agent_gateway_upstream_seconds` | histogram | `vendor`, `status` | The seconds from a request's send to the head of the upstream's answer, by its status, in buckets from 5 ms to 5 minutes. An upstream that never answers is a refusal, `what="upstream"`. |
| `agent_gateway_reply_bytes_total` | counter | `vendor` | Bytes of upstream replies passed on to agents, those of a cut stream too |
| `agent_gateway_slot_wait_seconds` | histogram | `slot` | Each wait of a request that found a body slot taken, and its seconds: one of its session's share (`share`), or one of all (`body`). A wait that runs out, for 503 `body_slots`, counts too. |
| `agent_gateway_proxy_denials_total` | counter | `code` | Proxy refusals, by the `code` of their `Agent-Gateway-Denial` header, every one, on the shared listeners and the session sockets |
| `agent_gateway_tunnels_open` | gauge | none | Tunnels open now: CONNECTs answered 200 and not yet closed |
| `agent_gateway_session_requests_total` | counter | `session` | Each live session's model API requests |
| `agent_gateway_session_denials_total` | counter | `session` | The refusals of those requests, their cut streams too |
| `agent_gateway_session_tunnels_total` | counter | `session` | Each live session's CONNECTs answered 200 |

`vendor` is `anthropic` or `openai`. For a refusal of an unknown path it is the one whose error envelope the refusal uses: `openai` under `/openai/`, `anthropic` otherwise.
Every label holds a word of a closed vocabulary, a status code or a session's name: never a key, a canary or a value a request chose, such as its model, a beta, its path or its query. A refusal's `name`, such as the model it refused, stays in its audit record.

The session metrics list only the sessions live at the scrape: a session's counts end with it, so a revoke, a TTL or a [reload](#reload-on-sighup) that drops it or gives it a new key drops its series. One that a reload serves on, with other canaries or another policy, keeps its counts. Every count starts at 0 at each start, and a reload keeps them.
A session whose name holds a key or canary that the audit log forbids, as it is or as the text writes it (a line feed escaped is a backslash and an `n`), is left out, and each scrape then logs `metrics: sessions left out, since each one's name holds a secret value: 1`.
That check takes the audit log's lock, which every request's records wait on, so a name is checked at its first scrape and again only after the forbidden values change, as an added session's values come or a tomb's go. So a scrape takes the lock only when those values changed: `TestTextChecksNamesOnce` scrapes while a record's write holds it. With 64 live sessions and 128 tombs, a scrape took 78 to 120 µs, where it took 5.3 to 7.1 ms when it checked every name each time ([results/metrics/review/bench.txt](../../results/metrics/review/bench.txt)).

Over a Unix socket:

```sh
curl --unix-socket /var/lib/agent-gateway/metrics.sock http://gw/metrics
```

```
# HELP agent_gateway_requests_total Model API requests to one of its endpoints.
# TYPE agent_gateway_requests_total counter
agent_gateway_requests_total{vendor="anthropic",endpoint="/v1/messages"} 1
...
# TYPE agent_gateway_session_requests_total counter
agent_gateway_session_requests_total{session="agent-1"} 1
```

There is no authentication.
On a loopback port, any process on the box can read every live session's name and its counts.
On a Unix socket, `socket_mode` decides, as for the model API's sockets, and a mode with group bits lets the gateway's group read them too.
So keep a metrics socket out of the agents' reach: in the Docker quickstart, the agents' group shares the sockets' volume, `/run/agent-gateway`.

## `policy`

`policy` is the default policy: every session that names none of its own gets it. [`policies`](#policies) names more.
With no `policy` field, everything it can open stays closed: no server tools, no URL images or documents, no MCP servers, the built-in model list and the built-in betas.

| Field | Type | Default | What it opens |
|---|---|---|---|
| `server_tools` | list of strings | `[]` | Server tools (tools the vendor runs), by family |
| `url_images` | boolean | `false` | Image blocks that name a URL |
| `url_documents` | boolean | `false` | Document (PDF) blocks that name a URL |
| `mcp_servers` | boolean | `false` | Remote MCP servers in Anthropic requests |
| `models` | object | the built-in list | Replaces the model allowlist |
| `extra_betas` | list of strings | `[]` | More `anthropic-beta` values to forward |

`server_tools`, `url_images`, `url_documents` and `mcp_servers` each let the vendor reach the network for the agent.
Those requests leave from the vendor, so the proxy's allowlist does not cover them.
Open only what an agent needs.

### `server_tools`

The families are `web_search`, `web_fetch`, `code_execution`, `tool_search`, `advisor`, `file_search`, `code_interpreter`, `image_generation` and `computer_use`.
Any other value is refused: `config: policy.server_tools: "web_crawl": want one of web_search, web_fetch, code_execution, tool_search, advisor, file_search, code_interpreter, image_generation, computer_use`.

- A tool type belongs to a family by its name, or by the family name and `_` as a prefix: `web_search_20250305` is `web_search`.
- A family you open is open for both vendors.
- A server tool of a family that is not open is refused with 403 `server_tool`, at `/tools/<n>/type`.
- Opening `web_fetch` or `code_execution` also forwards that family's betas. The table under [`extra_betas`](#extra_betas) lists them.
- The audit record of each forwarded request lists the families it used, in `server_tools`.
- Codex's own search tool, `{"type": "tool_search", "execution": "client"}`, runs inside Codex. It passes without this field. Only a vendor-run `tool_search` needs it.
- `mcp` is not a family here, and is refused like any other unknown value. Only [`mcp_servers`](#mcp_servers) opens MCP, and only for Anthropic.
- A later turn sends back an open family's own blocks and items as the vendor sent them: search results, code output, citations. Each family's have a closed shape. Those of a family that is not open are refused.
- An open tool's settings may not name state kept on the vendor's side. A `code_interpreter` `container` must be a new one, `{"type": "auto"}`, with `memory_limit` if you want one. A container id, `file_ids` (in a `container` too), `files`, `container_id` and `vector_store_ids` are refused with 403 `field`, at their JSON pointer, such as `/tools/0/vector_store_ids`. So are `parameters`, `input_schema`, `function` and `tools`, where the URL scan skips a client tool's schema. That refuses Anthropic's pinned MCP tool listing, `mcp_toolset.tools`, too. No policy field lists vector stores, so `file_search` can search none yet.

### `url_images` and `url_documents`

| Field | Anthropic Messages | OpenAI Responses | OpenAI Chat Completions |
|---|---|---|---|
| `url_images` | An `image` block with a `url` source | `input_image` with `image_url` | An `image_url` part with a `url` |
| `url_documents` | A `document` block with a `url` source | `input_file` with `file_url` | None |

- The vendor fetches the URL.
- A `data:` URL in an image passes even when `url_images` is `false`. Its bytes are inline, so the vendor fetches nothing.
- When the field is `false`, a URL there is refused with 403 `url_field`. The refusal names the field's JSON pointer, such as `/messages/0/content/0/source/url`.

### `mcp_servers`

With `true`, an Anthropic Messages request may hold `mcp_servers` and use the `mcp` tool family.
Each `mcp_servers` entry may hold `type` (only `"url"`), `url`, `name`, `authorization_token` and `tool_configuration`.
The vendor connects to those servers.
`true` also forwards the MCP betas.

With `false`, the default, a request that holds `mcp_servers` is refused with 403 `field`, at `/mcp_servers`.

`mcp_servers` opens nothing for OpenAI. OpenAI's hosted `mcp` tool (`{"type": "mcp", "server_url": ...}` in a Responses or Chat Completions `tools` list) is refused with 403 `server_tool`, at `/tools/<n>/type`, whatever the policy.

### `models`

`models` maps each vendor to its models, and each model to its maximum output tokens:

```json
"models": {
  "anthropic": {"claude-opus-5-5": 128000, "claude-sonnet-5-5": 128000},
  "openai": {"gpt-5.5": 128000}
}
```

Without `models`, the built-in list applies. It is `DefaultModels` in [internal/schema/policy.go](../../internal/schema/policy.go):

- Anthropic, 128000 tokens each, except `claude-haiku-4-5` at 64000: `claude-fable-5-2`, `claude-mythos-5-2`, `claude-fable-5-1`, `claude-mythos-5-1`, `claude-fable-5`, `claude-opus-5-5`, `claude-opus-5`, `claude-opus-4-8`, `claude-opus-4-7`, `claude-opus-4-6`, `claude-sonnet-5-5`, `claude-sonnet-5`, `claude-sonnet-4-6`, `claude-haiku-5-5`, `claude-haiku-4-5`.
- OpenAI, 128000 tokens each: `gpt-6.2-astra`, `gpt-6.2-sol`, `gpt-6-astra`, `gpt-6.1-sol`, `gpt-6.1-terra`, `gpt-6-luna`, `gpt-6-sol`, `gpt-5.6-sol`, `gpt-5.6-terra`, `gpt-5.6-luna`, `gpt-5.5`, `gpt-5.4`, `gpt-5.4-mini`, `gpt-5.4-nano`, `gpt-5.3-codex`, `gpt-5.2`, `gpt-5.1`, `gpt-5`, `gpt-5-mini`, `gpt-5-nano`.

How the list is used:

- `models` replaces the whole built-in list, for both vendors. A vendor you leave out has no models, so each of its POST requests is refused. `GET /openai/v1/models` carries no model, so `models` does not refuse it.
- A model that is not in the list is refused with 403 `model`.
- A `max_tokens`, `max_output_tokens` or `max_completion_tokens` above the model's maximum is refused with 403 `max_tokens`. The message is `agent-gateway max_tokens: max_tokens: at most <n>`.
- The gateway adds no limit to a request that sets none of them.

| Rule | Error |
|---|---|
| The vendor names are `anthropic` and `openai` | `config: policy.models: "gemini": only anthropic and openai` |
| Each maximum is at least 1 | `config: policy.models.anthropic.claude-opus-5-5: max output tokens must be at least 1` |
| At least one model is named for a vendor in `upstreams`. `{}`, only empty lists such as `{"anthropic": {}}`, or models only for a vendor with no upstream, would refuse every request: a vendor with no upstream gets 502 `upstream_key`. An empty list for one vendor is fine while another, with an upstream, names a model. | `config: policy.models: it names no model of a vendor in upstreams, so every request would be refused; leave it out for the built-in list` |

### `extra_betas`

On a request to `/anthropic`, the gateway forwards only the `anthropic-beta` values it knows.
It knows a built-in list, `Betas` in [internal/schema/schema.go](../../internal/schema/schema.go), and the betas of the families the policy opens:

| Open | Betas it adds |
|---|---|
| `web_fetch` in `server_tools` | `web-fetch-2025-09-10` |
| `code_execution` in `server_tools` | `code-execution-2025-05-22`, `code-execution-2025-08-25` |
| `mcp_servers: true` | `mcp-client-2025-04-04`, `mcp-client-2025-11-20` |

- Any other value is refused with 400 and the vendor's own wording: `capability_rejected: beta_header:<value>`. Claude Code then retries without that beta.
- Claude Code 2.1.333 sends 4 betas that get this 400 today: `per-turn-control-2026-07-01`, `mid-conversation-tool-changes-2026-07-01`, `thinking-token-count-2026-05-13` and `advanced-tool-use-2025-11-20` ([results/e2e-cli/20261201T060846Z/](../../results/e2e-cli/20261201T060846Z/)). In milestone 6, [#126](https://github.com/dbabi/agent-gateway/issues/126) admits each one with its fields, or refuses it with a written reason. Read it before you add one of them here.
- `extra_betas` adds values to the list. `check` accepts any value.
- A beta opens no request field. A field outside the closed schemas is still refused.
- `extra_betas` applies to Anthropic only. On a request to `/openai`, the only `OpenAI-Beta` value the gateway forwards is `responses=experimental`.

The other vendor's beta header is dropped: a request to `/openai` sends OpenAI no `anthropic-beta`, and a request to `/anthropic` sends Anthropic no `OpenAI-Beta`.

## `policies`

`policies` names more policies, so one agent can use a server tool while another cannot ([#16](https://github.com/dbabi/agent-gateway/issues/16)).
A session that names one gets it instead of `policy`: a session in the config file by its [`policy`](#sessions) field, and a session the admin socket adds by `policy` in its [`session.add`](#calls-and-replies).
Every other session gets `policy`.

```json
"policy": {},
"policies": {"search": {"server_tools": ["web_search"]}},
"sessions": [
  {"name": "agent-1", "key": "<agent-gateway mint>"},
  {"name": "agent-2", "key": "<agent-gateway mint>", "policy": "search"}
]
```

Here `agent-2` may use web search, and `agent-1` gets 403 `server_tool` for it.

- Each entry has the fields of [`policy`](#policy), with the same defaults and checks. An error names the entry, as in `config: policies.search.server_tools: "web_crawl": want one of ...`.
- A named policy is whole: it takes nothing from `policy`. A field it leaves out stays closed, or keeps its built-in value, whatever `policy` sets. So with `policy.models` set, a named policy without `models` gets the built-in model list.
- It picks the betas too: a session whose policy opens `web_fetch` may send `web-fetch-2025-09-10`, and the others get 400 `beta_header` for it.
- A policy covers the model API only. The proxy's allowlist and the caps are the same for every session.
- A session keeps its policy for its life. To change an added session's, revoke it and add it again with a new key and new canaries: the old ones stay taken while its [tomb](#ttl-revoke-and-tombs) lasts. To change a config session's, edit its `policy` in the file and [reload](#reload-on-sighup). To change a policy itself, edit the file and restart: a reload refuses a change to `policies`.
- `check` does not warn about a policy that no session names: the admin socket may name it later.

| Rule | Error |
|---|---|
| Each entry has a name. `""` would be the default's. | `config: policies: each policy needs a name` |
| A session's `policy` names an entry | `config: sessions: session agent-2: policy "serch" is not in policies` |
| An entry holds only the fields of `policy` | `config: json: unknown field "server_tool"` |

## `caps`

Each cap is an integer from 0 to its most.
A missing cap, or 0, takes its default.
A value below 0 or past the most is refused before it is used, so no cap can overflow and turn itself off: `config: caps.max_reply_bytes: 9223372036854775807: want 0 (the default) to 1073741824`.

| Cap | Default | Most | What it bounds | Past the cap |
|---|---|---|---|---|
| `max_body_bytes` | 33554432 (32 MiB) | 1073741824 (1 GiB) | A request body as sent, and again after gunzip | 413 `body_bytes`, or 413 `decoded_bytes` |
| `max_reply_bytes` | 67108864 (64 MiB) | 1073741824 (1 GiB) | A reply, buffered or streamed | 502 `reply_bytes`, or the stream is cut |
| `max_bodies` | 6 | 1048576 | Request bodies read and checked at once, across all sessions. One session holds at most half of them (at least 1). | The request waits up to 5 s, or half of `body_timeout_s` if that is shorter, then gets 503 `body_slots` |
| `body_timeout_s` | 60 | 86400 (a day) | Seconds for a request body to arrive in full, from the end of its headers. The headers have 30 s of their own. On the model API it is also the HTTP server's read timeout, from the start of a request: a last bound for a body that no handler reads. | 408 `read_timeout`, or the connection closes |
| `max_conns` | 64 | 1048576 | On the model API: connections at once, on each listener. On each [session socket](#session-sockets-session_dir-and-relay_uids): connections at once. On the proxy: connections whose session key checked out, across all proxy listeners. Apart from those, with `require_session: false`, connections with no key. Apart from both, connections that have not sent their CONNECT yet. | On the model API, a new connection waits. On the proxy, a CONNECT gets 503 `too_many_conns`, and a new connection closes the one that has waited longest for its CONNECT. |
| `session_requests` | 8 | 1048576 | Model requests in flight, per session | 429 `session_requests` |
| `session_conns` | 32 | 1048576 | Proxy tunnels open, per session | 429 `session_conns` |
| `proxy_idle_s` | 300 (5 minutes) | 86400 (a day) | Seconds a tunnel may go with no byte moving either way. A long one-way download or upload is not idle. | The tunnel closes |
| `session_sockets_conns` | 512 | 1048576 | Connections at once across every [session socket](#session-sockets-session_dir-and-relay_uids) together | A new connection waits |

The first four defaults are `DefaultCaps` in [internal/gateway/gateway.go](../../internal/gateway/gateway.go). The other five are set in [internal/config/config.go](../../internal/config/config.go).
On the model API, a 429 refusal and a 503 `body_slots` carry `x-should-retry: true`, and every other refusal carries `false`.
A refusal sent before the request's body is read whole closes the connection, without waiting for the rest of the body. So a client that holds back its body does not keep its `max_conns` slot.

Open bugs:

- `max_conns` on the model API: a connection takes a slot when it is accepted, before its request headers are read, and gives it back only when it closes. The headers have 30 seconds, and an idle keep-alive connection stays open for 2 minutes. So connections with no key can hold every slot, 30 seconds at a time, with headers they never finish, and one session's 64 idle keep-alive connections can hold every slot for 2 minutes. [#116](https://github.com/dbabi/agent-gateway/issues/116) fixes both, in milestone 5.
- `max_conns` on the proxy is shared by every session: two sessions at the default `session_conns` (32) can fill the default 64, and starve a third. Set `max_conns` to at least the number of sessions times `session_conns`. [#117](https://github.com/dbabi/agent-gateway/issues/117) gives each session a fair share, in milestone 5.

Not built yet: `caps.reply_idle_s` ([#113](https://github.com/dbabi/agent-gateway/issues/113), milestone 4) will cut a reply that moves no byte for that long, 300 seconds by default. `check` refuses it today, as an unknown field. Today the gateway waits up to 10 minutes for a reply's headers, then sets no deadline on its body. So a reply that stalls after its headers holds one of its session's `session_requests` slots until one side closes.

### Limits you cannot set

| Limit | Value |
|---|---|
| JSON nesting in a request body | 64 levels |
| JSON values in a request body | 262144 |
| `Content-Encoding` of a request body | `identity` or `gzip` |
| Request headers on the model API | 64 KiB, sent within 30 seconds |
| An idle keep-alive connection on the model API | closed after 2 minutes |
| A reply's headers from the vendor | 64 KiB, within 10 minutes |
| A line, or an event's data, in a streamed reply | 4 MiB. Past it, the stream is cut (`event_bytes`). |
| A pinned dial, to a vendor or for a tunnel | 10 seconds for all the checked addresses |
| A CONNECT request to the proxy | 16 KiB, sent within 5 seconds |

## `proxy`

The proxy is a CONNECT proxy for package registries.
These settings apply only when `proxy_listen` has an entry, except `nat64_prefixes`, which the gateway's own connections to the vendors use too.

| Field | Type | Default | What it is |
|---|---|---|---|
| `allow` | list of strings | `[]` | The `host:port` targets a CONNECT may reach, and no others |
| `require_session` | boolean | `true` | Whether a CONNECT must carry a session key |
| `nat64_prefixes` | list of strings | `[]` | Your network's own NAT64 prefixes, such as `2001:db8:64::/96`. See [`nat64_prefixes`](#nat64_prefixes). |

### `nat64_prefixes`

On an IPv6-only host, NAT64 reaches IPv4 hosts through IPv6 addresses that carry the IPv4 address under a prefix (RFC 6052).
The proxy knows the well-known prefix, `64:ff9b::/96`: an answer under it is public only if the IPv4 address it carries is public.
If your NAT64 uses a prefix of its own, list it here, and its answers get the same check.
Without it, an answer under that prefix that carries a private address, such as `169.254.169.254`, counts as public when the prefix is in `2000::/3`.
An answer under a listed prefix is checked by its IPv4 address alone, even when the prefix is a unique-local one such as `fd00:64::/96`.

Each entry is an IPv6 prefix of length 32, 40, 48, 56, 64 or 96, with no bits set past its length.
`2001:db8:64::/33` gives `config: proxy.nat64_prefixes: "2001:db8:64::/33": a NAT64 prefix is /32, /40, /48, /56, /64 or /96 (RFC 6052)`.

### `allow`

Each entry is a host name and a port, such as `registry.npmjs.org:443`.

- The host is a name, never an IP address. It needs at least two labels, made of ASCII letters, digits and hyphens.
- Write a non-ASCII name in its `xn--` form.
- Upper case is folded to lower case.
- The port is 1 to 65535, with no leading zero.
- A CONNECT must match an entry exactly, host and port. `registry.npmjs.org:443` does not allow `npmjs.org:443` or `registry.npmjs.org:80`.
- With an empty list, every CONNECT is refused.

| Entry | Error |
|---|---|
| `1.2.3.4:443` | `config: proxy.allow: "1.2.3.4:443": host is an IP address` |
| `npmjs:443` | `config: proxy.allow: "npmjs:443": host needs at least two labels` |
| `*.npmjs.org:443` | `config: proxy.allow: "*.npmjs.org:443": host is not an ASCII LDH name (IDNA A-labels only)` |
| `registry.npmjs.org.:443`, with a final dot | `config: proxy.allow: "registry.npmjs.org.:443": host is not an ASCII LDH name` |
| `registry.npmjs.org` | `config: proxy.allow: "registry.npmjs.org": want host:port` |
| `registry.npmjs.org:0443` | `config: proxy.allow: "registry.npmjs.org:0443": port must be 1-65535` |
| `api.anthropic.com` or `api.openai.com`, on any port | `config: proxy.allow: api.anthropic.com:443: the vendors' APIs go through the gateway, never the proxy` |

At each CONNECT:

- The proxy resolves the name itself. If any answer is not a public address, is one of the box's own or in one of its networks, or is in [`deny_prefixes`](#deny_prefixes), it refuses the whole name.
- It looks up the name with a final dot, such as `registry.npmjs.org.`, so the system's DNS search domains never answer for it.
- It connects only to the addresses it checked. A name that changes its answer after the check is never reached at the new address.
- After the 200, the tunnel's first record must be a TLS ClientHello whose server name (SNI) is the CONNECT host, within 10 s, or `caps.proxy_idle_s` if that is shorter. Case does not matter. If the server answers with a HelloRetryRequest, the second ClientHello is checked the same way. So every entry must be a TLS port: plain HTTP or SSH inside a tunnel is refused.
- It relays the tunnel's bytes as they are, that ClientHello first. It never terminates TLS.
- It takes only CONNECT. A plain HTTP proxy request is refused with 405 `plain_http`, so point tools at it with `HTTPS_PROXY`.

Each refusal carries an `Agent-Gateway-Denial: code=<code>` header:

| Status and code | Cause |
|---|---|
| 407 `proxy_auth` | No known session key, while `require_session` is `true` |
| 403 `not_allowlisted` | The target is not in `allow` |
| 403 `llm_vendor` | The target is a vendor API host |
| 403 `non_public` | An answer for the name is not a public address, is one of the box's own or in one of its networks, or is in [`deny_prefixes`](#deny_prefixes) |
| 403 `sni_mismatch` | The tunnel's first record is not a TLS ClientHello for the host. This one comes inside the tunnel, after the 200, so a TLS client sees only a failed handshake. [How It Works](How-It-Works.md#first-record-the-tls-server-name) lists its `what` values. |
| 403 `wrong_session` | On a session's own `proxy.sock`, a key or canary of another session ([session sockets](#what-a-sessions-sockets-do)) |
| 405 `plain_http` | A request that is not CONNECT |
| 429 `session_conns`, 503 `too_many_conns` | A cap. See [caps](#caps). |
| 502 `resolve_failed` | The name does not resolve (`what` `no_such_name`), or the resolver failed (`unavailable`) |
| 502 `dial_failed` | No checked address took the connection within 10 seconds (`timeout`), the last one refused it (`refused`), or the dial failed otherwise (`blocked`) |
| 503 `audit_unavailable` | The audit log could not take the tunnel's record, so no tunnel opens |

The proxy cannot see the HTTP `Host` header inside the TLS session. A CDN that routes by that header (domain fronting) can still serve another site through a tunnel. The npm and PyPI hosts in the examples are on shared CDNs.

### `require_session`

- `true`, the default: a CONNECT must carry a session key in `Proxy-Authorization`. [How an agent sends its key](#how-an-agent-sends-its-key) shows how. Without a known key, it gets 407 `proxy_auth`.
- `false`: a CONNECT with no key, or a wrong one, is served. Any local process that can reach a proxy listener can then use the proxy.
- With `false`, a CONNECT with no key has an empty session in its audit record. `session_conns` does not apply to it. It takes its slot from `max_conns` more that only such connections share, so they can't take a session's. Its refusals, a 503, 405 or 403, are under the quota on refusals with no session, as a 407 is ([`audit_log`](#audit_log)).
- When `proxy_listen` has an entry, `false` logs `WARNING proxy.require_session is false: any local process may use the proxy`.

## `deny_prefixes`

More networks that no DNS answer may be in.
The proxy uses it, and so do the gateway's own connections to the vendors.

```json
"deny_prefixes": ["168.63.129.16/32"]
```

Without this field, every DNS answer still gets two checks:

- It must be a public address: loopback, private, link-local and the other special-purpose ranges are refused. [How It Works](How-It-Works.md#dns-check-of-every-answer) lists them.
- It must not be the box's own: an address on one of its interfaces, or in the network of one of its global addresses, is refused. An IPv6 network counts as at least its /64. The gateway reads its interfaces again at each lookup.

List here what those miss, such as:

- a public address that no agent should reach, such as Azure's platform address `168.63.129.16`;
- the box's own public address when it is on none of its interfaces, as behind the 1:1 NAT of most cloud VMs;
- a network that the box reaches through an on-link route, with no address of its own in it.

The rules:

- Each entry is an IPv4 or IPv6 prefix of any length, `/0` included, with no bits set past its length.
- Write an IPv4 network as IPv4. The gateway checks an IPv4-mapped answer as IPv4, so a prefix such as `::ffff:168.63.129.16/128` would match nothing. It is refused.
- A NAT64 or 6to4 answer whose IPv4 address is in a listed prefix is refused too.
- A name with an answer in a listed prefix gets 403 `non_public` from the proxy. A vendor request to such a host gets 502 `upstream`. The address, and the check that refused it, go only to stderr.
- Names in `unsafe_test_hosts` get no check, this one included.

| Entry | Error |
|---|---|
| `168.63.129.16` | `config: deny_prefixes: netip.ParsePrefix("168.63.129.16"): no '/'` |
| `168.63.129.16/24` | `config: deny_prefixes: "168.63.129.16/24" has bits set past /24` |
| `::ffff:168.63.129.16/128` | `config: deny_prefixes: "::ffff:168.63.129.16/128" is IPv4-mapped: write an IPv4 prefix as IPv4` |

[DECISIONS.md](../../DECISIONS.md) item 44 says why, and what the check of the box's own addresses misses.

## `unsafe_test_hosts`

For tests only. Never use it in production.

It maps a host name to loopback addresses:

```json
"unsafe_test_hosts": {"upstream.test": ["127.0.0.1"]}
```

- The gateway answers that name with those addresses. It does no DNS lookup and no public-address check for it.
- This applies to the upstreams and to the proxy.
- A `base_url` with that host may use plain `http`.
- The name is not added to `proxy.allow`. A proxy target still needs its own entry, such as `registry.test:18129`.
- Each name logs a warning at every `check` and every start: `WARNING unsafe_test_hosts: upstream.test resolves to loopback with no check; never use this in production`.

| Rule | Error |
|---|---|
| The name follows the host rules of `proxy.allow`, so `localhost` is refused | `config: unsafe_test_hosts: "localhost" is no host name` |
| Each address is a loopback IP address | `config: unsafe_test_hosts: upstream.test: "10.0.0.1" is not a loopback address` |

[scripts/e2e-cli.sh](../../scripts/e2e-cli.sh) and [scripts/docker-quickstart.sh](../../scripts/docker-quickstart.sh) use it to send model requests to the stand-in upstream, [cmd/fake-upstream](../../cmd/fake-upstream/main.go).
The end-to-end script's config does it like this:

```json
"upstreams": {
  "anthropic": {"base_url": "http://upstream.test:18129", "key_env": "E2E_ANTHROPIC_KEY"},
  "openai": {"base_url": "http://upstream.test:18129", "key_env": "E2E_OPENAI_KEY"}
},
"unsafe_test_hosts": {"upstream.test": ["127.0.0.1"]}
```

[Testing](Testing.md) shows how to run both scripts.

## See also

- [Getting Started](Getting-Started.md): run the gateway, point Claude Code and Codex at it, and add the proxy.
- [Security Model](Security-Model.md): what each check stops, and the known limits.
- [How It Works](How-It-Works.md): the request path behind each refusal.
- [DECISIONS.md](../../DECISIONS.md): why the config is JSON, why listeners are loopback only, and why `unsafe_test_hosts` exists (items 10 to 12). The later config decisions are items 33, 43 to 45, 49 to 51 and 67 to 71.
- [docs/design/ARCHITECTURE.md](../design/ARCHITECTURE.md): the config file in the design ([section 2.6](../design/ARCHITECTURE.md#26-config-file)), the config and the binary (section 10), and the failure modes and how to recover ([section 13](../design/ARCHITECTURE.md#13-failure-modes)).
- [docs/design/PLAN.md](../design/PLAN.md): the milestones that build the config work above, and their gates.
- [docs/THREAT-MODEL.md](../THREAT-MODEL.md): who can write the config is trusted, and what that trust means.
- [internal/config/config.go](../../internal/config/config.go): the checks themselves.
