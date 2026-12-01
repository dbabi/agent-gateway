# Decisions

Each decision, and why. Newest last.

## 2026-11-29: v0

1. **Go, standard library only, no dependencies.** The brief prefers the stdlib. Everything needed (HTTP, TLS, JSON,
   DNS, gzip) is there, and `go.mod` has no `require` line. That also sidesteps this network's lack of
   proxy.golang.org.
2. **Code adapted from agentbox, not imported.** agentbox's `internal/` packages are not importable from another
   module, and they depend on rootd, auditd and the ledger. Each copied file names its source: the schemas and the
   replay test (`internal/keys`), the canary scanner, the reflect matcher, the address checks (`rootd/resolve`,
   `fw`), pinned dialing (`internal/dial`), the proxy (`internal/proxy`), `ReadBody` (`internal/broker`), the JSON
   limiter (`internal/ops`), and the vendor stand-in (`hack/keys-gate/upstream`).
3. **Pricing, the ledger and budgets were left out.** They are not in the v0 brief. The model allowlist kept each
   model's max output tokens, so `max_tokens` is still capped.
4. **The session's placeholder key is also its first canary.** It is exactly what an agent that tries to leak "its API
   key" would send. The client's own auth header is not scanned (it always holds the key, and it never goes upstream).
   Everything that does go upstream is scanned: forwarded headers and the body. More decoys go in `canaries`.
5. **A canary in a request is blocked (403), not just alerted as in agentbox.** The brief says "blocks". A canary in a
   reply is refused (502) if found before the head goes out, or the stream is cut. The bytes before the match may
   already have reached the agent. That is acceptable for a canary, which is the agent's own value, so only the
   detection matters.
6. **Two scan views added beyond agentbox: JSON-unescaped, and SSE-joined.** Tests showed that agentbox's raw scanners
   miss a canary split by a JSON escape (`\n` inside a string) and a real key split across two SSE delta events (the
   client joins them). Now the request body and buffered replies are also scanned with JSON escapes decoded. Streams
   are also scanned as the joined delta text (Anthropic `text`, `partial_json` and `thinking`; OpenAI Responses
   `delta`; Chat `choices[].delta`). While the joined text ends in what could start the real key, events are held
   back, so the event that would complete it is cut and the earlier ones never reach the agent. An escape split across
   two delta events in `partial_json` was not decoded, until the view kept it open for the next one (60).
7. **The model API has no TLS on the agent side.** The agent talks plain HTTP over a Unix socket or loopback, and the
   gateway does TLS to the vendor. There is no MITM CA to install or trust, and no TLS termination of anything.
8. **The proxy is CONNECT only and authenticates with the session key** in `Proxy-Authorization` (Basic password or
   Bearer). npm, pip, go and curl all accept credentials in `HTTPS_PROXY`. It can be turned off
   (`require_session: false`, which logs a warning).
9. **DNS is resolved in-process.** Every answer must be public, or the whole name is refused (agentbox Appendix B).
   The dial goes only to the checked IPs, in order, within one 10 s budget, so a rebinding answer is never dialed. IP
   literals and LLM vendor hosts are refused on the proxy. The LLM upstreams use the same pinned dialer.
10. **Config is JSON with unknown fields refused.** JSON is stdlib, and YAML or TOML would add a dependency. Real
    keys come only from `key_env` or `key_file`. A session key equal to a real key is refused.
11. **Listeners are Unix sockets or loopback IP literals only, enforced in config and again at bind.** The config
    refuses even `localhost`. Sockets are created under umask 0177, then chmod to `socket_mode` (default 0600; group
    bits allowed, never other).
12. **`unsafe_test_hosts`** maps names to loopback with no DNS and no check, so stand-in upstreams go through the same
    pinned-dial path. It is loopback-only, and every name logs a warning at start.
13. **Denials use the vendor's error envelope**, with an `agent_gateway` member, an `Agent-Gateway-Denial` header and
    `x-should-retry: false` (true only for 429 and 503 `body_slots`). A beta or unknown field gets 400 with the
    vendor's wording, so Claude Code retries without it (measured: 4 betas, 4 retries). Everything else gets 403.
    Unknown endpoints get 404.
14. **Codex's client-run `tool_search` is admitted.** Codex 0.172 sends `{"type":"tool_search","execution":"client"}`
    and runs the search itself over its own deferred tools, so the vendor fetches nothing. Only that exact shape
    passes. A replayed `tool_search_output` has its tools checked like a tools list, so a server tool can't come back
    in a search result.
15. **The audit log refuses secrets.** Every configured real key, session key and canary is forbidden. A record that
    holds one (raw, JSON-escaped, or as the canary scanner finds it: split, base64 or hex) is replaced with an
    `audit_redacted` line, and the write fails. The request path treats any audit failure as "do not forward" (503).
16. **The e2e runs the real CLIs on the host, with an empty HOME and `env -i`.** This means no login, no Bedrock, and
    no user config. A wrapper script that needs the real HOME is skipped by pointing `CODEX=` or `CLAUDE=` at the binary itself.
17. **The Docker quickstart was measured in my own Lima VM** (vz, 2 vCPU, 4 GiB, Ubuntu 24.04, `docker.io`). colima was
    stopped and must not be touched, and the podman machine is shared. Guest port forwarding is off. The gateway image
    is FROM scratch, uid 10001. The agent runs as uid 10002 with `--group-add 10001`, so it can use the sockets
    (0660) but can't replace them, and it can't read the audit volume.
18. **Probes only touch this machine.** The proxy's "allowlisted registry" probe tunnels to the stand-in through
    `unsafe_test_hosts`, not to a real registry. Building the images did download Ubuntu, Debian, npm and Docker Hub
    packages: that is installation, not probing.
19. **Name**: `agent-gateway` is close to agentgateway.dev (an MCP/A2A/LLM gateway). The README names it under prior
    art. A rename is the owner's call before publishing.

## 2026-11-30: fixes from the first audit

20. **The proxy checks each tunnel's TLS server name (#36).** CDNs pick the site by SNI, so a tunnel to an allowlisted
    CDN host could carry TLS to any other name there. After the 200, the proxy peeks the tunnel's first record: at most
    16 KiB (a TLS record's limit), within 10 s or `caps.proxy_idle_s` if shorter. It must be one whole ClientHello whose
    `server_name` holds exactly one `host_name`, equal to the CONNECT host with ASCII case folded; a trailing dot never
    matches. The record is peeked, not consumed, so the tunnel forwards it as it came. The server's first record is
    peeked too, within the same time. If it is a HelloRetryRequest, the client's second ClientHello (after at most one
    ChangeCipherSpec) gets the same check: OpenSSL's server picks its site again by that one's name
    (`results/egress/sni/hrr-openssl.txt`). An answer that is not there in time, or too short to tell, is refused as
    `not_tls`. Anything else gets `403 sni_mismatch`, written into the tunnel (an HTTP client reads it, a TLS client
    fails its handshake), and a `connect` deny record after the allow one. Its `what` is `not_tls` (plain HTTP or
    another protocol, nothing in time, a malformed hello or one split across records), `no_sni`, or `ech`: an Encrypted
    ClientHello is refused, since its outer name proves nothing about the inner one, which picks the site. The SNI is
    never logged: the agent picks it. The parser is new (crypto/tls exports none), as strict as OpenSSL and BoringSSL,
    and fuzzed against crypto/tls's own server. Limits: a Host header for another site inside the TLS (domain fronting)
    stays invisible, and whether it works is the CDN's call. Every tunnel must now carry TLS, so a plain-HTTP entry such
    as `:80` (or SSH on `:22`) no longer works: making a plain-HTTP one work would need a Host-header check.

## 2026-11-30: fixes from the first audit

21. **A refusal made before a session is known has a bounded record** (#28). Any local process can make a 404 or a 401
    as fast as it can connect: one connection that pipelined `GET /x` wrote 4.1 MB of audit log and 2.2 MB of stderr a
    second. Such a refusal now closes its connection (`Connection: close`). Past 10 a second, it gets no record or `DENY`
    line of its own, and one `llm` record a second counts the rest (`"suppressed": n`). A refusal of a known session is
    never suppressed, so a flood can't hide a session's canary refusal.
22. **A session holds at most half the body slots, and a wait for one is short** (#29). One session's 6 trickling
    bodies held every slot, and another session's request waited 2.7 s of a 3 s body timeout. Each session now has a
    share of `max_bodies / 2` (at least 1), taken before a body slot. The wait for both ends at 5 s, or half the body
    timeout if that is shorter, with 503 `body_slots` and `x-should-retry: true`. The body timeout runs from the
    request's arrival, so a body that waited still has at least half of it.
23. **Canaries are scanned before a beta or schema refusal, and a refusal never logs a secret it would quote** (#30).
    A refusal's `ptr` is built from the request's own key names, so a decoy used as a key reached stderr, and its
    audit record became `audit_redacted`, with no session. The canary verdict now comes first, so a canary anywhere
    in a request is 403 `canary`. Then `deny` asks the audit log (`Holds`, the check `Write` runs) about `ptr`, `name`
    and the wording, and leaves out each that holds any configured secret, another session's included. The record is
    then written whole, with its session.
24. **The audit log's check reads the canary views** (#38). A `ptr` segment is at most 64 characters, so a session key
    in nested key names comes split by a `/`, and with a sibling key between its parts the request scan misses it.
    The check was a contiguous match, so the record and the `DENY` line held the key with a `/` in the middle. For
    each secret that is a valid canary, the check now also runs that secret's scanner (built once, in `Forbid`) over
    the line, and `deny` runs the same check before its `DENY` line. It costs about 12 µs per record with 4 secrets
    (results/audit/ptr-split/bench.txt). A real key with bytes outside the canary alphabet is still found only whole.
25. **A refusal before the body is read closes the connection at once, and the server has a read timeout** (#37).
    `net/http` drains an unread body of up to 256 KiB before it reuses or closes a connection, even after a reply
    with `Connection: close`, and with no read deadline it waited forever for a body the client held back. So a
    keyless POST with a `Content-Length` and no body held its `max_conns` slot for good. Such a refusal (404, 401,
    429, 503 `body_slots`, a body cap) now also ends the connection's read deadline, so the drain fails at once and
    the connection closes. `HEAD /anthropic/api/hello` with a body is a 404, not the probe. The server's
    `ReadTimeout` is `body_timeout_s`, a last bound for any body no handler reads; `readBody` lifts its own deadline
    for the reply, so a stream outlives it. There is no `WriteTimeout`: it would cut a long stream.
26. **Each server-tool family's output, sent back on a later turn, has a closed schema of its own** (#44). The
    gateway picked a family by a type's name prefix and checked the blocks and items against one loose schema per
    vendor, before the client's own types. With `tool_search` allowed, Codex's own `tool_search_call` reached that
    schema, so every Codex turn after a client search got a 400 and skipped the URL scan. Code execution's
    sub-tools, MCP's `mcp_tool_use` and OpenAI's `computer_call` matched no family, and fields the vendors send
    (`is_error`, `revised_prompt`) were refused while the rest stayed open. Now a client type is checked as the
    client's first. Each family's blocks, citations and items are listed by type, with the family that made them (a
    `server_tool_use` by its name, sub-tools included), and each is closed: in the shapes of the SDKs generated from
    the vendors' OpenAPI specs (openai-python `ResponseInputItemParam` at d46cf5b and anthropic-sdk-typescript
    `BetaContentBlockParam` at 3ece9e3, read on github.com), and the types Claude Code 2.1.332 and Codex 0.172.0 read.
    That includes a server tool's `caller` (programmatic tool calling), image generation's settings, a batch of
    computer `actions`, and OpenAI's server-run `tool_search_call` and `tool_search_output`: with `tool_search`
    allowed they may say `"execution":"server"` with a null `call_id`, and are checked as the client's are, so the URL
    scan reads them and the output's tools are a tools list. A field the vendor may send as null may come back null.
    A fetched document must be inline, never a `url` source. An MCP result's text may come back with `citations:
    null`, and a citation in it is refused. `computer_call_output`, the client's screenshot, passes only with
    `computer_use` allowed. Limit: a field a vendor adds later gets a 400 on the next turn. Not listed: MCP tool-list
    pinning (an `mcp_tool_listing` block, which the SDK added with the `mcp-client-2026-09-15` beta, one the gateway
    does not forward), and OpenAI's `file_path` annotation, whose tool the SDK does not name.
27. **`tool_choice.tools` is a tools list, and the URL scan skips by position** (#45). OpenAI's `allowed_tools`
    listed any value, so a server tool or an MCP server (`server_url`) passed there under the default policy, and
    no audit record named it. Its entries now get the same check as the body's own tools list, so a server tool
    there is the policy's to allow and is recorded; that keeps a server tool usable there when allowed, where
    names-only references would refuse it. The URL scan skipped any path with a `tools` segment that ended in
    `parameters` or `input_schema`, and any object typed like a server tool's output wherever it sat. A client
    tool's schema is now opaque only at its own positions (an entry of the body's tools list, an input item's, or a
    namespace's, and Chat's `function.parameters`). The scan knows those positions by their shape alone, so the
    schemas let no other entry hold those keys: a server tool may hold none of them (28). A replay is skipped only
    where the schemas route one (`replayAt`): message content and its citations, input items and their annotations.
    So a URL under `tool_choice.tools[0].parameters` or in a citation outside those places is refused.
28. **An allowed server tool's config names no vendor-side state** (#46). Only the URL scan ran over it, so with
    `code_interpreter` allowed, `{"container":"cntr_..."}` reused an existing container and `container.file_ids`
    attached Files API objects from the whole org, and `file_search`'s `vector_store_ids` searched any vector store.
    Now, wherever a tools list holds an allowed server tool (namespaces, search results, `tool_choice.tools`), its
    `container` must be a new one, `{"type":"auto"}` (with `memory_limit`), and a container id, `file_ids`, `files`,
    `container_id` and `vector_store_ids` are refused with 403 `field`, as `never` refuses `container` at the top. So
    are `parameters`, `input_schema`, `function` and `tools`: a server tool has no schema or tools list of its own,
    and the URL scan skips a client tool's schema under those keys by their position, whatever the entry, so a URL or
    a file id there would reach the vendor unscanned. That also refuses Anthropic's pinned MCP tool listing
    (`mcp_toolset.tools`), which came with a beta the gateway does not forward (26). The rest of the config stays the
    vendor's to check, and the URL scan reads it. No policy field lists vector stores, so `file_search` can
    search none: an operator-listed one would need a new field. Limit: a replayed `code_interpreter_call` names its
    `container_id`, and OpenAI's auto mode may reuse an active container named in the context, so an agent that
    knows another container's id can still reach it with `code_interpreter` allowed.
29. **A proxy tunnel is idle only when no byte moves either way** (#47). Each direction set its own read deadline,
    and either one running out closed both. So an HTTP/1.1 download, whose client sends nothing after its request,
    was cut `caps.proxy_idle_s` in while bytes still came down, and an upload the same way. Both directions now share
    the time of the last byte read or written. A read or write deadline that runs out before that time is
    `proxy_idle_s` old is set again to `proxy_idle_s` past it, so each deadline fires about once per idle timeout,
    and a tunnel closes `proxy_idle_s` after its last byte either way (results/egress/idle-one-way/).
30. **An accept error never ends the proxy, and a listener that stops is no clean exit** (#48). `Proxy.Serve`
    returned on any accept error but a timeout, such as EMFILE, and `serve` then shut every listener down, the
    gateway's too, and returned nil, so the process exited 0. With a limit of 24 open files, 30 silent proxy
    connections did exactly that (results/egress/accept-emfile/). `egress.Accept`, used by the proxy and by
    `forward`, now tries any error but a closed listener again after a pause that doubles from 5 ms to 1 s, as
    `net/http` does for the errors it calls temporary. A listener that still stops is logged and takes no other with
    it: `serve` goes on until a signal or until the last listener stops, then returns the error, so the process exits
    1 and a supervisor sees it.
31. **A proxy connection takes a box-wide slot only once its session key checks out** (#49). It took one as it was
    accepted, and had 30 s to send its head, so `max_conns` silent connections with no key starved every session
    with 503 `too_many_conns`. The slot is now taken after the key check, and the head has 5 s: a client sends its
    CONNECT at once. With `require_session: false`, a connection with no key, or a wrong one, takes its slot after
    the head, from `max_conns` more that only such connections share: in the sessions' slots, `max_conns` CONNECT
    heads with no key held every one through the dial and the wait of up to 10 s for a ClientHello they never sent.
    Until its head comes, a connection is one of at most `max_conns` that wait for theirs, and past that a new one
    closes the one that has waited longest. A cap that refused new connections once full would let silent ones
    starve the sessions again, 5 s at a time; with this one, a session's CONNECT is lost only if `max_conns`
    connections arrive while its head is on its way, and all but the last of them still wait for theirs. Only those
    count: a ring of `max_conns` places, which closed whatever it found where a new one went, closed a connection
    that waited alone once `max_conns` more had come and sent their heads. Silent connections no longer get a
    refusal or an audit record each. Not done: the config does not refuse a `max_conns` below sessions times
    `session_conns`, so two sessions at the defaults can still fill the 64 slots.
32. **An IPv6 answer is public only in global unicast, or under NAT64 with a public IPv4 address in it** (#50). The
    IPv6 check was a list of special-purpose ranges, so any address it did not list passed: `::169.254.169.254` and
    `::127.0.0.1` (IPv4-compatible), `::ffff:0:127.0.0.1` (IPv4-translated), `1::1`, `e000::1`. An address outside
    `2000::/3` is now refused as `not_global6`, after the named ranges, so their names stay. Under the well-known NAT64
    prefix, or one in the new `proxy.nat64_prefixes`, an answer is judged by the IPv4 address it carries alone, even
    when the prefix is unique-local: a network's own NAT64 prefix is no less a way to the internet. Without that
    setting, an answer of `<prefix>::a9fe:a9fe` under a network-specific prefix in `2000::/3` still looks global:
    only the network knows the prefix. Each prefix must be /32, /40, /48, /56, /64 or /96 (RFC 6052), the lengths
    the check can read, and it applies to every pinned dial, the vendors' too (results/egress/ipv6-check/).
33. **Each cap has a most, checked before it is used** (#51). `max_reply_bytes` 2^63-1 passed `check`, and the
    gateway's `MaxReply+1` wrapped negative, so every buffered reply went out with an empty body and no stream was
    cut. `body_timeout_s` 9300000000 overflowed `time.Duration` to a negative timeout, which is none. Now a cap below 0
    or past its most is refused before it is converted: 1 GiB for the byte caps, a day for the seconds, and 1<<20 for
    the counts, more files than Linux lets a process hold open by default. 0 still takes the default.
34. **A socket file is replaced only if a dial to it is refused** (#52). `bind` removed any socket at its path, so a
    second `serve` with the same config took the running gateway's path, and when its TCP port was taken, its close
    unlinked the path: the first gateway ran on with no way in and no error. Now `bind` dials the file first. A
    listener that answers is `is in use`, and so was a repeated path in one config, until the config refused it (49).
    Only a refused dial, or a file gone meanwhile, lets it replace the file; any other dial error, such as `EACCES`,
    stops `serve`, since it can't tell. `serve` binds every listener before it serves any. A lock file would also stop
    two `serve`s started at once on one stale socket from both replacing it, and see through macOS refusing a dial
    when a live socket's backlog is full, but a dial covers the second `serve` this was about.
35. **A full connection cap never holds up shutdown** (#53). `limited.Accept` waited for a free slot before it called
    `Accept`, and closing the listener did not wake it. `http.Server.Shutdown` waits for `Serve` to return before it
    closes idle connections or reads its context, so with every slot held, `SIGTERM` waited for a connection to close:
    2 minutes for an idle keep-alive one, 60 s for a withheld body, past the 10 s budget and into a service manager's
    `SIGKILL`. `limited.Close` now ends that wait. `serve` also closes every listener first, the proxy's too, and shuts
    its servers down at once: one at a time, while the first drained a request, the others took new connections and
    tunnels. Shutdown then closes idle connections at once and gives requests in flight the 10 s; the process exit cuts
    what is left, tunnels included. A proxy connection accepted before the stop can still open its tunnel meanwhile.
36. **A stream that breaks upstream breaks for the agent too** (#41). On a read error other than EOF, relay returned,
    and `net/http` ended the agent's chunked reply cleanly, so a client could take a tool call cut off at `rm -rf /`
    for a whole one. Now relay writes the `llm_end` record and aborts the connection (`http.ErrAbortHandler`), as a
    cut does: the agent's read fails, as it would straight from the vendor. Held-back bytes stay held. If the agent's
    request is already over, the read failed because the agent left, and the outcome is `client_gone`, with no log
    line; otherwise it is `upstream_cut`.
37. **The joined stream view reads SSE as the SDKs do, whatever the upstream's framing** (#42). It is the only check for
    a value split across delta events, and it trusted the framing four ways. Now the checked request's `stream`, not the
    reply's `Content-Type`, picks the stream checks: an SDK that asked for a stream parses SSE whatever the type, and
    one that did not parses JSON, so that reply gets the buffered checks and their JSON-unescaped views. A line ends at
    CR, LF or CRLF, an event's `data:` lines are joined with LF, and the event is parsed at the empty line that ends it,
    as the SSE spec says. A client that parses each `data:` line alone reads the lines too, and an event's two readings
    can differ: a delta line inside a document that has none, or a delta split over lines that are no JSON alone. The
    view holds one text, and with either reading in it, a value that spans the event is whole for the other client and
    not for the view, so such an event cuts the stream (`event_lines`). Data that is not one JSON document fails an
    SDK's parse, and its stream, so only the line-by-line reading counts there; vendors send one `data:` line per event.
    Each field of an event is read alone and by its exact name, the last of two members with one name counting, as
    JSON.parse and json.loads read them: before, one field of a type the view did not expect, such as a number for
    `choices` or for a text delta's `thinking`, failed the decode of the whole event and left its delta out, and a
    member named `Delta` replaced `delta`, since encoding/json's structs fold case. The view also reads the text a start
    event opens a block with, since the SDKs start the block's text with it and append the deltas: Anthropic's
    `content_block_start` and `message_start` content (`text`, `thinking`), and OpenAI Responses' `response.created`
    output, `response.output_item.added` item (`arguments`, `content[].text`) and `response.content_part.added` part.
    Before, a value split between a start event and the block's first delta passed whole. Only start events count: a
    done event repeats a whole block. Since the view reads an event only at its end, only whole events go out: a client
    acts on an event only at its end too. The view holds at most 4 MiB, the line it reads and the event's data so far,
    checked on every append; past it the stream is cut (`event_bytes`), where before the line was left out of the view
    and a held key prefix went out at the end. Limit: the view joins every delta in arrival order, as one text, while an
    SDK keeps each content block's, choice's and field's text apart (a choice's `content` and `refusal`), and reads only
    the events it knows, and of a delta only the field its type names. Text that the SDK keeps apart, between two parts
    of a value, hides the value from the view: another block's delta, a `refusal` between `content` deltas, a `thinking`
    in a text delta, or an unknown event.
38. **The joined stream text is checked as the client reads it, and decoded once more** (#43). Each event's JSON
    decodes its delta strings once. The view then decoded the joined text again, for `partial_json` and tool-call
    arguments, which are JSON that a tool decodes, and checked only that. In plain text, which is how a client reads
    text and thinking deltas, the second decode turned a backslash and the letter after it into one control
    character: `\` then a decoy starting with `n`, `t`, `r`, `b` or `f` hid the decoy, while the agent saw it whole.
    Now each form has its own matcher and canary scanner, and events are held while either matcher holds a tail.
39. **The reflect matcher finds the real key in hex, and in every form the canary scanner reads** (#55, #56). It finds
    the key's hex upper- and lowercase, as the canary scanner finds a canary's. The real key is no session canary, so
    before, a hex-encoded real key in a reply passed both checks. It also runs a canary scanner of the key: base64
    wrapped as MIME wraps it or with whitespace in it, hex or percent-encoding in mixed case or with separators, and the
    key split by other bytes passed before, though a lenient decoder or a reader recovers the key from each, and the
    same forms of a decoy were cut. The scanner finds them but holds nothing back, as for a canary (5): a stream that
    splits such a form across events may pass the part before the cut, while the forms the matcher holds back (the key
    raw, its contiguous base64, percent-encoding and hex in one case) never pass in part. It costs one more canary's
    scans: a 1 MiB buffered reply takes 1.2 to 1.8 times as long, and a 1 MiB stream 1.1 to 1.4 times, on a host at load
    average 42 (`results/gateway/reflect-forms/bench.txt`).
40. **Each stream event is checked as the client's JSON parser reads it, as it goes out** (#56). A stream's JSON
    escapes were decoded only in the joined delta text, so a real key or canary behind a `\u` escape in an event
    that carries no delta (`error`, `message_start`, `response.completed`) reached the agent whole. Events go out only
    whole (37), so each batch that goes out, and the rest at the stream's end, is now checked first with its JSON
    escapes decoded once and twice, by the reflect matcher and a canary scanner, as a buffered reply is. It needs no
    hold-back of its own: no byte goes out before its event is checked, and a JSON escape never spans two lines.
41. **The gateway image holds the gateway alone** (#69). The Dockerfile copied `fake-upstream` into the final stage, so
    the image was not the one static binary README.md names, and its 5.4 MB (Docker's figure) covered both binaries.
    Now the stand-in has a stage of its own, `fake-upstream`, which holds it alone and runs as uid 10001, so it can
    log into the gateway's audit volume as before. The default target, the last stage, holds the gateway, the CA
    roots and its two directories. The build stage still builds both, so a default build compiles a stand-in it does
    not ship. CI's docker job lists the image's files and fails if `fake-upstream` is one of them. On disk the
    gateway is 6.8 MB for linux/arm64 and 7.3 MB for amd64 (`results/docker/image-contents/`).
42. **The e2e run checks the session key upstream itself** (#71). README.md says no upstream request carried the
    placeholder, but the script checked only the stand-in's key verdict, so the claim rested on the gateway's own canary
    scan, the code under test. Now the stand-in, which sees every byte, gets the session key (`-placeholder`) and logs
    for each request whether it carried it raw: in any header value, the auth headers included, which its record leaves
    out, the host, the path and query, or the body. Its log never holds the key: where a request put it in a field the
    log copies, such as the query, the line has `<placeholder>`. The script fails on a request so flagged, or with no
    flag at all, on the key in a recorded request, and on an Anthropic request with `Authorization` or an OpenAI one with
    `x-api-key`. Limit: only the raw key counts, and a header name is not read (net/http changes its case).

## 2026-11-30: what warmpool's egress needs

43. **The audit log rotates under `audit_max_bytes` and `audit_keep`** (#85). The log only grew. Once its disk filled,
    every write failed, so every model request and tunnel the gateway allows got `503 audit_unavailable`. #28 bounds
    only the model API's refusals made before a session is known, its 404s and 401s: not the proxy's 407s, and not the
    log. Now, with both fields set, a line that would take the file past `audit_max_bytes` first moves the files aside,
    under the log's lock: `<audit_log>.<keep-1>` is renamed onto `.<keep>`, which drops the oldest, and so on down to
    `<audit_log>`, which becomes `.1`, and a new file is opened. So each line goes whole into one file, and the files
    hold at most (`audit_keep`+1) × `audit_max_bytes`, unless one line alone is longer. A rename or open that fails
    fails the write: the line goes nowhere, an allow record's caller refuses with the 503 as on a full disk, and the
    next write tries again. A path already gone, after a rotation whose open failed or a removal by hand, moves no file,
    so a retry drops no old one. Each shift logs one stderr line, `audit: rotated <audit_log>`, which ends `; dropped
    the oldest file, <audit_log>.<keep>, <n> bytes` when the shift drops one. A restart counts the bytes already in the
    file. Both fields default to 0, no rotation, as before. `audit_max_bytes` is 1 MiB to 1 GiB, the byte caps' most:
    below 1 MiB, a rotation every few records would rename up to 1000 old files under the lock that every request waits
    on. `audit_keep` is 1 to 1000 with it and 0 without: a keep of 0 could mean "keep none", and a keep alone bounds
    nothing. warmpool's 64 MiB and 8 take at most 576 MiB of its 1 GiB audit filesystem (`results/audit/rotation/`).
    Limits: by size only, with no compression and no fsync. Files past a lowered `audit_keep` stay. No outside rotator,
    such as logrotate, could rotate the same file until the reopen on `SIGHUP` (#19, 61). A flood of refusals
    turns the kept files over, and a client with no key can make one: each proxy 407 to a CONNECT with no key gets a
    record of its own, with no rate bound. Here 30,000 of them took 1.9 to 3.1 s, and the `start` record was then in
    neither file of a 1 MiB × 1 log (`results/audit/rotation/flood-*.txt`). At about 100 bytes a record, 576 MiB holds
    about 5.9 million: 6 to 10 minutes at those rates, or about 2 days for one warmpool session, whose relay takes 32
    new connections a second. Without rotation, the same flood fills the disk, so the 503 above, and keeps every record.
    With it, the stderr line is the only trace of what was dropped. A quota on the proxy's refusals with no session,
    like the one #28 put on the model API's, is a follow-up. warmpool's `deny_bounds` also needs a denial bound per
    session socket, which needs per-session sockets first, so `hello` (#15) lists it only with both.

44. **An answer that is the box's own, in one of its networks or in `deny_prefixes` is refused** (#83). Only the
    special-purpose ranges were refused. On a box with a public address, a name that resolved to that address reached
    the box's own services, one that resolved to another address on its LAN reached that host, and Azure's platform
    address 168.63.129.16, which is public, passed. Now an answer that `CheckAddr` passes gets a check of the box
    itself, as agentbox's resolver does: it is refused if it is one of the box's interface addresses (`own_address`), or
    in the network of a global one (`own_prefix`), where an IPv6 network counts as at least its /64, so a DHCPv6 /128
    still covers its LAN. It is also refused if it is in a prefix of the new top-level `deny_prefixes`, which is empty
    by default. The IPv4 address that a NAT64 or 6to4 answer carries gets the same checks (`wraps <IPv4> <check>`). The
    interfaces are read at each lookup that finds addresses, never from a cache, since SLAAC, DHCP and VPNs change them.
    If they cannot be read, the name is refused (on the proxy, 502 `resolve_failed` with `what=unavailable`). The
    refusal is the proxy's 403 `non_public`, or a vendor request's 502 `upstream`, as before
    (`results/egress/own-addrs/`). The address and the check's name go to stderr only: never into the reply, where they
    would tell an agent the box's addresses, nor into the audit record, whose `what` the reply repeats.
    `unsafe_test_hosts` names still get no check. warmpool's design calls this G5, and #15's `hello` is to list it as
    the feature `own_addrs`. Limits: an address that reaches the box but is on none of its interfaces passes, such as
    its public address behind the 1:1 NAT of most cloud VMs. So does a network that the box reaches through an on-link
    route with no address of its own in it: agentbox's resolver also checks each answer's route, through netlink (Linux
    only), and that was left out. List both in `deny_prefixes`. A `base_url` host in one of the box's own networks is
    refused too, and so is every answer under a NAT64 prefix taken from the box's own /64.

45. **Sessions are added, revoked and listed at run time over an admin socket** (#15). Sessions could live only in the
    config file, so a new agent session needed a config edit and a restart, which cut every live stream and tunnel.
    Now `admin_listen` (`unix:/path`) takes one JSON request per line and answers each with one line: `hello` (proto 1,
    the version, `features` and the number of test hosts), `session.add{name, key, canaries, ttl_s}`,
    `session.revoke{name}` and `session.list`. A peer's `SO_PEERCRED` uid must be in `admin_uids`, which has no
    default, and any other peer gets no reply. The socket is always 0600, whatever `socket_mode` says. The caller
    picks the key, as warmpool's egress design asks: warmpool adds the same key again after a gateway restart, while
    its microVMs still hold it, where a minted key would be lost. An added key and its canaries get the config's checks,
    and none may be a real key or a value of a live session or a tomb. The same name with the same key and canaries
    again is a no-op ack, so a caller's resync after it reconnects writes nothing; another key for a live name is an
    error. A name is `^[a-z0-9-]{1,48}$`, in one name space with the config's sessions. `ttl_s` runs from 0 (no expiry,
    for a caller that revokes) to 30 days. `Find` returns only a live session, under a read lock, so a key is refused
    from the instant of its revoke or TTL, before any sweep. A sweep a second ends each session past its TTL, with a
    `session_expire` record. An ended session leaves a tomb that keeps its values taken, and forbidden in the audit
    log, for an hour, with at most 128 tombs, the oldest dropped first. Each forbidden value costs every record about
    3.5 µs, so 128 tombs and 64 live sessions cost about 0.7 ms a record, where the 256 first planned would cost about
    1.1 ms (`results/audit/forbid-count/bench.txt`). `audit.Forbid` now counts: the admin socket forbids an add's
    values before the session can be found and undoes that when the add is refused or a no-op, and `Unforbid` frees a
    value only once every Forbid of it is undone, so an add refused for another session's value never frees it. The
    log's check also returns at once for text under 8 bytes, which no forbidden value fits: `deny` asks it about empty
    fields on every refusal, which would otherwise cost 3 scans of every value. Each session's share of the body slots
    is now made at its first request (`Session.Share`): made once in `Handler`, the shares missed every session added
    later, whose requests all waited out the slot wait for 503 `body_slots`. `listen` and `sessions` may be empty when
    `admin_listen` is set. New records: `session_add`, `session_revoke` and `session_expire`, and `admin` on the start
    record. Evidence: `results/session/admin-socket/` (#15's tests, six mutants each caught, `TestAddedSession` before
    and after, and a macOS run that refuses every peer) and the e2e run `results/e2e-cli/20261201T041459Z/`, after the merge with #83 and #85. Limits:
    Linux only, for `SO_PEERCRED`. Added sessions and tombs live in memory only, so after a restart the caller adds its
    sessions again. Streams and tunnels already in flight on the shared listeners outlive a revoke (#82), and since 60
    a request whose body is still coming is refused once it is in. An ended key's refusal is the plain 401 `session`
    or 407 `proxy_auth`, under the quota of 10 records a second (21). Once its tomb is gone, a dead key may reach a
    record, and an add may use it again. A config session can't be revoked.

## 2026-11-30: fixes from the first audit

46. **A tool search item says who ran the search** (#63). A `tool_search_call` or `tool_search_output` input item had
    its `execution` checked only when it had one, so an item with none passed the default policy, while a
    `tool_search` tools entry passes as the client's only with `"execution":"client"` (14). OpenAI's SDK makes the
    field optional in an input item, and an item that does not say who ran the search is the vendor's to read. Now an
    item with no `execution` is refused, 400 `field` ("Field required"), whatever the policy; with `tool_search`
    allowed, one may still say `server` (26). Codex 0.172.0 always sends it: its protocol's `ToolSearchCall` and
    `ToolSearchOutput` hold `execution: String`, never skipped, and the replay corpus holds both as it sent them (47).
47. **The stand-in answers Codex with a client tool search first, and a Responses tool may say `defer_loading`** (#63).
    No recorded Codex turn ran a search, so the `tool_search_call` and `tool_search_output` schemas were never checked
    against what Codex sends after one: the stand-in answered every Codex turn with a command. Now a streamed Responses
    request that offers `{"type":"tool_search","execution":"client"}`, and holds no `tool_search_output` yet, gets a
    `tool_search_call` of the stand-in's own, whole in one `response.output_item.done`, as Codex's own tests send it.
    The next turn gets the command, as before. Codex 0.172.0 runs the search over its deferred tools and sends back
    what it found: a namespace whose tools each say `"defer_loading": true`. The gateway refused that, 400 `field`, and
    Codex exited 1 (`results/e2e-cli/20261201T002529Z-codex-defer_loading-refused/`). Now a Responses `function` or
    `custom` tool may say `defer_loading`, a boolean, wherever a tools list sits. It only tells the vendor to load the
    tool once a search finds it, and that search is Codex's own, or a server tool the policy must allow. The corpus,
    recorded again from the run that then passed, holds Codex's search turn, and `TestReplay` requires both items.
48. **A name is looked up rooted** (#64). `Addrs` asked the resolver for the host as written, and a resolver applies
    its resolv.conf search list to a name with no final dot: Go's tries `<name>.<search domain>` after the name with
    the default `ndots:1`, and before it with `ndots:5`, the Kubernetes default. So a search domain's wildcard could
    answer for an allowlisted host or a vendor: for a name that does not exist, or with `ndots:5` for any name, with a
    public address that passed the check, or a private one that refused the name. Every tunnel carries TLS (20), and
    the vendor dial checks the certificate, so such an address could not pass for the host, but the dial went there.
    Now `Addrs` asks for the name with a final dot, which a resolver tries alone, and a name that ends in one keeps
    it. `Fixed` (`unsafe_test_hosts`) is still looked up by the name as written. With Go's own resolver and a
    resolv.conf that has a search list, the bare name was asked under a search domain, and is not now
    (`results/egress/rooted-dns/`).
49. **A listener named twice is refused** (#65). `listen` and `proxy_listen` were parsed apart, with no check for a
    repeat, so `check` said `config ok` for a Unix path or a TCP address named twice, in one list or across both, and
    `serve` then stopped at its bind: `is in use` (34), or `address already in use`. Now every listener of both lists
    is compared, and a repeat is refused with both forms named. An address is compared and bound unmapped, with no
    zone (`[::ffff:127.0.0.1]:18120` is `127.0.0.1:18120`). A path is compared with `//` and `/./` read as `/`
    (`/tmp//./gw.sock` is `/tmp/gw.sock`), and bound as written. `..` is not folded: the kernel follows a symlink
    before it applies `..`, so with `/opt/bin` a link to `/app/bin`, `/opt/bin/../run/gw.sock` is
    `/app/run/gw.sock`, while its cleaned form, which this fix bound at first, is `/opt/run/gw.sock`. A path that holds
    a NUL is refused: a bind reads it only up to the NUL. Port 0 is never a repeat: each such listener gets a port of
    its own. The admin socket (45), which binds after the others, is compared too: a listener at its path passed
    `check`, and `serve` stopped at the admin socket's bind (`results/config/dup-listeners/admin-socket.txt`). Limit:
    two names of one file through a symlink or a `..`, or in two cases or two Unicode normalization forms on a file
    system that ignores both, as macOS's APFS does by default, pass, and the second bind stops `serve` with
    `is in use`. Folding case on macOS would refuse two files on a volume that keeps case apart
    (`results/config/dup-listeners/`).
50. **`check` refuses a config that cannot serve** (#66). Four configs passed `check`, then failed every client. A
    `socket_mode` with no owner write, such as `0400`, or with group bits but no group write, such as `0640`, locked
    out the clients it named: a connect to a Unix socket needs write permission on it. An IP literal as `base_url` got
    502 for every request, since the pinned dialer dials only names (9), and so did one with a port and no host name,
    such as `https://:443`, whose URL `Host` is not empty, and one whose host is no ASCII host name: net/http maps a
    host to ASCII before it dials, so fullwidth digits (`https://１２７.０.０.１:9`) reached the dialer as an IP
    literal, and `https://.` asked DNS for the root. A `base_url` host now follows `proxy.allow`'s rule: ASCII
    letters, digits and hyphens, two labels or more, the last not all digits. A final dot may root it, and the dialer
    keeps the dot (48). A socket path as long as `sun_path` failed its bind, which puts a NUL after the path: past 103
    bytes on macOS, 107 on Linux, the size `syscall` gives less one. The path is measured as written, the form that
    binds (49). A `policy.models` that named no model of a vendor in `upstreams` refused every request: `{}` replaced
    the built-in list with nothing, and a vendor with no upstream gets 502 `upstream_key` whatever its models. Each is
    now refused, with its reason. `{}` is not read as the built-in list: a list that names nothing is more likely a
    mistake than a choice. A vendor may still be shut out with an empty list, while another names a model
    (`results/config/check-unservable/`).

## 2026-12-01: what warmpool's egress needs, continued

51. **Each session added over the admin socket has its own two sockets, and they take only its key** (#82). Any
    session's key worked on any listener, so a key saved in a microVM template worked from every clone. Now, with
    `session_dir` and `relay_uids`, `session.add` makes `<session_dir>/<name>/gw.sock` and `proxy.sock`, in a 0700 dir,
    at mode 0600 under umask 0177, and acks only once both listen. A socket hands a connection on only if its
    `SO_PEERCRED` uid is in `relay_uids`, which has no default; any other gets no byte back. Each serves one request per
    connection, as agentbox's brokers do, so every request costs the relay a new connection, and its rate of them bounds
    the requests and refusals too. A request there must carry that session's key, while it is live. A key or canary of
    another session, live or in its tomb, a config session's too, gets 403 `wrong_session` and an `alert` record that
    names both; the 403 names neither. `Store.Owner` finds that session in the index of live and tombstoned values #15
    keeps. Any other key gets 401 `session` on `gw.sock`, and 407 `proxy_auth` on `proxy.sock` whatever
    `require_session` says: a real key, an unknown one, the session's own decoy, its own key once ended. The refusal's
    record has `socket` and no `session`, so it stays under the quota of 10 a second (21); the alert is never under it.
    A revoke, and the sweep after a TTL, unlink both sockets, close every connection they took and remove the dir, all
    before the ack (about 1 ms with a tunnel and a request open). Each socket has its own cap, `max_conns`, and
    `caps.session_sockets_conns` (default 512, the relay's total) caps all of them together. A connection takes a slot
    of that shared cap only once it has come and its peer passed. Taken before the accept, as `limit` takes a listener's
    own, each idle socket would hold one, and from 512 sockets (256 sessions) on, a new session's socket could take no
    connection at all. `TestLimitShared` catches that order. The session sockets' listener holds both caps itself, not
    behind `limit`, so a tunnel's connection is still a `*net.UnixConn` and can pass an EOF on with `CloseWrite`. They
    have a proxy of their own, so one session's tunnels never take the shared proxy's `max_conns` slots. `hello` lists
    `session_sockets` when `session_dir` is set. A `session_dir` is clean, absolute and at most 43 bytes, so
    `<session_dir>/<48-byte name>/proxy.sock` fits a socket path on macOS, 103 bytes. Evidence:
    `results/session/session-sockets/` (the new tests on the base, where any live key worked on a session's listener,
    and after; 12 mutants, each caught by a named test) and the e2e run `results/e2e-cli/20261201T044512Z/`, which
    covers the shared listeners only. Limits: a session with sockets is still taken on the shared listeners by its key
    alone; the config warns when both are set, and warmpool sets no shared one. The alert has no bound of its own beyond
    one request per connection and the relay's rate, until a per-socket bucket (#97) comes. A crash leaves a session's
    sockets and dir until that name is added again, and a clean stop leaves the empty dirs. `SO_PEERCRED` is Linux only,
    so off Linux every peer is refused. A 0700 dir lets only root and the gateway's uid reach a socket, so `relay_uids`
    can usefully name only those.

## 2026-12-01: fixes from the first audit, continued

52. **The body slots bound the canary scans too** (#58). A request gave its body slot back after `schema.Validate`,
    before `requestCanary`, the costliest check: a pass over the body raw and one over each JSON-decoded copy of it.
    So the scans at once were bounded by sessions times `session_requests`, not by `max_bodies`: with `max_bodies` 1,
    4 requests of one session scanned at once (results/gateway/body-cap-scan/). The scan now runs while the request
    holds its slot, given back by the same defer, so `max_bodies` bounds the bodies read and checked at once, as
    README.md says. A slot is held longer, so a request may wait longer for one, up to the same 5 s.
53. **Each vendor gets only its own beta header, and every POST goes as `application/json`** (#59). `send` passed both
    `anthropic-beta` and `openai-beta` to either vendor, while `CheckBetas` checks only the header of the vendor the
    request goes to. So `/openai` took any `anthropic-beta` value to OpenAI, and `/anthropic` any `openai-beta` value to
    Anthropic, both unchecked. A vendor ignores the other's header today, but `base_url` may name any upstream, and one
    that fronts both vendors would honor it. Now each request forwards only its own vendor's beta header, the one
    checked; the other is dropped, not refused, since it means nothing to the vendor the request goes to. The client's
    `Content-Type` stayed as sent too, though the body is checked only as UTF-8 JSON: a POST now goes with
    `Content-Type: application/json`, and a GET with none (results/gateway/cross-vendor-beta/). The canary scan reads
    the beta header that goes, so a canary sent as a beta gets 403 `canary`, not 400 `beta_header`.
54. **A body that can't be read is refused and recorded, and an agent that leaves before the vendor answers ends as
    `client_gone`** (#60). `serve` took any body read error that was not a cap or an encoding for the client gone,
    and wrote nothing, so `net/http` answered `200 OK` with an empty body: a still-connected client that sent a bad
    chunk got that, and the request, its session known, left no audit record. Now any such error gets 400 `field` at
    `/`, `the request body could not be read`, and its deny record. A client that has left gets the refusal nowhere,
    and the record stays. The error itself is not logged: a chunked body's trailer error can quote the client's bytes.
    And a vendor request that failed because the agent left (its context canceled) wrote neither a refusal nor an
    end, so the `allow` record stood alone. It now gets an `llm_end` record, `client_gone`, with no `status` and no
    log line, as a stream the agent leaves does (36) (results/gateway/bad-chunk/). It also gets no reply at all: the
    connection is aborted (`http.ErrAbortHandler`), as it is for an agent that leaves while it waits for a body slot.
    net/http cancels a request's context when the client only half-closes too, as `agent-gateway forward` does once
    its input ends, and writing nothing let net/http answer that client, still reading, with an empty `200 OK`. An
    agent that leaves after the vendor's head and before a buffered body ends as `client_gone` too, aborted the same
    way: before, its read error got 502 `upstream`, `unreachable`, and a `DENY` line, which any agent could make by
    leaving (results/gateway/review-fixes/60-mutants.txt).
55. **An upstream's error reaches stderr only if it holds no secret** (#60). `send`'s error and a stream's read error
    were logged as they were, and Go's HTTP client quotes the upstream's bytes in them: a malformed status line, a
    header line with no colon, a bad chunked trailer line. An upstream that sent the injected key back there put the
    real key on stderr, on main too. Now such a line has the error's text only if `audit.Log.Holds` finds no secret
    in it, as a refusal leaves out the client's text that holds one (23, 24); else it says the text was left out.
    Holds finds the real keys, the session keys and the canaries raw, JSON-escaped and in the canary scanner's forms.
    Go quotes the bytes with `%q`, whose escapes for control bytes (`\x01`) are letters and digits that would split
    a key for the scanner, so the text is also read with them dropped. Logging only the class (`unreachable`,
    `timeout`) would have closed this too, but it drops the dial, DNS and TLS errors an operator needs, which quote
    no reply byte (results/gateway/review-fixes/60-mutants.txt).
56. **A reply's headers are checked as the agent reads them, and a buffered reply only as UTF-8** (#61). The header
    check read each value alone and never a name, so the real key in hex in a header's name, or split across two
    values, reached the agent, which can join them back. Now it reads the headers sorted by name, as the agent gets
    them, three ways: as `name: value` lines, the names alone and the values alone, each on a line of its own. The
    canary scanner drops the separators, so a key split between a name and its value, or across two names or two
    values, is whole for it. The checks read a buffered reply as UTF-8, but Python's `json.loads`, which httpx's
    `Response.json` calls, reads bytes with NULs as UTF-16 or UTF-32: a UTF-16 reply with a secret's first byte
    behind a `\u` escape passed every check, and the SDK decoded the secret whole, on main too. Now a buffered body
    with a NUL byte or invalid UTF-8 is refused (502 `upstream`, `charset`), as JSON in UTF-8 holds neither, and so
    is a reply whose type names a charset other than `utf-8`, since httpx decodes an error body's text by it (UTF-7
    spells `s` as `+AHM-`). The SDKs read a stream as UTF-8 whatever its type. Limit: as in a body, a key split
    across headers with other letters or digits between its parts, such as another header's value, is missed
    (results/gateway/review-fixes/61-mutants.txt).

## 2026-12-01: fast checks

57. **One pass reads every view for every canary** (#10). Each of a session's canaries had a scanner, and each scanner
    read every byte once for each of its 5 views, through a function call a byte, grew a new buffer in each view for
    every 64 KiB, and ran `bytes.Contains` over all each view kept, 10 times a write (the raw value in 3 views, 6
    base64 forms, the hex). A session with a decoy did all that twice for each of a request body's three forms (as
    sent, and JSON-unescaped once and twice).
    Now a `canary.Set` reads each write once: a table gives each byte's class, and one loop appends the byte to each of
    the raw, numbered, base64 and hex views that keeps it. The line views move their place only at a newline, a `:` or a
    `|`, and read every byte only while one is at a line's start or in a dump. All the canaries share the views and
    their tails, one byte short of the longest pattern, and in the hex view as long as it (below). Each view's bytes are
    then searched once for every canary's patterns: each is at least 24 bytes long, so the search reads an 8-byte gram
    every 17 to 64 bytes, looks it up in a table of each pattern's grams at the offsets such a read can land on, and
    compares a pattern in full only where its gram is. Until it has searched 1 KiB, a Set searches pattern by pattern,
    so a short scan with a fresh scanner, such as the reply check's of a few headers (56), builds no table. The
    gateway now `Reset`s one Set between a request's forms, and between a buffered reply's, where it made a new one for
    each: `TestScanReset` checks that `Reset` forgets each line view's place, a text column that a `|` left open too.
    Once a Set's buffers have grown, a write allocates nothing (`TestSetOnePass`; before, a 255 KiB write allocated 176
    times with one canary and 2816 with 16: `results/canary/one-pass/before.txt`). The views, the 64 KiB pieces and the
    points at which a write is searched are the old scanner's, so a Set finds what a scanner for each canary found, even
    a value whose last digits a line number or an `xxd -e` group could still drop after the write, and one form more: a
    value's hex with a `0x` before its last digit, cut between the `0` and the `x` by a write or by a 64 KiB piece of
    one. The `x` drops the `0` from a tail one byte short of the hex, which then held one digit too few, so the old
    scanner missed it. A piece needs no second write: the canary scan reads a request body in one, and the agent picks
    the offset, so a body with no backslash, which gets no unescaped forms, and the `0` at offset 65535 took the session
    key's hex to the vendor, on origin/main 6e5aaa8 too. Now the hex view keeps one byte more, for that `0`
    (`TestScanStream`, `TestScanLarge` and `TestRequestCanary` fail without it: `results/canary/one-pass/hex-tail.txt`).
    No other drop cuts a pattern short: a line number is at most 11 bytes, and the numbered view looks for the raw
    value, half as long as the hex its tail is kept for, while the dump view's tail also holds the digits it may drop.
    So one tail for all the canaries finds what each canary's own would. Before the byte it found more: the longest
    canary's tail held a shorter canary's hex after that drop, where the shorter one's own tail did not, and 4
    `FuzzOracle` seeds pin it (`results/canary/one-pass/shared-tail.txt`). The old scanner, with the byte added, is kept
    as the oracle (`internal/canary/oracle_test.go`): `FuzzOracle` checks each canary against it, alone and in a Set, in
    one write, in two and in writes of 1 to 7 bytes, and `TestOracleLarge` across a 64 KiB boundary. It ran for 3
    minutes on every core, 3.26 million inputs, with no difference (`results/canary/one-pass/fuzz.txt`).
    On a host shared with other agents' builds and VMs, at load average 57 to 69, `scripts/bench.sh` ran the request
    checks of the 16 MiB body at 8.4 to 11.9 MB/s before (origin/main 6e5aaa8,
    `results/bench/gateway-20261201T031103Z.txt`) and at 28.7 to 49.8 MB/s after
    (`results/bench/gateway-20261201T031244Z.txt`). Measured in turns at load 47 to 69, so the load hit both sides
    alike, the checks ran 3.7 to 4.4 times as fast, their canary scans 4 to 10 times, a buffered reply's checks 3.5 to
    4.6 times, a stream's 2.3 to 3.7, and one Scanner over 1 MiB of text 2.9 to 6.8 times
    (`results/canary/one-pass/bench.txt`, from `turns.sh`). Limit: the 200 MB/s the issue asks for is missed, by 3.5 to
    4 times at that load (49.2 to 57.7 MB/s in turns). The body is 17.4 MB, so 200 MB/s leaves 87 ms for the whole
    check, and each half takes more than that alone: `schema.Validate`, which walks the JSON with encoding/json's
    tokens for its caps and then decodes it again, 177 to 258 ms, and the canary scans 141 to 226 ms, since each of
    the body's three forms is still built whole and scanned on its own.

## 2026-12-01: bounds on the records of refusals

58. **A session's sockets bound the records their refusals and alerts write** (#97). Nothing in the gateway bounded how
    many records one session's sockets wrote: one request per connection and warmpool's relay rate bounded them from
    outside. gw.sock's refusals made before a session is known were under the quota every shared listener shares (21),
    so one session's flood took the other sessions' records, and proxy.sock's refusals and every `wrong_session` alert
    had no bound at all: 10 s of flood on one session's sockets wrote 88,008 deny records and 103,634 alerts, 27 MB
    (`before.txt`). Now each session's two sockets share two token buckets (`audit.Quota`) of 10 records at once and
    then 1 a second: one for the record of every other refusal on them, and its DENY line, in place of that shared
    quota; and one for their alerts, apart: the `wrong_session` alerts and ALERT lines, and the records of canary
    refusals (403 `canary`, 502 `canary_reply`) and their DENY lines, so a flood of 401s can't hide a key replay or an
    exfiltration attempt behind a count. A record past its bucket is only counted, and once a second while that lasts,
    `{"type":"suppressed","socket":<name>,"n":<count>}` holds the count, with `"of":"alerts"` for the alerts', and a
    DENY or ALERT line says it. A revoke, a TTL and the stop write the last counts, before the stop record. The same
    flood now writes 20 deny records, 15 alerts and 17 suppressed records, about 35 KB, which count every other refusal,
    while the session's own key is served within 43 ms (`after.txt`). `hello` lists `deny_bounds` only when the session
    sockets and the log are both bounded: with `session_dir` and `audit_max_bytes`. A refusal on proxy.sock names the
    socket now, as gw.sock's do. Evidence: `results/session/deny-bounds/` (before and after, and 12 mutants, each caught
    by a named test) and the e2e runs `results/e2e-cli/20261201T052210Z/`, and `20261201T053639Z/` after the merge with
    #94, and `20261201T060108Z/` after the merge with #99, which cover the shared listeners only. Limits: a session's alerts share one bucket, so a flood of its key
    replays or canary refusals hides the records past it, though not the refusals, which still go out, nor their count,
    and each of those is an attempt already. The buckets' size is fixed, with no config field. The shared listeners keep
    their quota on refusals before a session, and the shared proxy's 407s have none until #98.
59. **The proxy's refusals with no session are under the model API's quota** (#98). `Proxy.refuse` wrote a record for
    each refusal with no session, the 407 to a CONNECT with no key or a wrong one, and with `require_session` false the
    503, 405 and 403 too, with no rate bound and no count: 10,000 CONNECTs with no key wrote 10,000 records in 1.7 s
    (`before.txt`), and #85 measured such a flood turning a rotating log over in minutes (43). Now they are under the
    same quota as the model API's refusals before a session is known (21): an `audit.Quota` of 10 at once and then 10 a
    second. Past it a refusal is only counted, and one `{"decision":"deny","suppressed":n,"type":"connect"}` record a
    second, with a `proxy: DENY suppressed=` line, holds the count. The dial-error log line of a refusal takes its
    record's bound. The same flood now writes 25 records and 2 suppressed records that count the other 9,975, a CONNECT
    with a session key during it gets its tunnel within 10 ms, and 20 refusals of that session keep their 20 records
    (`after.txt`): a known session's refusals are never under the quota, on the proxy as on the model API. The model
    API's quota is that token bucket now too, where it counted 10 records in each second: both come to 10 a second, and
    the bucket can't let 20 through across a second's edge. `serve` writes the proxy's last count before the stop
    record, as it does the model API's. Evidence: `results/egress/refusal-quota/` (before and after, and 7 mutants, each
    caught by a named test) and the e2e runs `results/e2e-cli/20261201T053236Z/`, and `20261201T053924Z/` after the
    merge with #97's branch and main's #94. Limits: one quota covers all the shared proxy listeners, so a flood of 407s
    hides the records of other 407s, though not their count. Like the model API's, it has no config field.

## 2026-12-01: fast checks, continued

60. **The joined text is decoded again as the tool decodes it, across deltas** (#12). A tool joins its `partial_json`
    or arguments deltas and then decodes the JSON, so one escape may span two deltas: `\u00` at the end of one and `2d`
    at the start of the next is a `-`. The view decoded the joined text of each read alone, so an escape split between
    two reads stayed as it was. The real key with `\u002d` for its first `-`, `\u0073` for its first byte or `\n` in its
    middle, and a canary the same way, reached the agent whole when the two deltas came in two reads, on origin/main
    a263dd2 (`results/gateway/split-escape/before.txt`). Now the view keeps an escape still open at the end of a read's
    text, a `\` that starts one or a `\u` short of its four hex digits, and decodes it with the next read's text, or as
    it stands at the stream's end. While one is open, events are held back, as while the text ends in a start of the
    key: it may stand for the key's first byte. `TestSSEText` cuts a text with escapes of each kind between two deltas
    after each of its bytes, in reads of 1, 3, 17 and all of the stream, and gets what decoding it whole gets. In
    `TestReplyChecks`, each of the three escapes inside the real key and a canary, cut after each of its bytes, cuts
    the stream with nothing passed. Five mutants, each caught: no carry, no hold, no check that a backslash starts an
    escape, a search one byte short, and an escape still open at the end left out
    (`results/gateway/split-escape/mutants.txt`). Limit: a surrogate pair split between two reads decodes as two
    U+FFFD, not as its one rune. Neither can be part of a key or a canary, which are ASCII; only a hex dump's text
    column, of which the canary scan reads at most 258 bytes, counts the two bytes more. The review found two more gaps,
    each now with a test that fails without its fix (`results/gateway/review-fixes/12-mutants.txt`). No test sent a
    clean stream with an escape split at a read's end, and the cut cases took a cut for any reason: a hold that cut such
    a stream, or held every event to the end once an escape had been open, passed all 9 packages. Now `\n` or `\u0041`
    split between two `partial_json` or two Chat arguments deltas, a read each, arrives as sent, both deltas before the
    upstream's end, and each cut case ends as `reflect` for the real key and `canary_reply` for a canary. And the view
    read a Chat call's `name` before its `arguments` in every delta (on main too), while the SDKs keep the two apart: an
    upstream that repeats the name beside each arguments delta split the arguments in the view, and the real key or a
    canary split across two of them reached the agent whole, uncut. Now a name counts only in a delta with no arguments
    text, where OpenAI sends it, at the call's start; the raw and per-event checks still read every name. Names in a
    view of their own, as the Python SDK joins them, would hold a stream to its end whenever a name ends in what could
    start the key, as `list_files` does, since no later name need come. Limit: a value split across two names, the
    second beside arguments, hides from the view, as across another block's deltas (37); a server sends a call's name
    whole, in its first delta.

## 2026-12-01: fuzzing, and the e2e runs in CI

61. **Every fuzz test fuzzes for 30 minutes a night, in a job of its own** (#11). The fuzz tests ran only their seeds,
    in `go test`, and the SSE view, `unescapeJSON` and the proxy's request head had none. Three new ones check what the
    code is for, not just that it holds up: `FuzzUnescapeJSON` holds the view to `encoding/json`, as the client reads
    (a string's body decodes as it does, and a document holds each of its strings whole in the view), and checks the
    view is never longer than its bytes; `FuzzSSEText` checks that the text an SDK reads by its own line rules, with a
    BOM at a line's start dropped and kept (`sdkText`, apart from the view's code), is a start of the view's text
    unless the view fails, that the joined text, and why the view stops, are the same however the stream is cut into
    reads, and that the bytes past `end`, which the relay holds back, have given no text; `FuzzProxyHead` feeds a
    connection's first bytes to the proxy, on a shared listener and on a session's own socket, and checks that a head
    that parses gets one answer, that each refusal is byte for byte what `answer` writes for a code on its list, that
    a 200 goes only to a CONNECT with a session's key to a listed entry that is no vendor, that no record holds a key,
    nor any the proxy writes, which the audit log would swap for `audit_redacted`, and that no log line holds one. Its
    inputs say `{key}` where the session key goes, and `{hexkey}` for its hex in DNS labels, so a crasher holds none.
    The review found the first and the last of those checks blind: `FuzzSSEText` held the view only to itself, and
    `FuzzProxyHead` read records the audit log had already swapped, and sent the proxy's log lines nowhere. Each now
    fails on the bug the review found with it (64, 65), and on 7 mutants (`results/fuzz/review/`).
    `.github/workflows/fuzz.yml` lists the fuzz tests with `go test -list`, so a new one joins with no edit, and fuzzes
    each for 30 minutes, 5 jobs at once, from the corpus the last night saved in the Actions cache. `go test` exits 1
    on a crash, which fails the job and uploads the package's `testdata/fuzz/<target>/`, and 0 once the time is up.
    The job's 45-minute timeout leaves room for a crasher's minimizing and the build, so the time running out never
    fails a run: a crash does, or a package that does not build.
    A pull request that changes the workflow fuzzes each for 1 minute. Each new fuzz test caught a mutant of the code
    it fuzzes, all 7 at their seeds (`results/fuzz/mutants.txt`), and fuzzed for 2 minutes on 4 workers on this
    branch with no crash (`results/fuzz/new-targets.txt`); the workflow's commands exit 1 on a crash and 0 at the time
    with none (`results/fuzz/exit-codes.txt`). Limits: the fuzzers check properties, so a bug that keeps them, such as
    a misread field, which `sdkText` reads with the view's own `deltaText`, is left to the unit tests; and no nightly
    run has happened yet, so the first one is the evidence of the workflow itself.
62. **CI runs the e2e run on Linux, with the CLIs the script pins** (#13). `scripts/e2e-cli.sh` ran only on the
    owner's Mac. Now CI's `e2e` job, after `test`, greps the pins out of the script, installs Claude Code with
    `npm install -g` and Codex from its GitHub release, `codex-x86_64-unknown-linux-musl.tar.gz`, runs the script with
    stdin from `/dev/null`, and uploads its run directory. The pins stay in one place: `TestReplayPins` fails if
    `ci.yml` does not read them from the script or names either version itself, and the script stops if a CLI is not
    its pin, so the corpus, the test and the job can't drift apart. On the base, `ci.yml` read no pin, and the test
    failed (`results/ci/e2e/before-after.txt`). The release is not immutable, so the job checks the file against
    `CODEX_SHA256`, GitHub's own digest of it, which the script keeps next to `CODEX_VERSION`: a new Codex version
    needs its digest too, or the job fails. npm's own integrity check covers Claude Code, whose version can't be
    published twice. The script's key fingerprint used `shasum`, which comes with perl: on a Linux box without it, the
    script stopped with exit 127 and no `FAIL` line, so it now falls back to `sha256sum`, which gives the same
    fingerprint. Every run file that holds a key is now deleted, each with its `FAIL` line, before the script fails,
    so no key reaches `results/` or the job's public artifact; at first only the first such file was, and the review
    found a second one left (`results/ci/key-scrub/`). The keys are fake and made per run, as on the Mac, and every
    listener is on loopback.
    Limits: the job installs no `bwrap`, which Codex's read-only sandbox uses on Linux, so there Codex's `echo hi` may
    fail while its turn still goes through the gateway; it runs on amd64 only; and no CI run of it has happened yet,
    so the first one is its evidence.
63. **CI runs the Docker quickstart on the runner's own Docker** (#14). `scripts/docker-quickstart.sh` ran only in the
    Lima VM: it copied the sources from `/src`, the VM's mount of the repo, so on a runner its first step after the
    cleanup failed (`results/ci/docker-quickstart/before-after.txt`), and it ran every `docker` through `sudo`, for a
    login whose `docker` group was not active yet. Now it finds the repo from its own path, which is `/src` in the VM,
    and goes through `sudo` only when `docker info` fails without it, as in the VM; a runner's user is in the group
    already, so there `docker cp` writes as that user and the closing `chown` needs no `sudo` either. CI's `docker`
    job, after its image checks, runs the script into `$RUNNER_TEMP` and uploads that directory, whether it passed or
    not, so its probes, Claude Code's output and the logs are in every CI run; every run file that holds a key is
    deleted before the script fails, as in the e2e run (62), and again from its EXIT trap, so a step that fails after
    Claude Code's output is written, such as a `docker cp` of a log the stand-in never wrote, leaves none either: at
    first such a step skipped the check (`results/ci/key-scrub/`). The job has a 20-minute timeout now. The probes
    still stay on the runner: the allowlisted registry is the stand-in, reached through `unsafe_test_hosts` (18).
    Limits: the script was not run here, only its new lines in a fake repo with a fake `docker` (they read the repo,
    copy the five paths and pick `sudo` or not as they should), and the key check with a fake `docker`; the job runs
    on amd64 only; and no CI run of it has happened yet, so the first one is its evidence.
64. **A stream line that starts with a BOM cuts the stream** (#11's review). The joined view read a line's field by
    its exact name, so a `data:` line behind a UTF-8 BOM (EF BB BF) was no data line for it, and a line of only a BOM
    no empty line. Claude Code 2.1.333's SSE reader drops one BOM at a line's start, and so do the TypeScript SDKs,
    which decode each line with a `TextDecoder` call of its own; the Python SDKs keep it, and read no field there
    (`results/fuzz/review/sse-readers.txt`). So an upstream could split the injected key, or a canary, across two
    text deltas and put a BOM before the second one's `data:`: the stream passed the reflect and canary checks whole,
    with no alert, and Claude Code joined the key, on main too. A line of only a BOM, which ends an event for Claude
    Code, did the same to a delta on two `data:` lines that a junk line after it made no JSON for the view. Now any
    line that starts with a BOM cuts the stream, `event_lines`, as an event that two clients read as two texts does
    (37): no vendor sends one. Reading each line both ways would keep a stream no vendor sends, for a second reading
    of every event, and the two readings group lines into events apart. Through the gateway with the fix, the real
    Claude Code got its two streams cut, asked again with no stream, and its output never held the key; on 8ddaaf8
    the stream passed and its output held the key whole (`results/fuzz/review/bom-e2e.txt`).
65. **A proxy refusal's record leaves out a target that holds a key or a canary** (#11's review). A CONNECT's target
    passes the host grammar, then is named in its refusal's record, and a host may spell the session key's hex in its
    labels: the audit log swapped that 403's deny record for an `audit_redacted` line, which names no session and no
    code. Now `refuse` asks the audit log (`Holds`) about the entry and leaves it out, as the model API's `deny`
    leaves out request bytes that hold a secret (23), so the record is written whole, with its session and code. No
    log line names a refused target. `FuzzProxyHead` could not see this (61): it now fails on an `audit_redacted`
    line, and on a log line in which `Holds` finds a key, and its `{hexkey}` input builds such a host
    (`results/fuzz/review/`). The e2e run with this and 64 passed: `results/e2e-cli/20261201T083325Z/`.

## 2026-12-01: fast checks, continued again

66. **The JSON is decoded in one pass, each view reads a piece in a loop of its own, and a form that would give the hex
    view the same digits skips it** (#10). After 57, `scripts/bench.sh` ran the request checks of the 16 MiB body at
    62.5 to 74.9 MB/s at load average 10 to 19 (`results/bench/gateway-20261201T060339Z.txt`). A CPU profile put half
    of their time in `schema.Validate`, whose token walk and decode each read every byte through encoding/json's
    scanner and unquoted the 16 MiB string, a third in `Set.write`, whose one loop stored each byte into 4 views, and
    the rest in `unescapeJSON` and the two forms it allocates (`results/canary/speed/profile.txt`).
    `decodeLimited` now reads the body once: it counts the values and levels as it builds the tree, so no tree grows past
    the caps, refuses a repeated key, keeps a number's text, and unquotes strings as encoding/json does (a control byte
    or an escape JSON lacks is refused, and a lone `\u` surrogate becomes U+FFFD). A number that a float64 cannot hold is
    still refused, as the walk's decode to a float64 refused it. A string's text up to each escape is copied whole: its
    end is found with `bytes.IndexByte`, and its escapes 8 bytes at a time. The walk and decode it replaced are kept as an
    oracle (`internal/schema/json_oracle_test.go`), and `FuzzDecodeOracle` checks that both give the same tree, refuse
    the same bodies, and refuse the same ones for a cap, which needs a value counted wherever the walk counted one. Its
    first run found one difference: the walk's `More` is false at a `}` where an array's next element would start, so
    it counted no element there. Two seeds pin it, and then 38 million inputs in 3 minutes found none
    (`results/schema/one-pass/fuzz.txt`).
    A `canary.Set` now reads each 64 KiB piece with a loop for each view that needs one, while the piece is in the
    cache, each with no branch, where 57's one loop stored each byte into 4 views and tested it for the line views and
    the `0x` rule. The raw view reads the piece, and the hex view reads what the raw view kept, which holds every hex
    digit, unless the piece may hold a `0x`. The numbered view keeps the raw view's bytes while their tails are the same
    and no line in the piece starts with a number, which the starts of its lines alone tell, and the base64 view while
    the piece holds no `+` or `/`. Until then each is the raw view: it reads nothing and is searched with it. Once it
    has bytes of its own, the numbered view copies the raw view's past each line's start. The dump view reads only from
    each `:` or `|` on. The views, tails and search points are 57's, so `FuzzOracle` still finds each canary exactly
    where the scanner before 57 did: 2.4 million inputs in 3 minutes (`results/canary/speed/fuzz.txt`).
    No test pinned a text column's cap in the dump view's new loop, `dumps`: `TestScanLarge` read a test helper that
    went a byte at a time, so `dumps` could keep a whole piece after a `|` and every test passed (from the review). Now
    that check reads `dumps`, and two `FuzzOracle` seeds put a key's first piece past a column's 258 bytes, after text
    and after bytes that look like `xxd` hex, where a column with no cap joins it to the next line's `xxd` text. Each
    fails on a mutant that stops a column's bytes counting, in `dumps` or in `dump`
    (`results/canary/speed/mutants.txt`).
    `unescapeJSON` copies the bytes between escapes whole. A form decoded with no `\b`, `\f`, `\u`, `\x` or `\X` has
    the hex digits of the form before it, `0x` prefixes and all: no other escape holds a hex digit or stands for one,
    or for an `x` after a `0`. So `requestCanary` calls the new `Set.ResetHex` for it, and the hex view reads nothing.
    `TestRequestCanaryHexEscapes` hides the session key's hex behind each of those escapes, on the first decode and on
    the second after one with only `\\`, and each of 5 mutants of the rule fails it
    (`results/canary/speed/mutants.txt`).
    After, `scripts/bench.sh` ran the request checks of the 16 MiB body at 330.0 to 366.1 MB/s, 47.5 to 52.7 ms, at
    load average 14 to 21 (`results/bench/gateway-20261201T071858Z.txt`), and at 137.4 to 311.3 MB/s while the load fell
    from 54 to 20 (`results/bench/gateway-20261201T071555Z.txt`). In turns with a263dd2, at load 14 to 33, they ran 3.2
    to 6.1 times as fast (263.0 to 348.4 MB/s), the schema check 19 to 28 times and the canary scans 1.9 to 2.5 times
    (`results/canary/speed/bench.txt`). Text made to cost the views the most, 4 MiB of `x`, `0x`, newlines, `:`, `|`,
    `+` or `12` and a newline, scanned 0.93 to 6.1 times as fast in turns, the one below 1 within the noise
    (`results/canary/speed/worst.txt`). `scripts/e2e-cli.sh` passed after the rebase onto #97 and #98: Claude Code
    2.1.333 and Codex 0.172.0 each exit 0, and every upstream request carried the injected key and none the session key
    (`results/e2e-cli/20261201T084019Z/`). Limits: the JSON-unescaped forms are still built whole, up to two copies of a
    body, and a buffered reply's forms are scanned in every view, with no `ResetHex`. The 200 MB/s is the benchmark
    body's: prose whose text has only `\\` and `\n` escapes and no `+`, `/`, `:`, `|`, `0x` or line number, so each view
    skips all it can. 16 MiB of this repo's Go source, with its `//` comments, `:=`, `||`, `0x` constants and escapes in
    strings, makes the views read it: in one `scripts/bench.sh` run at load 16 to 19, its request checks ran at 127.9 to
    145.8 MB/s, short of 200, where the prose ran at 310.9 to 352.2 (`BenchmarkRequestChecks/source-16384KiB`,
    `results/bench/gateway-20261201T084325Z.txt`).

## 2026-12-01: sessions and policy

67. **A session may name a policy of its own, and the default applies otherwise** (#16). One policy covered every
    session, so one agent could not use `web_search` while another was refused it. Now `policies` names more
    policies, each with the fields of `policy` and the same checks, and its errors name it
    (`config: policies.search.server_tools: ...`). A session in the config file names one by its `policy` field, and
    one added over the admin socket by `policy` in its `session.add`; every other session gets `policy`, the default.
    A session names a policy, and never holds one inline: the operator writes every policy in the config, and the
    admin caller only picks among them, so an `admin_uids` caller can open nothing the config does not. A named policy
    is whole, and takes nothing from `policy`: a merge could only open, so a named policy could never close what the
    default opens. `Session.Policy` holds the policy itself, nil for the default, so the gateway has no name to look
    up and no lookup to fail, and a session keeps the policy it was added with. `schema.Validate` and
    `schema.CheckBetas` get that one policy, so a session's policy picks its betas too: web_fetch's opens only for a
    session whose policy opens `web_fetch`. A name that is not in `policies` is refused: in the config, with the name
    quoted, as the config's other refusals quote its names; on the admin socket, with no quote, since its replies
    never quote a request. The same name with the same key and canaries but another policy, or none, is a taken name,
    not a no-op: an ack would leave the old policy in force while the caller believed it changed. A policy is told by
    which one it is, not by its fields. A `session_add` record has `policy` when the add names one, so the audit log
    says what each added session may do. An empty name in `policies` is refused: `""` would be the default's, which a
    session that names none gets. `hello` lists no feature for it: on a gateway without #16, an add that names a
    policy gets `bad request`, and no session is added. Evidence: `results/session/policy/` (`TestSessionPolicy`,
    `TestParsePolicies`, `TestAdminPolicy` and `TestStoreAdd` failed on the base, where one policy covered every
    session; the before run adds to the base only the two fields the tests read, which nothing set or read there; 12
    mutants, each caught by a named test, of which the 4 that drop a field of the parsed policy, `models` among them,
    passed every package until `TestParsePolicies` checked every field).
    Limits: a policy covers the model API only, and the proxy's allowlist and the caps are the same for every session. A
    session keeps its policy until it ends: to change it, revoke the session and add it again with a new key and new
    canaries, since the old ones stay taken while its tomb lasts (45), and a change to a policy in the config file needs
    a restart (#17). `session.list` does not show a session's policy. No e2e run covers a named policy:
    `scripts/e2e-cli.sh` runs both CLIs under the default policy only, and was not run for this change.

## 2026-12-01: operations

68. **`SIGHUP` reloads the config file, and a reload is all or nothing** (#17). A config change needed a restart,
    which cut every live stream and tunnel and lost every session the admin socket had added. Now `serve` reads its
    file again on `SIGHUP`, with `check`'s checks and the environment it started with. It applies the sessions, the
    policy each names (67), their caps, the default policy, `proxy.allow` and the caps but `max_conns` and
    `session_sockets_conns`, which size the listeners' connection slots. `Config.Reloadable` compares every other
    field of the new config with the running one, by reflection, so a field added later is one a reload refuses until
    it is named as reloadable; a change to one, such as a listener, `deny_prefixes`, `require_session`, a new key in a
    `key_file` or `policies`, refuses the whole reload, as a file that fails a check does. Applying part of a file
    would leave the running config matching no file, and a restart would later apply the rest by surprise; the refusal
    names the field and never its value. `policies` stays one of those fields: a session the admin socket added keeps
    the policy it was added with (67), so a named policy a reload changed would be the new one for a config session
    and the old one for an added session, under one name. A request reads the caps once, at its start, and keeps them,
    so a stream in flight is never cut by a reply cap a reload lowered, and the policy once its body is in, a
    session's own as the session its key finds then has it: the policy plays no part once the request is forwarded,
    and read at the start, it held for a body that trickled in for up to `body_timeout_s` after a reload that
    tightened it. A CONNECT reads the allowlist and the idle timeout when its request comes, and a tunnel open stays
    open though its entry is gone.
    `Store.Reload` swaps the config sessions under the store's lock: one the file holds unchanged stays the same
    session, with what it has in flight; one whose canaries or policy alone changed is a new session with its key and
    the file's policy, which takes over what the old one has in flight, its share of the body slots too, so its caps
    hold; any other ends as a revoke ends a session (45), with a tomb for the values the file drops, which a sweep now
    runs for with no admin socket too. A policy is told by its fields here, not by which one it is, as an add tells it
    (67): each reading of the file makes its own, so told by which one, every session with a policy of its own would be
    a new session at each reload. A session given a new key starts with nothing in flight: the old key's requests may
    be someone else's. A request whose key finds no live session once its body is in, after a reload, a revoke or a
    TTL, gets 401 `session` before anything goes to the vendor: a body held back carried an ended key's request there.
    The added sessions and the tombs stay, and a file that uses an added session's name, or a value of an added
    session or a tomb, is refused.
    The file's values are forbidden in the audit log before the store can find them, as an add's are, and the count
    is undone once for each value an old config session held too. A session's caps were the room in two channels made
    at its insert, so a reload could not change them for a session in flight; each session now counts its requests and
    tunnels against a most that its whole store shares, which the reload sets, so a lower cap holds back new ones until
    enough end, and a higher one applies at once, to the added sessions too. Each reload writes a `reload` record, with
    `outcome` `applied` or `refused`; the reason goes to stderr. Evidence: `results/config/reload/` (`TestReload` timed
    out waiting for the reload on the base; 16 mutants, each caught by a named test; the review's fixes, 10 mutants
    each caught, `review-fixes.txt`; the merge with #16, 6 mutants each caught, `merge-104/`). Limits: a lowered
    `max_bodies` leaves the bodies in flight in the slots they took, so for as long as those take, more may be read at
    once than the new cap, and a session's share of the slots is made again at its next request. The HTTP servers' own
    read timeout, a last bound on a body no handler reads, stays the `body_timeout_s` at start. A dropped config
    session's streams and tunnels in flight on the shared listeners run on, as a revoked one's do, and a tunnel stays
    open for as long as bytes move: a leaked key needs a restart too, as the FAQ's steps say. Ending them would need
    the proxy and the gateway to track each session's connections on the shared listeners, as the session sockets do
    theirs.
69. **`SIGHUP` reopens the audit log, and a reopen that can't open it fails closed** (#19). An outside rotator such as
    logrotate moves the file and then asks the program to open it again, and the gateway never did, so it kept writing
    the moved file, which the rotator compresses or removes later. Now the same `SIGHUP` that reloads the config (68)
    first calls `Log.Reopen`, so the reload's record is in the new file. The open runs under the lock `Write` takes,
    so each line goes whole into the moved file or the new one, and the log counts the bytes of the file it opens, so
    its own rotation (43) holds its cap through a reopen, and a `SIGHUP` with no file moved changes nothing. If the open
    fails, every `Write` tries it first and fails until it works: writing on in the moved file would hand records to a
    file the rotator may remove, the way a rotation that fails refuses instead (43). The refusal is 503
    `audit_unavailable` for what must be audited first, as on a full disk. `Close` ends a reopen too. With
    `audit_max_bytes` set, an outside rotator must keep its files apart from `<audit_log>.1` to `.<audit_keep>`, which
    the gateway's own rotation renames: logrotate's `dateext` does. `copytruncate` loses the lines between its copy and
    its truncate, and `compress` without `delaycompress` may read the moved file before the reopen. Evidence:
    `results/audit/reopen/` (8 writers through 20 moves and reopens, every record whose write returned nil in exactly
    one file, whole; through the whole binary, no file came back at the path in 5 s on the base; 7 mutants, each
    caught by a named test). Limits: logrotate sends the signal and goes on, so it can't know when the reopen is done.
70. **Each record holds the hash of the one before it, and `audit verify` names the first break** (#20). Anyone who
    could write the file could edit, remove or cut records, and nothing showed. Now `Write` adds `seq`, one more than
    the line before, and `prev`, the hex SHA-256 of that line without its newline, as agentbox's chain does
    (`internal/audit/chain.go` there). The log keeps both in memory, so the chain runs from file to file across its own
    rotation and a reopen, and `Open` reads the file's last whole line, so a restart goes on from it. An empty file
    starts a chain at seq 1 with 64 zeros as `prev`; a last line with no `seq`, from before the chain, gives seq 1 and
    that line's hash. A line not written whole leaves the chain where it was, so a refused write is no gap, and a
    redacted line is in the chain too. A full disk, a quota or the file size limit takes the part of a line it has room
    for, then fails the write; the log cuts that part off the file at once, so the next line starts a line of its own,
    where run on from that part it would be no record, and the chain would break there for good. A file that ends
    inside a line, after a crash or a cut that failed, has that part cut off before the next line. Each cut logs a
    line to stderr. `agent-gateway audit verify` reads files oldest first: with one path, the log's own old files and
    then the log, and a missing number is an error, and so is a file of another tool's rotation next to the log's own
    old files, such as logrotate's `<audit_log>-20261201`: its name does not say where it goes among them, and with it
    left out, its records' gap read as a removal. With more paths, it reads those, as logrotate names them. It takes the
    first record as given, since rotation drops the oldest files, skips lines from before the chain at its head, and
    then wants each line to be a record with the next seq and the previous line's hash, or a new chain, at seq 1 with
    the zero hash, only at a file's first line. The first line where that fails is the break, named by file and line,
    with nothing of the line quoted, and the command exits 1. There is no marker at each file's start: one would show a
    cut at the oldest file's head, which rotation's drop of whole files makes look the same anyway. Agentbox seals its
    segments, which needs root; a key for the chain would sit on the box next to the files. Evidence:
    `results/audit/chain/` (tests for an edit, a deletion, a truncation at a line's end and inside one, a swap and a
    missing file; on the base the records hold no chain and the binary has no `audit verify`; 16 mutants, each caught
    by a named test; a record costs about 0.8 us and 85 bytes more, `bench.txt`; the review's fixes,
    `review-fixes.txt`). Limits: whoever can write the files can write a new chain over them, so the chain shows only
    edits by someone who does not, or, against a seq and hash kept elsewhere, any rewrite: the record after that seq
    holds that hash as its `prev`. An edit of the last record, or a cut after it, shows at the gateway's next record
    only while it runs. A start goes on from the file as it finds it, so a cut, an edit or a removal made while the
    gateway is stopped leaves the files no break. So the seq and hash kept elsewhere come at every stop and start:
    `Close` logs `audit: closed <audit_log> at seq <n>, sha256 <hash>`, the place the chain ends at, and `Open`
    `audit: opened ...`, the place it goes on from, to stderr, which the journal or `docker logs` keeps apart from the
    audit volume. A start's place that is not the stop's before it shows such a change. A start on a file that is
    gone or empty begins a new chain, which `verify` takes as given at any file's first line, so the file before it
    can lose its last records unseen by `verify`; the closed line before that start names the record that file must
    end with. A start with the log's own rotation does not go on from `<audit_log>.1` instead: a file another tool
    moved may sit between the two, and the chain would name the wrong line. A crash logs no closed line. `verify` reads
    a live file as it is, so a record in the middle of its write can read as cut short.

## 2026-12-01: metrics and operations

71. **Prometheus metrics on a Unix socket or loopback, in the text format written by hand** (#18). The audit log was the
    only signal: a rate of refusals, an upstream's latency or a full pool of body slots showed only to someone who read
    the records, and the refusals past a quota (21, 58, 59) only as counts. Now `metrics_listen`, a list in `listen`'s
    forms, compared with every other listener (49), serves `GET /metrics` in Prometheus's text exposition format,
    version 0.0.4; with none, the default, there are no metrics. A Unix socket gets `socket_mode`, as the model API's
    do, and each listener has its own `max_conns` cap, as theirs do, so a local process that opens connections to it
    holds at most that many of the gateway's file descriptors, and the stop closes them (`TestServeMetricsCap`). The
    module takes no dependency (1), so `internal/metrics` writes the format itself: each family's HELP and TYPE lines,
    its series sorted by their labels, a histogram's buckets cumulative in increasing `le` with `+Inf` equal to
    `_count`, and a label's backslash, double quote and line feed escaped. The families:
    `agent_gateway_requests_total{vendor,endpoint}`, the requests to one of the model API's endpoints;
    `agent_gateway_denials_total{vendor,what}`, every refusal by the what of its `Agent-Gateway-Denial` header, one
    whose record a quota left out too, so a flood the audit log only counts shows here whole, and every stream cut after
    its 200, by the reason of its alert record, since no header names it: a decoy or the real key caught in a stream,
    the way Claude Code and Codex read every turn, is `canary_reply` or `reflect` here, as in its alert, while a reply
    refused for the real key before its head is `upstream`, its header's what;
    `agent_gateway_upstream_seconds{vendor,status}`, a histogram of the seconds from a request's send to the head of the
    upstream's answer; `agent_gateway_reply_bytes_total{vendor}`, the upstream bytes passed on to agents, a cut stream's
    too; `agent_gateway_slot_wait_seconds{slot}`, each wait for a body slot found taken, one of the session's share
    (`share`) or one of all (`body`), with its time, got the slot or not; `agent_gateway_proxy_denials_total{code}`;
    `agent_gateway_tunnels_open`, CONNECTs answered 200 and not yet closed, counted before the 200 goes out; and for
    each live session, `agent_gateway_session_requests_total`, `_denials_total`, its cut streams too, and
    `_tunnels_total` by `session`. The buckets run from 5 ms to 5 minutes, since a vendor may take minutes to start a
    long answer. A label's value is a word of a closed vocabulary (a vendor, an endpoint's path, a what, a code, a
    slot), a status code or a session's name: never a key, a canary, or a model, beta, type, path or query a request
    chose. A refusal's `name`, such as the model it refused, stays in its audit record. A session's counts sit in its
    `Session` (`Counts`), made when the Store takes it, so they end with it and a scrape lists only the sessions live at
    it: a series kept by name would outlive its session, and grow with every session warmpool adds, scraped or not. A
    session that a reload serves on under its key, with other canaries or another policy (68), takes over the old one's
    counts with what it has in flight, so its series goes on, and its requests in flight count there; one that a reload
    gives a new key starts at 0, as it starts with nothing in flight. A session's name is the operator's or the admin
    caller's, not a request's, but one could still hold a value: a session whose name the audit log's check finds a
    forbidden value in (`Holds`), as it is or as the text writes it, is left out, with a stderr line at each scrape that
    counts them and names none. The text writes a line feed as a backslash and an `n`, a letter a value may hold, so a
    name may hold one only once escaped. The check takes the log's lock, which every request's records wait on, and
    scans every forbidden value for each name: with 64 live sessions and 128 tombs a scrape took 5.3 to 7.1 ms, and any
    local process, with no key, could scrape in a loop on `max_conns` connections and slow every request's records. So a
    name is checked at its first scrape and again only once the forbidden values change (`audit.Log.Gen`, which takes no
    lock), and the same scrape takes 78 to 120 µs (`results/metrics/review/bench.txt`) and returns while a record's
    write holds the lock (`TestTextChecksNamesOnce`). A nil `Set` counts nothing, so a Server or a Proxy with no metrics
    needs no check. Evidence: `results/metrics/` (before: four packages of the new tests do not build, and the base's
    binary refuses `metrics_listen` as an unknown field; after; 23 mutants, each caught by a named test, 10 of them for
    the review's fixes, whose tests are in `review/` before and after; and the merge with the reload (68), 3 mutants,
    each caught by a named test, in `merge-108/`) and the e2e run `results/e2e-cli/20261201T072322Z/`, which scrapes the
    metrics once both CLIs are done: they count the session's 9 requests and 4 refusals, as its audit records do, and
    hold no key. Limits: there is no authentication. On a loopback port, any local process reads every live session's
    name and its counts; on a Unix socket, `socket_mode` decides, so a mode that lets the agents' group use the gateway
    lets it read them too, if the socket is in its reach. The latency is the upstream's time to its head, not to its
    last byte, which for a stream the agent's request decides. A session's increments since the last scrape end with it,
    and every count starts at 0 at each start, and a reload keeps it. Claude Code's `HEAD` probe is answered before any
    count.

## 2026-12-01: the threat model

72. **The threat model names the tests behind each check, and a test holds it to the code** (#23). README.md said
    what the gateway does, but not what it protects, from whom, or what it does not stop, and the wiki's Security Model,
    the long form, names no test. `docs/THREAT-MODEL.md`, in the shape of agentbox's, lists the assets, the attackers
    and their goals (G1 to G9), the trust boundaries, each check with the tests that prove it, the checks no test proves
    yet, the known limits with their open issues, and what the tests can't show, each claim checked against the code at
    66ba12b. `TestThreatModel`, in a `docs` package that holds only that test, fails if the page names a test that no
    package declares, one that two packages declare, which would stand in for either, or one that the wiki's Testing
    page does not name; if it links a file that is not there; or if it loses its link from SECURITY.md, README.md or
    the Security Model. It reads each `_test.go` file as Go, so a test in a comment counts for nothing, and only a file
    that this platform or Linux builds counts. So a test renamed, removed or commented out fails `go test` until the
    page names the one that proves that check now (`results/docs/threat-model/`). It reads names, not cases: a case
    dropped from a table test still passes it, and the claims themselves are checked by reading the code at each
    merge. The review of this change found rows whose tests passed with their check removed: each now names a test
    that fails then, one that gained the case it lacked, or it moved to the checks no test proves (`review.txt`, each
    mutant caught). Those are listed there, not tested in this change: the reply's hop-by-hop headers, the vendor
    transport's proxy settings and TLS (no test or run has spoken TLS to an upstream), the forwarded header values
    dropped, another method on a route, `conversation` and `prompt` by name, `checkDir`, the umask a socket is made
    under, and the caps on request headers and admin lines. Limits: a request and its reply are scanned for their own
    session's key and decoys only, so a guest that holds another session's values sends them to the vendor with no
    refusal and no alert (the page lists it, with the probe in `review.txt`). The gateway creates its audit log 0600,
    and a log already there keeps its mode. The merge with main at e14cccd brought the fixes of #10 to #14 and #16 to
    #20, which closed every open issue the page listed but #21 and #22: each row those fixes changed was checked against
    the code again and names their tests, and what each fix leaves, such as the metrics' lack of authentication and the
    hash chain's lack of a key, is under By design (`results/docs/threat-model/merge-105/`).
