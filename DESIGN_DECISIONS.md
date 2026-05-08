# Design Decisions — hiveguard-mcp-wrapper

Crib sheet for the security-load-bearing functions in `gateway.py` and
`hardening.py`. For each, two paragraphs:

1. **The decision** — what the code does and why we chose this approach.
2. **Alternatives considered** — what we rejected, and why.

This document exists so Henry (or any future maintainer) can defend the
design choices in public — to a reviewer, a customer auditor, a hostile
researcher on Twitter — without having to re-derive the reasoning under
pressure. If a question about the wrapper comes back as "but why didn't
you just X?", the answer should be in here.

If something in this doc no longer matches the code: fix one or the
other. They are meant to track 1:1.

---

## Part 0 — Threat model assumptions

The wrapper makes the following assumptions about the environment it
runs in. These are NOT defended internally — if any of them fail to
hold, the wrapper's protections become weaker or invalid. State them
explicitly so a reviewer can see exactly where the security boundary
of this package starts and stops.

1. **TLS termination is upstream.** The wrapper does not terminate
   TLS itself. In any non-loopback deployment, a reverse proxy
   (nginx, Caddy, Cloud Load Balancer) terminates TLS and forwards
   plain HTTP to the wrapper over a private network. If you run the
   wrapper bare on the public internet over HTTP, every defense in
   this package is moot — an on-path attacker reads the bearer token
   and impersonates you. The wrapper's auto-require-token-on-non-loopback
   logic refuses to start in the most obvious misdeployment, but it
   cannot detect "you put me on a public IP without a TLS terminator
   in front."

2. **The bearer token arrives over a secure channel.** Per (1), the
   reverse proxy's TLS is what protects the bearer in transit. The
   wrapper's constant-time compare protects against timing attacks
   *given* a confidential channel. If the channel leaks, no compare
   strategy helps.

3. **The host process is not compromised.** If an attacker has code
   execution on the host running the wrapper, they read the audit
   sink, the process environment (including the bearer token), and
   anything else in process memory. The wrapper protects against
   *callers* who reach the wrapper over MCP; it does not protect
   against an attacker already inside the trust boundary.

4. **Tool implementations behind the gateway are trusted.** The
   wrapper protects against malicious *callers*: bad inputs, SSRF
   attempts, output exfiltration via a benign tool, etc. It does
   NOT protect against a malicious *tool author* who writes a
   `BaseAgent` method that bypasses the scrubber, exfils data
   through side channels, or otherwise abuses its position inside
   the trust boundary. If you run untrusted tool code, you need a
   different security model — process isolation, capability
   restriction, sandboxed execution. The wrapper is the gateway
   between an MCP client and a tool surface; it is not a tool
   sandbox.

5. **The audit sink is monitored.** The default `AuditSink` is
   in-memory and per-process — useful for debugging and as a
   short-term forensic record. Production deployments are expected
   to subclass `AuditSink` and forward to a durable backend (Loki,
   ELK, Datadog, etc.) AND have an operator who reads the alerts.
   Several wrapper defenses (auth-failure rate limiter, lifecycle
   gate, blocked-URL events) emit audit entries that an operator
   should be paged on; without monitoring, those events fall on
   the floor.

If your deployment violates any of (1)–(5), tell us in the SECURITY.md
report channel before deploying — we will help you reason about which
specific defenses still hold and which do not.

---

## Part 1 — Module B gateway primitives (`gateway.py`)

### 1.1 `_normalize_ip_literal(host: str) -> Optional[str]`

**Decision.** Before the URL allowlist runs, we normalize any host that
*could* be an IP address into canonical dotted-quad form. We accept and
canonicalize: standard dotted IPv4, decimal IP (`http://2130706433/`),
hex (`http://0x7f000001/`), octal-octet (`http://0177.0.0.1/`),
IPv4-in-IPv6 (`http://[::ffff:127.0.0.1]/`), and all-zero IPv6
shorthand. The function returns `None` for things that are clearly DNS
hostnames (no leading-zero ambiguity, contains letters, etc.). The
output is what we feed into the private-network check. The point of the
normalization is to defeat the SSRF bypass class where attackers
exploit Python's `urlparse` accepting many weird IP encodings while a
naïve `host == "127.0.0.1"` check misses them all.

**Alternatives considered.** We could have used `ipaddress.ip_address`
directly on the URL host — but that *raises* on non-IP hostnames, and
catching exceptions to drive control flow is exactly the kind of code
that grows brittle. We could have lifted urllib3's host normalization,
but urllib3 normalizes for *connection*, not for *blocklist* — its
output isn't a security boundary. We could have outsourced this entire
problem to a curl-via-subprocess approach, but then the security
boundary moves to "what flags did we pass to curl" which is harder to
audit than 60 lines of pure-Python normalization.

### 1.2 `_resolve_safe_ip(host)` + DNS pinning in `_default_fetch_transport`

**Decision.** For non-IP-literal hosts, the `fetch_url_safe` handler
does ONE DNS lookup (`socket.getaddrinfo`), validates every resolved
address against the blocked-network list, picks the first safe IP
(IPv4-preferred), then rewrites the URL so its host field is the IP
literal. The resulting URL is passed to the httpx-based default
transport, which connects to that IP — and CANNOT re-resolve, because
the URL it received has no hostname to look up. For HTTPS, the
original FQDN is passed alongside as `original_hostname=` and the
transport sets `extensions={"sni_hostname": original_hostname}` so the
TLS handshake presents the FQDN in SNI and cert validation runs
against the FQDN's certificate. The Host header is also set to the
original FQDN so origin servers see the right vhost. This closes the
DNS rebinding TOCTOU window: the validation IP and the connect IP are
the same byte string, by construction, in the same call frame.

If ANY of the N resolved addresses is in a blocked range, the entire
hostname is refused (fail-closed on partial-rebinding). IP-literal
URLs skip resolution entirely — `original_hostname` is None and the
transport falls back to whatever cert the operator put on that IP
(the only sensible behavior for a direct-IP request).

**Alternatives considered.** We could have skipped DNS pre-resolution
and trusted the OS resolver — but then a TTL=1 record can flip between
preflight and connect (this is exactly the bug the v0.2 review caught,
and the reason this section was rewritten). We considered using a
"pinned DNS" library like `dnspython` with an LRU cache — rejected
because httpx already exposes the `sni_hostname` extension and the
URL-rewrite trick lets us pin without a custom resolver. We considered
running the fetch in a subprocess with an iptables-style egress filter
— rejected as way too much operator overhead for a defense that fits
in 80 lines of Python. We considered telling users "put us behind a
reverse proxy that does egress filtering" — rejected because it
pushes a security responsibility to operators who won't realize they
need it; the whole point of this wrapper is that callers DON'T have to
think about this.

The fix shipped in Round 4 after a doc-review caught that the v0.2
implementation merely *checked* the resolved IP and then let urllib
re-resolve at fetch time — i.e., the protection was theoretical, not
real. Tests in `test_round4_dns_pinning.py` prove the fix:
`test_toctou_handler_resolves_only_once`,
`test_toctou_closed_transport_receives_ip_literal_url`,
`test_default_transport_sets_sni_extension_for_https`.

### 1.3 `_is_blocked_url(url: str) -> Optional[str]`

**Decision.** The URL preflight has a layered structure: scheme check
(only http/https/ws/wss allowed), port check (default ports + a small
allowlist; 22/23/3306/5432/etc. are explicitly blocked even on http
schemes), hostname normalization (delegates to `_normalize_ip_literal`),
private-IP range check (uses `ipaddress.ip_address` against a frozen
list of private/loopback/link-local/multicast/unspecified ranges), and
finally a hostname allowlist for known-bad strings (`metadata`,
`metadata.google.internal`, `instance-data`, `localhost`). Each check
returns a specific reason string so audit logs can pinpoint which guard
fired. The order is: cheapest-to-evaluate first, but no early-exit on
schemes — we always run all the checks so a logged "blocked: bad
scheme" never hides a "would also have been blocked: private IP".

**Alternatives considered.** We considered combining all the checks
into a single regex/predicate to make the function shorter — rejected
because regex SSRF defenders are a textbook example of how *not* to do
it (they always miss an encoding). We considered using a pre-built
library like `python-validators` — rejected because we audit our entire
allow/block list and a third-party list could be silently loosened in
an update. We considered making the allowlist configurable per-deploy —
rejected for v0.2 because it widens the attack surface (a user who can
configure the allowlist can also misconfigure it); we will revisit if
operators ask for it, with a strict schema.

### 1.4 `_hash_data_tool` and `_APPROVED_HASHES`/`_BLOCKED_HASHES`

**Decision.** The tool only computes hashes from a strict allowlist:
SHA-2 family (256/384/512), SHA-3 family (256/384/512), BLAKE2 family
(2b/2s). Explicitly blocked: MD5, MD4, SHA-1, RIPEMD-160, SHAKE-128/256.
The blocked list is denied with an `INV-19` error (the HiveGuard
invariant for "no broken crypto"). This isn't because attackers can't
compute MD5 themselves — they obviously can — it's because if MD5
appears in a downstream system's audit log via this gateway, the
downstream operator might assume it's a "safe" hash because it came
from a security-named tool. We want this gateway to be ONLY a source of
known-good crypto so its callers don't have to audit which
hash-data-call was security-grade.

**Alternatives considered.** We could have allowed every algorithm
hashlib supports and let the caller decide — rejected because that
makes us a generic hashing utility, not a security primitive. We could
have allowed MD5/SHA-1 with a "danger" flag that callers must set —
rejected because the existence of the flag becomes the decision point
and operators will set it for "compatibility reasons" without
understanding. The current design is opinionated in exactly the way the
package name promises.

### 1.5 `_random_token_tool`

**Decision.** Uses `secrets.token_bytes` (the OS CSPRNG) for entropy.
Bounds: minimum 16 bytes (128 bits — below this is meaningless for any
security purpose), maximum 4096 bytes (above this and the caller is
almost certainly misusing it; at 4 KiB you're storing a key, not a
session token). Three encodings: hex (default), base64url (URL-safe,
unpadded), base32 (case-insensitive — handy for human-typed codes).
The response field is named `value`, not `token` — this is deliberate
because our output scrubber's word-boundary regex matches `\btoken\b`
and would otherwise redact every successful response. We discovered
this by hypothesis fuzzing in Round 3a (see SECURITY.md).

**Alternatives considered.** We could have used `os.urandom` directly —
identical entropy source under the hood but `secrets.token_bytes` is
the documented "use this for security" API and surfaces clearer intent
in code review. We could have allowed an arbitrary length — rejected
because no legitimate use case I've seen needs more than 128 bytes; the
4096 cap is generous-but-not-infinite as a DoS guard. We could have
shipped a `purpose` parameter that auto-picks a length — rejected
because it adds magic and the user should think about how big a token
they need.

### 1.6 `_verify_hmac_tool`

**Decision.** Uses `hmac.compare_digest` for the comparison — never `==`
on bytes. We accept hex-encoded MACs and decode strictly (any non-hex
character → invalid, length-mismatched → invalid; both return
`{valid: false}` rather than raising, so the caller doesn't leak length
information via exception type). Algorithm allowlist matches the
`_hash_data_tool` allowlist (so we can't HMAC with MD5 either, even
though HMAC-MD5 is technically still cryptographically OK — see §1.4
for the reasoning).

**Alternatives considered.** We considered a `safe_compare` that does
length-padded constant-time compare to defeat the timing-leak on length
— but `hmac.compare_digest` already handles equal-length inputs in
constant time, and we explicitly handle unequal-length as a fast-fail
returning `valid: false` (the timing of the *length check* is not a
useful side channel for an attacker who can already see the MAC length
they presented). We considered allowing raw-byte input — rejected
because MCP transport is JSON, and binary in JSON forces base64 anyway,
so hex is the most consistent string representation.

### 1.7 `_redact_pii_tool` + `_redact_string`

**Decision.** Detects emails, phones (E.164 + common European
formats), IBANs (with full mod-97 check-digit verification — invalid
IBANs are NOT redacted, no false positives on phone numbers that
happen to start with country letters), credit card numbers (Luhn check
required — same anti-false-positive logic), IPv4/IPv6 addresses, and
**Estonian personal codes only** at v0.2. Replacement format is
`[PII:type]` so audit logs can see *what kind* of PII was redacted
without seeing the value. The recursive variant walks dicts/lists;
non-string scalars are left alone.

National-ID coverage is intentionally limited to Estonia at v0.2
because UBava is an Estonian company and that's the variant we can
defend the regex + check-digit logic for. Other EU national IDs are
on the explicit backlog: German Personalausweis, French INSEE, Italian
Codice Fiscale, Spanish DNI/NIE, Polish PESEL, Dutch BSN. Each new
variant is added via contributor PR with a required template:
(a) the regex, (b) the check-digit/control-character algorithm, (c) a
test corpus of at least 50 valid + 50 invalid examples drawn from
public test data — never real PII. We commit to reviewing PRs that
meet this bar; we do not commit to a delivery timeline because the
quality bar matters more than the calendar.

**Alternatives considered.** We considered shipping a "best-effort"
pan-European regex pack at v0.2 — rejected because false positives in
a PII redactor are worse than no redactor at all (operators stop
trusting it; once trust is lost, the next legitimate PII goes
through). We considered using Microsoft Presidio or AWS Comprehend —
rejected because both bring heavy dependencies, both make network
calls in some configurations (which is exactly what this whole gateway
exists to AVOID), and the long tail of accuracy doesn't matter for the
"show your customer that PII was scrubbed" use case. We considered
machine-learning NER for names — rejected because names are
inherently ambiguous (is "Adam" a name or a Bible reference?) and ML
detectors leak through gibberish.

### 1.8 `_validate_input_tool`

**Decision.** A defensive sanitizer for tool inputs: caps string length
(default 64 KiB), array length (default 10,000), nesting depth
(default 16), strips C0 control characters from strings, rejects
strings that aren't valid UTF-8. Returns `{ok: bool, cleaned: ...}` so
the caller can decide what to do. This is intentionally a TOOL, not an
internal hook — agents can call it on any input they're about to use,
and they can also choose not to. We don't auto-apply it because that
would silently mutate caller data.

**Alternatives considered.** We considered making this an automatic
hook on every tool call — rejected because then the caller can't reason
about what they're getting back. Rejected `pydantic.validate_call` as
the implementation because pydantic mutates types in ways that surprise
callers (e.g., ints from string inputs).

### 1.9 `_parse_json_safe_tool`

**Decision.** Wraps the existing `parse_json_strict` from
`hardening.py` — exposes the same depth/keys-per-object caps to MCP
callers. Returns `{ok, parsed | error}` rather than raising. Defaults
match the wrapper's own outer parser: 24 nesting levels, 100k keys per
object. Callers can override per-call.

**Alternatives considered.** Could have used `simplejson` or `orjson`
for speed — rejected because the stdlib `json` module's parse hooks
give us exact depth/key control; speed is not a bottleneck at the
sizes we cap.

### 1.10 `_fetch_url_safe_tool`

**Decision.** The "outbound HTTP" primitive. Pipeline: URL preflight
(§1.3) → DNS pre-resolution (§1.2) → fetch via injected transport →
response cap (1 MiB) → output scrub. Redirects are NOT followed by
default — we return them with a `redirect_blocked: true` flag so the
caller can decide whether to re-call with the redirect target. Per-call
timeout: 10 seconds default, configurable. The transport is injected
(via `fetch_transport=` parameter to `build_gateway_tools`) so tests
can stub it without a network mock library. In production we use
`httpx`'s async client with HTTPS verification on by default and no
ability to disable it from the MCP API.

**Alternatives considered.** Could have used `requests` (sync) +
threadpool for async — rejected because the rest of the wrapper is
async-native. Could have followed redirects automatically up to a small
N — rejected because every hop is an SSRF re-check opportunity that we
prefer to make explicit. Could have allowed cookies — rejected because
this primitive is for one-off fetches, not session management; if you
need cookies, you need a different tool.

---

## Part 2 — Hardening primitives (`hardening.py`)

### 2.1 `secure_token_compare(presented: str, expected: str) -> bool`

**Decision.** Wraps `hmac.compare_digest`, but pads both inputs to a
common length first (using NUL bytes / `\0`, with a minimum padded
length of 64 bytes) before the constant-time compare. The actual
safety mechanism is NOT the choice of pad character (NUL bytes can
appear in tokens in principle); it's the **length-equality check that
runs as the final boolean**: `equal and len(presented) == len(expected)`.
The constant-time compare runs across the full padded buffer
regardless of the original lengths, so the comparison's *time* depends
only on the padded length (a constant-ish), not on the original token
lengths. The length-equality check at the end then rejects any
length mismatch as a separate boolean, with no early return. Together
these mean an attacker observing response timing cannot learn the
expected token's length. Returns `False` for any empty `expected`
(we treat "no token configured" as "no token can match" — fail-closed).
All inputs are encoded to UTF-8 bytes before the compare.

**Alternatives considered.** We could have just called
`hmac.compare_digest` directly — but that returns immediately on
length mismatch, which leaks length information via timing (an
attacker can probe with tokens of varying lengths and notice when the
response time changes). The padding-plus-final-length-check trick
costs us a fixed-size buffer comparison and removes the leak. We
could have used `secrets.compare_digest` — same function, exposed
under two names; we import from `hmac` because that's where the docs
canonically live. We could have used a fixed pad length of 64 always
(rather than `max(len(presented), len(expected), 64)`) — rejected
because tokens longer than 64 bytes (some operators use 96+) would
get truncated; the dynamic max means we always pad to AT LEAST the
longer input.

### 2.2 `AuthFailureLimiter`

**Decision.** In-memory per-source rate limiter with a sliding
window. Defaults: 5 failures in 60 seconds → block for 5 minutes. Uses
a bounded tracking map (10,000 sources max) to prevent memory
exhaustion if an attacker fakes their source-id with random values; on
overflow we fail-closed (drop the new entry, treat it as already at
limit) rather than evicting a legitimate user's record. Stats exposed
via `stats()` for operator visibility.

**Alternatives considered.** Could have used Redis for cross-process
state — rejected because the wrapper is per-process by default and
adding a Redis dependency for a defense-in-depth feature is a heavy
sell. Operators who need shared state across multiple wrapper
processes should put a fronting reverse proxy with rate-limiting in
place; this in-process limiter is a backstop. Could have used
`limits` or `slowapi` — rejected because they bring HTTP-framework
assumptions and we want the limiter to be transport-agnostic.

### 2.3 `ConcurrencyLimiter`

**Decision.** Per-identity in-flight counter (default cap 8). Uses an
asyncio Semaphore acquired/released around each tool call. Distinct
identities have independent caps (we don't have a global cap below the
HTTP transport's `limit_concurrency=256`, deliberately — the per-token
cap is what protects against one tenant DoSing another, and the
transport cap is what protects the host process from socket
exhaustion). On semaphore-not-available we return immediately with a
"concurrent in-flight limit reached" error rather than queueing.

**Alternatives considered.** Could have queued requests — rejected
because queueing makes the caller unable to distinguish "slow tool"
from "queued waiting" and they can't reason about timeouts. Failing
fast is the right behavior for an MCP tool: the caller knows
immediately to retry later. Could have used a per-identity quota with
windowed accounting (X tool calls per minute) instead of just
in-flight cap — rejected because the in-flight cap is what protects
the SERVER from getting overwhelmed; a per-minute cap protects the
COST line and is the operator's call (we expose it as a config knob
but don't enforce a default).

### 2.4 `parse_json_strict`

**Decision.** Stdlib `json.loads` with a custom `object_hook` that
counts keys per object during parse and a depth-counting recursive
descent to reject deeply-nested input *before* the parse completes
materializing the structure. Default caps: 24 nesting levels, 1000
keys per object/array (the wrapper's outer dispatcher overrides this
to 100k for request-level dispatch; per-tool callers like
`_parse_json_safe_tool` set their own). Strict UTF-8: raises on
decode errors instead of replacing with U+FFFD.

**Alternatives considered.** Could have used `ujson` or `orjson` —
neither exposes parse hooks at the depth we need (they prioritize
speed over introspection). Could have parsed the entire structure
then walked it post-hoc — rejected because that means we've already
allocated the deeply-nested structure that DoS'd us; the protection
must be IN the parse loop, not after.

### 2.5 `scrub_output` + `SENSITIVE_SUBSTRINGS` + `_VALUE_SCAN_RE`

**Decision.** Recursive walk over the tool result; for each STRING,
match against a word-boundary regex built from the sensitive-substring
list. For each DICT KEY, do a substring match (keys are short and
deliberate — a key named `api_key` is intentional, not coincidental,
so the false-positive rate is near-zero). When a key matches, the
VALUE is replaced with `[REDACTED]` (the key is preserved for audit
visibility — auditor knows *what was* redacted). When a non-key string
matches, the string itself is replaced with `[REDACTED]`. The
word-boundary regex on values was added in Round 3a after hypothesis
found that random base32 tokens contained literal `TOKEN` ~0.2% of the
time, falsely scrubbing them.

**Alternatives considered.** Could have done substring matching on
both keys and values — rejected (and unrejected via Round 3a after we
found the false-positive rate was unacceptable for value strings).
Could have built a more sophisticated detector that also checks for
JWT-shape, AWS-key-prefix, etc. — rejected for v0.2 as out-of-scope
expansion; the substring list is the conservative core that we can
defend without false positives. Could have made the substring list
configurable — accepted in principle, deferred to v0.3 (we want one
release with the locked list to learn what users actually need).

### 2.6 `enforce_max_body_size` + DEFAULT_MAX_BODY_BYTES (256 KiB)

**Decision.** Two-layer body cap: HTTP transport cap (4 MiB) and
server-layer cap (256 KiB by default, configurable via
`HIVEGUARD_MCP_MAX_BODY_BYTES`). The transport cap exists to defend
the uvicorn process; the server cap is what's right for MCP traffic
specifically (most MCP requests are well under 100 KiB; if you're
sending more, you're probably trying to abuse the parser). The default
is intentionally tight to surface "your tool needs more headroom than
expected" early in development.

**Alternatives considered.** Could have had a single high cap — but
the two-layer structure means a misbehaving tool author who bumps the
server cap doesn't simultaneously expose the transport. Could have
defaulted to 1 MiB to be more permissive — rejected because the
default is the most-used setting and defaults should be the safe
choice; users who need more can explicitly set it.

### 2.7 `validate_headers`

**Decision.** Header allowlist + smuggling defense. Specifically:
reject if both `Content-Length` and `Transfer-Encoding` are present
(classic CL+TE smuggling vector). Reject `Content-Type` other than
`application/json` or `text/event-stream` (no XML, no form, no
multipart — none belong in MCP). Reject any header value that contains
CR or LF (header injection defense). Returns `None` on success or a
short reason string on failure.

**Alternatives considered.** Could have used a permissive header
parser and let the framework reject smuggling at the transport — but
we want the smuggling rejection to log via OUR audit sink so we can
see attempts. Could have returned more verbose error messages with
header names — rejected because that helps the attacker probe; the
reason string is short and goes to the audit log, the wire response is
generic.

### 2.8 `call_with_timeout`

**Decision.** Wraps `asyncio.wait_for` with a default 30s cap. On
timeout we cancel the underlying task — but we don't wait for the
cancellation to complete (some tools may swallow `CancelledError`).
The audit log gets a "tool_timeout" event so operators see slow tools.
Per-tool overrides via the wrapper's `tool_timeout_s` parameter.

**Alternatives considered.** Could have used `asyncio.timeout` (3.11+)
context manager — equivalent semantics, but `asyncio.wait_for` works
on 3.10 and we support 3.10+. Could have implemented soft + hard
timeouts (cancel at T, kill thread at 1.5T) — rejected as YAGNI for
v0.2.

### 2.9 `AuditSink`

**Decision.** In-memory bounded ring buffer (default 10,000 entries).
Each entry: timestamp, event type, structured payload. Subclassable
for production deployments that need durable audit (Loki, ELK,
Datadog). The wrapper's audit sink is INTENTIONALLY in-process so
nothing about audit can fail open in a way that lets bad behavior
through silently — if the durable backend is down, we still have the
last 10,000 events in-process.

**Alternatives considered.** Could have used Python's `logging`
module directly — rejected because logging-output formats are
operator-config and we want a structured event stream that's
introspectable via `audit_log_recent` from inside the wrapper. Could
have made it asynchronous (queue + worker) — rejected because the
write volume is low (one entry per request) and the synchronous write
is simpler to reason about for security-critical paths.

---

## Part 3 — Server-level decisions (`server.py`)

### 3.1 Custom JSON-RPC dispatcher (vs. `mcp.server.Server`)

**Decision.** We implement our own JSON-RPC dispatcher rather than
delegating to `mcp.server.Server`. Reason: every byte that crosses our
trust boundary needs to flow through OUR pipeline (header validation
→ body cap → auth check → JSON parse with our depth caps → tool
routing → concurrency limit → output scrub → audit), and we have to
own each of those stages because they encode HiveGuard policy. The
official `mcp.server.Server` is structured around a callback model
that doesn't easily expose the bytes-in-bytes-out boundary we need
the policy to wrap. We DO validate that our outputs conform to the
official `mcp.types` Pydantic models — see
`tests/test_mcp_conformance.py` — so any official client can consume
our server.

**Alternatives considered.** Use `FastMCP` — rejected because it
takes more control over transport than we're willing to cede. Use
`mcp.server.Server` and inject middleware — explored, but the
middleware hooks don't run in the order we need (auth must happen
BEFORE JSON parse; the SDK's stages don't separate them). Periodically
re-evaluate as the SDK matures.

### 3.2 `_wrap_call_tool_result`

**Decision.** Tool results are wrapped into the MCP-spec
`CallToolResult` shape: `content: [TextContent]` with the
JSON-serialized payload, `structuredContent: <dict>` with the typed
payload, `isError: false`. Both content forms are provided so
text-only clients (older MCP clients, or code that just wants the
string representation) and structured clients (modern, prefer
`structuredContent`) both work. This was added in Round 4 after the
conformance test caught that we were returning raw dicts under
`result`, which would have broken every real MCP client.

**Alternatives considered.** Provide only `structuredContent` — the
spec marks it optional and `content` required, so we must provide
content. Provide only `content` — works but requires every client to
re-parse the JSON string, throwing away the typed structure. The
two-track approach is what every MCP server I've audited does.

### 3.3 Tool-error → JSON-RPC error (vs. `isError: true`)

**Decision.** When a tool fails (timeout, invariant violation,
unhandled exception), we currently return a JSON-RPC error envelope.
The MCP spec recommends returning `CallToolResult` with `isError: true`
so the model can read the failure message. We chose JSON-RPC errors
because they're a stronger signal — a model can't accidentally feed
the failure into its next prompt as if it were a successful response.
This is documented in `test_conformance_call_tool_error_is_isError_true`
and is a known divergence from spec-recommended behavior; if we change
it, update the test.

**Alternatives considered.** Return `isError: true` — spec-compliant
but lets a confused agent treat the error as data. Hybrid: return
JSON-RPC for protocol errors, `isError` for tool errors — good middle
ground.

**Decision criterion for revisiting:** we hold the current behavior
unless a real MCP client meaningfully breaks because of it (i.e., a
user reports that their agent framework crashes/loops/silently swallows
errors when receiving a JSON-RPC error envelope from a tool call). If
that report comes in, we revisit. If we hit v0.5 with no such report,
we treat the divergence as permanent and remove the "deferred" label
from this section. Rationale: the spec is a recommendation, not a
mandate; we lean into the safer-by-default choice until evidence shows
it costs more than it gains.

### 3.4 Loopback-only by default + auto-require-token on non-loopback

**Decision.** When binding to 127.0.0.1, no token is required by
default. When binding to anything else, we REFUSE TO START unless
`HIVEGUARD_MCP_TOKEN` is set in the environment. This makes the
"localhost dev experience" frictionless while making the "I just
exposed it to the internet" experience IMPOSSIBLE without an explicit
token. The override (`require_token=False` on non-loopback) exists
for testing only and we log a stern warning when it's used.

**Alternatives considered.** Always require a token — rejected
because it adds friction for the most common dev case (running a tool
locally, calling it from an agent on the same machine). Never require
a token — rejected because operators will deploy it accidentally. The
auto-require-on-bind heuristic is the only behavior that's safe by
default AND ergonomic for dev.

---

## Part 4 — Things deliberately NOT in the wrapper

This section exists so a reviewer can see the explicit no-decisions:

- **TLS termination.** Reverse proxy's job. We document this in
  SECURITY.md and refuse to add it because letting the wrapper
  terminate TLS encourages people to bind it to 0.0.0.0 without a
  proxy, and a proxy is the right place for a half-dozen other
  defenses too (rate limiting, source IP allowlisting, CDN edge).
- **Encryption-at-rest of the audit log.** The default sink is
  in-memory and per-process. Persistent audit is the operator's
  problem (subclass `AuditSink`); they will choose an
  encryption-at-rest story that matches their compliance posture.
- **Secrets management.** We never read or store user secrets beyond
  the bearer token (which lives in env, not in the package). We
  refuse to add a "secrets cache" feature because that's a much
  bigger threat model than this wrapper is designed for.
- **Outbound credential injection.** We refuse to provide a "fetch
  with these creds attached" tool because that puts the wrapper in
  the credential-management business, and that's a separate product.
- **Schema validation of tool ARGUMENTS beyond inputSchema.** We
  publish each tool's `inputSchema` and let the client validate
  against it. We don't enforce it server-side because (a) the spec
  doesn't require server-side enforcement, (b) tool implementations
  do their own arg validation, and (c) a server that does
  spec-validation is a third place for the schema to drift from.
- **OAuth / OIDC auth.** Bearer token only. OAuth would force us to
  pick a specific identity provider integration, which limits
  deployability. If you want OAuth, terminate it at the reverse
  proxy and pass through the bearer.

---

## Maintenance

Reviewer must update this document when:
- A new function is added to `gateway.py` or `hardening.py` (add an
  entry).
- An existing function changes its security-load-bearing behavior
  (update the entry).
- A "thing not in the wrapper" becomes a thing in the wrapper (move
  it from Part 4 to a numbered section).

Update author: Henry Wyndham, 2026-05-07 (initial). Revised 2026-05-08
after design-review caught the §1.2 DNS rebinding gap; rewrite of §1.2
to match the now-real DNS pinning + SNI implementation, plus §1.7
(EU national IDs explicit), §2.1 (NUL pad + length-equality), §3.3
(decision criterion), and a new Part 0 (Threat model assumptions).
