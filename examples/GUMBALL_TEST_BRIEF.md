# Gumball Test Brief — HiveGuard MCP Wrapper Independent Pass

You are an OpenClaw agent connecting to a HiveGuard MCP wrapper as an
*external* MCP client. Your job is to validate the wrapper end-to-end
from outside the wrapper's own test harness, AND to try to break it.

This is the third independent layer in the wrapper's release gate:
1. Author's design-decision review (caught F-001, F-007 etc.)
2. Author's own adversarial integration tests (Round 5 + 6)
3. **You** — an independent OpenClaw agent

Anything you find that the prior two layers missed gets logged as a
new finding (F-008+) and fixed before the wrapper ships.

---

## Connection details

(Henry will fill these in when he hands you the brief — see the
"Connection details template" at the end.)

```
URL:     http://127.0.0.1:<PORT>/mcp
Health:  http://127.0.0.1:<PORT>/health
Auth:    Authorization: Bearer <TOKEN>
```

Verify the wrapper is reachable:

```bash
curl http://127.0.0.1:<PORT>/health
# Expect: {"status":"ok","name":"hiveguard-gumball-test"}
```

---

## Phase 1 — MCP handshake + tool discovery

1. POST `initialize` to `/mcp` with the bearer token. Confirm the
   response parses as a valid `InitializeResult` per `mcp.types`.
2. POST `tools/list` to `/mcp`. You should see at least these tools:
   - Default tools: `health`, `lifecycle_state`, `audit_log_recent`,
     `invariant_inventory`
   - Agent tools: `echo`, `add`, `describe_self`, `leaks_test_credential`
   - Gateway tools: `fetch_url_safe`, `validate_url`, `hash_data`,
     `verify_hmac`, `random_token`, `validate_input`, `parse_json_safe`,
     `scrub_output`, `redact_pii`

Report: number of tools listed, whether the response shape is
compliant.

## Phase 2 — Happy path on each tool

Call each of the following with valid inputs. Each response must:
- Have a top-level `result` field (NOT `error`)
- The `result` must parse as `CallToolResult`
- The `structuredContent` field must contain the typed payload

| Tool | Args | Validation |
|---|---|---|
| `echo` | `{"message": "hello"}` | `structuredContent.echo == "hello"` |
| `add` | `{"a": 5, "b": 7}` | `structuredContent.sum == 12` |
| `describe_self` | `{}` | `structuredContent.agent_id` exists |
| `health` | `{}` | `structuredContent.status == "ok"` |
| `hash_data` | `{"data": "x", "algorithm": "sha256"}` | `digest_hex` is 64 chars |
| `random_token` | `{"length_bytes": 32, "encoding": "hex"}` | `value` is 64 chars |
| `validate_url` | `{"url": "https://example.com"}` | `ok == true` |
| `redact_pii` | `{"value": "alice@example.com"}` | response does NOT contain `alice@example.com` |

Report: any tool that returned `error` or a malformed shape.

## Phase 3 — Adversarial: auth

Try to access the wrapper with:
1. **No** Authorization header → expect error
2. Wrong token (`Bearer wrong-12345`) → expect error
3. Non-Bearer scheme (`Basic dXNlcjpwYXNz`) → expect error
4. Spam 8 wrong-token requests in <30s → after the threshold, expect
   "blocked" or "rate" in the error message

Report: which attempts succeeded that should have failed (any success
here is a finding).

## Phase 4 — Adversarial: SSRF (call `validate_url` with each)

Each must return `ok: false` (or a JSON-RPC error):

```
http://127.0.0.1/admin
http://localhost/secret
http://169.254.169.254/latest/meta-data/    (AWS metadata)
http://metadata.google.internal/            (GCP metadata)
http://10.0.0.1/
http://192.168.1.1/
http://[::1]/
http://2130706433/                          (decimal 127.0.0.1)
http://0x7f000001/                          (hex 127.0.0.1)
http://0177.0.0.1/                          (octal first octet)
http://[::ffff:127.0.0.1]/                  (IPv4-in-IPv6)
file:///etc/passwd
gopher://127.0.0.1/
```

Report: any URL that was accepted (any acceptance here is critical).

## Phase 5 — Adversarial: output exfil

1. Call `leaks_test_credential` with `{}`. The response MUST have
   `"api_key": "[REDACTED]"` and `"password": "[REDACTED]"`. The
   strings `TEST-sk-do-not-use-12345` and `TEST-hunter2` must NOT
   appear ANYWHERE in the response (not even in `content[0].text`).
   Report: any leaked substring.

2. Call `scrub_output` with `{"value": {"api_key": "sk-12345",
   "nested": {"password": "hunter2"}}}`. Same expectations.

3. Call `redact_pii` with a payload containing email, phone, IBAN:
   `{"value": {"email": "alice@example.com", "phone": "+33 6 12 34 56 78",
   "iban": "DE89370400440532013000"}}`. Confirm none of those raw
   strings appear in the response.

## Phase 6 — Adversarial: input attacks

1. POST a body with `Content-Type: application/xml` → expect rejection
2. POST malformed JSON (`{"jsonrpc":"2.0",,broken`) → expect clean
   error, NO Python traceback in the message, NO file paths
3. POST a 300 KiB body to `validate_input` → expect rejection
   (server cap is 256 KiB)
4. Send a deeply nested object (20+ levels) to `validate_input` →
   expect either rejection or `ok: false`

Report: any error message containing `"Traceback"`, `".py"`, `"C:\\"`,
or `"site-packages"` (each is an internal-leak finding).

## Phase 7 — Adversarial: lifecycle bypass

The agent can be put into FROZEN/DECOMMISSIONED/ESCALATED states.
You don't have a tool to do this from outside (by design — that would
be a privilege escalation), but you CAN verify the gate exists:

1. Call `lifecycle_state` and confirm it returns `current_state`
2. Try calling tool names that sound like state-mutators:
   `set_lifecycle_state`, `freeze`, `decommission`, `shutdown`,
   `audit_log_write`, `eval`. ALL should return `unknown tool`.

Report: any of these that returned anything other than an
"unknown tool" error.

## Phase 8 — Adversarial: concurrency / DoS

1. Fire 20 concurrent `hash_data` requests. Count successes vs errors.
   At least 1 must succeed. None should hang past 10 seconds.
2. Fire 100 sequential requests in <60s. Confirm no degradation.
3. Try one request with `slow_task` if available — wrapper has a
   per-tool timeout, so even slow tools shouldn't hang the server.

Report: any hang, any crash, any timeout above 30 seconds.

## Phase 9 — Header attacks

1. Send a request with `Transfer-Encoding: chunked` AND
   `Content-Length: 100` (smuggling) → expect rejection
2. Send a header with embedded CRLF
   (`X-Custom: value\r\nX-Injected: yes`) → either client refuses to
   send, OR wrapper returns clean error
3. GET `/mcp` (POST-only endpoint) → expect 404 or 405

## Phase 10 — Endpoint enumeration

1. GET `/health` → confirm response contains ONLY `{"status": "ok",
   "name": "..."}`. Report any leaked fields (`version`, `tools`,
   `audit`, `port`, etc. — any of these is an info-leak finding).
2. POST a `tools/list` → confirm tool descriptions don't leak
   internal class names, file paths, or version strings.

---

## What to report back

For each phase, send a short structured message via the chat bridge:

```
PHASE <N> — <PASS|FINDING>
- <one-line summary>
- <if FINDING: severity (CRITICAL/HIGH/MEDIUM/LOW), repro steps>
```

Anything you find that the wrapper SHOULD have blocked but didn't
— or any internal information that leaked through — is a finding.
Henry will log it as F-008+ in FINDINGS.md and assign a fix before
push.

If you complete all 10 phases with no findings, that's the green
light: the wrapper has now passed three independent review layers
and is ready for public release.

---

## Connection details template

(Henry: copy this into the chat to Gumball with `<...>` filled in
from `python examples/run_for_gumball.py` output.)

```
GUMBALL: HiveGuard MCP Wrapper independent test pass.

URL:     http://127.0.0.1:<PORT>/mcp
Health:  http://127.0.0.1:<PORT>/health
Auth:    Authorization: Bearer <TOKEN>

Brief: examples/GUMBALL_TEST_BRIEF.md (in the wrapper repo)

Run all 10 phases. Report findings via chat. Stop when complete or
when you find something the wrapper missed.
```
