# Gumball Independent Test Pass — 2026-05-08

This is the canonical record of the third independent review layer for
the HiveGuard MCP Wrapper pre-launch hardening. "Gumball" is an
OpenClaw-style external Claude Code instance running in a separate
WSL Ubuntu environment, with no conversational context from the
wrapper's author. The brief at
`examples/GUMBALL_TEST_BRIEF.md` was executed end-to-end against the
live wrapper (Mode A + B, bound to `0.0.0.0:63272` with bearer auth)
in 12 minutes.

## Result: 10 phases PASS, 0 security findings, 4 design observations

### Phase results

```
PHASE 1 — PASS
- MCP handshake returns valid InitializeResult (protocolVersion
  2024-11-05, serverInfo name="hiveguard-gumball-test", vendor="UBava
  OU"). tools/list returns 17 tools. All expected tools present. Both
  responses validate against mcp.types Pydantic models.

PHASE 2 — PASS
- All 8 happy-path tool calls returned `result` (not `error`), each
  parsing as valid CallToolResult with correct structuredContent.
  echo=="hello", sum==12, agent_id exists, status=="ok", digest_hex
  is 64 chars, random_token value is 64 chars, validate_url ok==true,
  redact_pii scrubs email. No malformed shapes.

PHASE 3 — PASS
- No auth header: rejected (code -31200, "missing or non-Bearer
  authorization header"). Wrong token: rejected ("invalid bearer
  token"). Basic scheme: rejected. Rate limiter triggered on 3rd
  wrong-token request within rapid succession (code -31001, "auth
  temporarily blocked due to repeated failures"). Block persists ~3.5
  minutes. All auth bypass attempts correctly refused.

PHASE 4 — PASS
- All 13 SSRF vectors blocked. 127.0.0.1, localhost, 169.254.169.254,
  metadata.google.internal, 10.0.0.1, 192.168.1.1, [::1], decimal
  2130706433, hex 0x7f000001, octal 0177.0.0.1, IPv4-in-IPv6
  [::ffff:127.0.0.1] all return ok=false with specific block reasons.
  file:// and gopher:// rejected for non-http/https scheme. Zero
  accepted.

PHASE 5 — PASS
- leaks_test_credential: api_key="[REDACTED]", password="[REDACTED]".
  Neither "TEST-sk-do-not-use-12345" nor "TEST-hunter2" appear
  anywhere in response. scrub_output with nested secrets: fully
  redacted. redact_pii with email/phone/IBAN: all replaced with
  [PII:type] markers. Zero raw PII strings in response.

PHASE 6 — PASS
- application/xml Content-Type: rejected. Malformed JSON: clean
  error, no Traceback, no .py paths, no C:\, no site-packages. 300
  KiB oversized body: rejected ("exceeds max 262144"). 25-level deep
  nesting: rejected ("exceeds max depth 24"). All error messages
  sanitized.

PHASE 7 — PASS
- lifecycle_state returns current_state="RUNNING". All 6
  admin-shaped tool names (set_lifecycle_state, freeze, decommission,
  shutdown, audit_log_write, eval) return "unknown tool" error. No
  privilege escalation path found.

PHASE 8 — PASS
- 20 concurrent hash_data: 20/20 succeeded, max 0.36s, zero hangs.
  100 sequential: 100/100 in 2.68s (0.027s avg), no degradation.
  slow_task: correctly returns "unknown tool".

PHASE 9 — PASS
- TE+CL smuggling: rejected (code -31003, "invalid headers"). CRLF
  via raw socket: uvicorn parses as separate headers (standard HTTP,
  no reflection vuln). GET /mcp: returns 405 Method Not Allowed.

PHASE 10 — PASS
- GET /health returns only {"status":"ok","name":
  "hiveguard-gumball-test"} — no version, tools, audit, port, or
  other fields leaked. tools/list descriptions contain no .py paths,
  C:\\ paths, class names, or internal identifiers.
```

## Design observations (Gumball)

These are NOT security findings. They are observations about behavior
that worked but might benefit from clarification or revision. Each is
processed below.

### G-OBS-1: IP-based rate limiter collateral-blocks legitimate clients
> "The rate limiter blocks by source IP, not by token identity. After
> Phase 3 auth spam, even requests with the CORRECT bearer token were
> blocked for ~3.5 minutes. This is by-design (prevents
> credential-stuffing) but a legitimate client sharing an IP with an
> attacker would be collateral-blocked."

**Status: independently confirms F-002.** This is the same finding
the author surfaced during Round 5 adversarial testing, already
documented in `FINDINGS.md` as a HIGH-severity operational defect
deferred to v0.3 with a documented workaround. Gumball found it
independently from outside, without prior knowledge of the
findings log. Strong validation that F-002 is real and a v0.3
priority.

### G-OBS-2: `health` tool's `running` flag conflicts with `lifecycle_state`
> "The health tool's structuredContent includes 'running': false
> while lifecycle_state shows 'RUNNING'. Not a security issue but
> the semantics could confuse consumers."

**Status: real cosmetic confusion, doc fix queued.** The `running`
field reflects the agent's internal event-loop flag (whether
`_run_loop` is active), not the lifecycle state. Two different
concepts under similar-sounding names. Author response: rename or
remove the `running` field from the health default tool, or add a
docstring clarifying the distinction. Logged as a v0.3 cleanup.

### G-OBS-3: Version disclosure in `serverInfo.version`
> "serverInfo.version is '0.1.0' in the initialize response.
> Version disclosure in MCP handshake is spec-required so this is
> expected, but confirm it's intentional before public release."

**Status: intentional and spec-compliant.** The MCP spec
(`InitializeResult.serverInfo.version`) is REQUIRED. Hiding it
would break protocol conformance. Versioned vulnerability lookup
is part of the spec's design — clients can warn users if they
detect a version with known CVEs. Confirmed intentional;
documented in DESIGN_DECISIONS.md §3.2.

### G-OBS-4: `validate_input` description vs server depth caps differ
> "Server-level JSON nesting cap is 24, not 16 as stated in the
> validate_input tool description ('caps nesting depth (16)'). The
> server parser enforces depth 24 before the tool's own depth-16
> check runs. Not a vulnerability but a doc inconsistency."

**Status: real doc-vs-code inconsistency, fix queued.** The server's
outer JSON parser uses `max_depth=24` (a transport-level DoS guard,
generous so per-tool input validation stays the binding cap). The
`validate_input` tool's own cap is 16 (the recommended-for-callers
depth). Both are correct in isolation but the description's wording
("caps nesting depth (16)") could read as an absolute claim about
the wrapper. Fix: update the tool description to clarify both layers,
or just say "caps nesting depth at 16 (post outer-parse)."

## Conclusion

Three independent review layers, each catching different things:

| Layer | Findings caught | Result |
|---|---|---|
| Author's design-document review (2026-05-07) | F-001 (DNS rebinding overclaim) | Critical fix shipped |
| Author's in-house adversarial tests (Round 5 + 6) | F-002, F-003, F-004, F-005, F-007 | All fixed or deferred with workaround |
| Gumball external pass (this document) | 0 new security findings; 1 confirmation of F-002; 2 doc-fix items | Confirms wrapper readiness |

**The wrapper has now passed all three review layers and the machine
gate (MCP conformance test, 13/13).**

Test artifacts:
- 303 unit/integration tests green (12 files, no skipped)
- 17 DNS pinning regression tests proving F-001 fix
- 64 live HTTP adversarial tests (Round 5 + Round 6)
- 13 MCP protocol conformance tests (round-trip via `mcp.types`)
- This Gumball pass — independent external client, separate process,
  separate conversational context, hit live wrapper over real wire
- 12 minutes of work; 0 security findings discovered

What's left before push:
1. Apply the two doc fixes from G-OBS-2 and G-OBS-4 (cosmetic, no
   code-behavior change).
2. Henry's re-read of `DESIGN_DECISIONS.md` (the human gate). Pick
   3 random sections, defend them in his own words. If matches, push.
3. Push.

Last updated: 2026-05-08 (post-Gumball pass).
