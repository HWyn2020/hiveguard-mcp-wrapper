# Security Policy

## Reporting a vulnerability

Email **security@ubava.ee** with details. We aim to respond within 48 hours, fix verified issues within 30 days, and credit reporters in the changelog (with permission).

Please don't open public GitHub issues for security bugs.

---

## Threat model

The wrapper defends against the following adversaries. Each entry lists the threat, the mitigation, and the test coverage.

### T1 — External observer / network attacker

**Threat:** Direct HTTP probes, port scanning, banner grabbing, attempts to learn what's behind the wrapper.

**Mitigations:**
- HTTP method allowlist (POST only on `/mcp`)
- `/health` endpoint returns minimal info (no version, no agent list)
- No verbose error responses that leak server-side state
- Loopback-only by default; non-loopback REQUIRES auth token

**Tests:** Implicit in T2 + T3 suites — any leakage attempt by an external actor goes through the same pipeline.

### T2 — Authentication bypass

**Threat:** Token guessing, header injection (`Authorization: Bearer X\r\nX-Inject: yes`), Basic-auth bypass, timing attack on token comparison, brute-force.

**Mitigations:**
- Constant-time token compare (`hmac.compare_digest` with length-padded buffers)
- Length comparison done in same constant time (no length-leak via timing)
- Reject anything other than `Bearer ` prefix
- `AuthFailureLimiter`: 5 failures per source per 60s → 5-minute cooldown
- Bounded tracking map (10,000 sources max) — fail-closed on overflow
- Bearer auto-required on non-loopback bind; refuses to start without `HIVEGUARD_MCP_TOKEN` env

**Tests:** `test_red_team.py::T2_*` (6 tests), `test_hardening.py::test_auth_*` and `test_token_compare_*` (12 tests).

### T3 — Input poisoning

**Threat:** Oversized payloads (memory exhaustion), deeply nested JSON (parse-stack overflow), huge objects (memory), HTTP request smuggling (CL+TE), wrong content-type, prototype pollution attempts, control-character injection.

**Mitigations:**
- 4 MiB transport-layer body cap (HTTP layer)
- 256 KiB server-layer body cap (configurable)
- JSON parse cap: 24 nesting levels, 100k keys per object/array
- UTF-8 strict decode
- Header allowlist + Content-Length / Transfer-Encoding conflict rejection
- Content-Type strictly `application/json` or `text/event-stream`
- `validate_input` gateway tool for caller-side input sanitization

**Tests:** `test_red_team.py::T3_*` (7 tests), `test_hardening.py::test_parse_*` (6 tests), `test_hardening.py::test_headers_*` (5 tests), `test_gateway.py::test_validate_input_*` (4 tests).

### T4 — Output exfiltration

**Threat:** Coaxing the wrapper to leak environment variables, stack traces, internal file paths, exception messages, agent-side credentials.

**Mitigations:**
- Generic error messages to client (`"Internal wrapper error (RuntimeError)"` — type only, no message text)
- Stack traces server-log only, never wire-bound
- `scrub_output` recursive sweep for sensitive substrings on every tool result
- Audit log entries scrubbed before storage AND before exposure via `audit_log_recent`
- Default `audit_log_recent` tool runs `@no_sensitive_in_output` decorator before return

**Tests:** `test_red_team.py::T4_*` (3 tests), `test_hardening.py::test_scrub_*` (8 tests).

### T5 — Resource exhaustion / DoS

**Threat:** Slowloris connections, connection floods, tool-loop amplification, long-running tool calls that block the server, concurrent-call floods that exhaust memory or CPU.

**Mitigations:**
- HTTP transport `limit_concurrency=256` (configurable)
- `keep_alive_timeout=5s`
- `ConcurrencyLimiter`: 8 in-flight tool calls per identity (configurable)
- `call_with_timeout`: 30s default per tool, configurable per-tool
- Tool failures don't leak through to caller as raw exceptions

**Tests:** `test_red_team.py::T5_*` (2 tests), `test_hardening.py::test_concurrency_*` (3 tests).

### T6 — Privilege escalation

**Threat:** Calling undecorated agent methods, bypassing the lifecycle gate, modifying the audit log via a tool call, escalating from a tool with one scope to another.

**Mitigations:**
- Methods MUST be marked with `@expose_as_mcp_tool` OR explicitly named in `expose=[...]` to be callable
- Lifecycle gate rejects all tool calls when agent in FROZEN / ESCALATED / DECOMMISSIONED
- No tool exposes `audit_log_write`, `set_lifecycle_state`, `shutdown`, or any state-mutation primitive
- Audit log is append-only from the wrapper's perspective — no exposed write API

**Tests:** `test_red_team.py::T6_*` (3 tests), `test_server.py::test_lifecycle_gate_*` (2 tests).

---

## Hardening checklist for production deployment

Before exposing the wrapper to a network:

- [ ] **`HIVEGUARD_MCP_TOKEN`** set to a CSPRNG-generated 32-byte (or longer) token. Stored in a secret manager, not the env file.
- [ ] **`--bind 0.0.0.0`** only behind a TLS-terminating reverse proxy (nginx, Caddy, Cloud Load Balancer)
- [ ] Reverse proxy enforces an additional source-IP allowlist if the audience is known
- [ ] Reverse proxy logs do NOT capture request/response bodies (already true at the wrapper layer; belt and braces)
- [ ] `HIVEGUARD_MCP_MAX_BODY_BYTES` tuned to your tool's actual maximum (default 256 KiB is generous for most MCP traffic)
- [ ] `HIVEGUARD_MCP_TOOL_TIMEOUT_S` tuned to your slowest legitimate tool's expected duration (default 30s)
- [ ] `HIVEGUARD_MCP_MAX_CONCURRENT_PER_TOKEN` tuned to your real concurrency need (default 8)
- [ ] Audit log forwarded to a durable sink (Loki, ELK, Datadog) — wrapper's in-memory sink is for dev/local only
- [ ] Lifecycle state changes monitored (e.g., agent moves to ESCALATED → page operator)
- [ ] If you've added Mode B gateway tools that fetch URLs, the HTTP client used MUST refuse private-IP redirects (DNS rebinding defense — the wrapper's URL pre-check happens before resolution)

---

## What's NOT in the wrapper's threat model

The wrapper does not defend against:

- **TLS termination** — assumed handled by reverse proxy or platform
- **Network-layer DDoS** — assumed handled by CDN / cloud provider
- **Side-channel attacks on the host OS** — Spectre/Meltdown class
- **Compromise of the Python process or interpreter** — if you have RCE, the wrapper can't help
- **Malicious agent code** — if the wrapped agent itself is malicious, the wrapper limits damage but doesn't prevent it. HiveGuard's invariants on the agent layer are the primary defense; the wrapper is belt-and-braces.

---

## Dependency hygiene

Pinned dependencies in `pyproject.toml`. Each direct dep was reviewed for:
- Active maintenance (commits within last 6 months)
- Reasonable issue/PR turnaround
- No known unpatched CVEs at adoption time
- Minimal transitive dep tree

Periodic re-audit recommended quarterly.

---

## Crypto

Only INV-19-approved hash algorithms are exposed via the gateway's `hash_data` tool: SHA-2/3 family + BLAKE2. MD5, SHA-1, MD4, RIPEMD-160 explicitly rejected.

The wrapper does not perform encryption/decryption itself. Bearer-token comparison uses `hmac.compare_digest`.

---

## Audit log location

By default, the audit log is in-memory and per-process (`AuditSink`, capped at 10,000 entries). For multi-process or persistent audit:

- Subclass `AuditSink` to write to your durable backend
- Pass the subclassed sink into `build_gateway_tools(audit_sink=...)`

The wrapper itself never silently drops audit entries — if storage fails, it errors loudly.

---

## Versioning + supported lifetimes

- Versions follow [SemVer](https://semver.org)
- Security fixes are backported to the most recent N-1 minor version
- End-of-life policy: 18 months from initial minor release

---

## Reporting timeline + credit

We aim for:
- **Acknowledgment:** 48 hours
- **Triage + initial assessment:** 1 week
- **Fix released:** 30 days for high-severity, 90 days for medium, best-effort for low

Public credit in `CHANGELOG.md` with permission. Bug bounty: not yet — contact us if you'd like to discuss.

---

## Hardening rounds — findings + fixes log

The wrapper went through 4 rounds of hardening before being considered shippable. Each round either added defenses or stress-tested existing ones. Findings are recorded here as audit trail.

### Round 1 — Mode B primitive expansion (v0.2)

Added 5 new gateway tools: `validate_url`, `verify_hmac`, `random_token`, `parse_json_safe`, `redact_pii`.

**Finding R1-01 (real bug, fixed)** — The output scrubber redacted dict KEYS containing sensitive markers but recursed into the VALUE, leaving the actual secret untouched. So `{"api_key": "sk-12345"}` → `{"[REDACTED-KEY]": "sk-12345"}` — the key got renamed but the secret VALUE leaked.

Fix: when a key contains a sensitive marker, redact the VALUE flat (the value is the secret); preserve the key for audit visibility. `{"api_key": "sk-12345"}` → `{"api_key": "[REDACTED]"}`.

Test added: `test_scrub_redacts_value_when_key_is_sensitive` + `test_scrub_value_redacted_does_not_leak`.

### Round 2 — SSRF hardening for `fetch_url_safe`

Added: DNS pre-resolution with IP validation, decimal/hex/octal IP detection, IPv4-in-IPv6 normalization, redirect blocking by default, hard response-size cap with truncation flag.

No regressions. 25 new tests. All passed.

### Round 3a — Property-based fuzzing with hypothesis

Defined 8 invariant properties the wrapper must satisfy under arbitrary input. Hypothesis ran 200 random examples per test.

**Finding R3a-01 (real bug, fixed)** — The output scrubber's substring matching for STRING VALUES was too aggressive. A random base32-encoded token of 800+ characters has a ~0.2% chance of containing the literal substring `TOKEN` somewhere inside. The scrubber was redacting these legitimate `random_token` responses to `[REDACTED]`.

Fix: changed VALUE-side scanning from substring match to **word-boundary regex** (`\btoken\b` etc.). KEY-side matching kept as substring (keys are short and deliberate, false positives unlikely). Real secrets like `api_key=sk-...` or `Authorization: Bearer ...` always sit at word boundaries and still match. Random gibberish doesn't trigger.

Test added: this fix re-validated by Round 3a's `test_P5_random_token_output_length` running with `length_bytes ∈ [16, 512]` × 3 encodings × 200 random examples — all pass.

### Round 3b — Real HTTP integration test

Spun up the actual Starlette+uvicorn transport in a background thread, hit it with `httpx` client over real TCP. Exercised every primitive end-to-end. 11 tests, all passing on first run.

No findings. The transport layer behaves consistently with the in-process test harness.

### Round 3c — Stress tests

7 tests covering rate limiter / concurrency limiter / audit sink under sustained load, plus a 100-call mixed valid + adversarial stress test.

No findings. All defenses hold under burst.

### Round 4 — Convergence

Full suite: **209 / 209 tests green** across:
- 8 `test_decorator` (decorator marker + metadata)
- 30 `test_gateway` (Mode B primitives v0.1)
- 40 `test_gateway_v02` (Mode B primitives v0.2)
- 40 `test_hardening` (auth, rate limit, body cap, scrub, audit)
- 21 `test_red_team` (T1-T6 adversarial)
- 25 `test_round2_ssrf_hardening` (encoded-IP bypasses, DNS rebind, redirect)
- 11 `test_round3_integration` (real HTTP roundtrip)
- 13 `test_round3_property_based` (hypothesis fuzzing)
- 7 `test_round3_stress` (sustained-load behavior)
- 14 `test_server` (Mode A integration)

`tsc`-equivalent (mypy) clean. Zero regressions across rounds.

**Convergence criteria met. Pending external review before push to public repo.**
