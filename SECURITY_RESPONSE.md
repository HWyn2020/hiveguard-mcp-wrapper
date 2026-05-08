# Security Incident Response — hiveguard-mcp-wrapper

This runbook describes how UBava OÜ handles security reports for the
`hiveguard-mcp-wrapper` package. It is the operational counterpart to
`SECURITY.md` (which describes WHAT we defend) and exists so an outside
researcher knows EXACTLY what will happen when they email us, AND so the
on-call engineer knows EXACTLY what to do when the report arrives.

If you are a researcher: skip to [§3 Reporting](#3-reporting).
If you are on-call: skip to [§5 Triage flow](#5-triage-flow).

---

## 1. Scope

This runbook covers vulnerabilities in:

- `hiveguard-mcp-wrapper` (this repo)
- `hiveguard-security-core` (the dependency this wrapper exposes)

Out of scope:
- Vulnerabilities in user code that *uses* this wrapper (we will refer
  you to the relevant owner)
- Vulnerabilities in `mcp` SDK upstream (we will forward to Anthropic)
- TLS termination, network DDoS, host-OS compromise — see SECURITY.md
  §"What's NOT in the wrapper's threat model"

---

## 2. Severity matrix

| Severity | Definition | Response SLA | Disclosure timeline |
|---|---|---|---|
| **CRITICAL** | Authentication bypass; remote code execution; SSRF to cloud-metadata that exfiltrates credentials; output exfiltration of secrets across tenants. | Acknowledge < 12h. Patch within 7 calendar days. | Coordinated 90-day max; private fix release first, public disclosure with CVE within 30 days of patch. |
| **HIGH** | Auth-rate-limiter bypass; partial output leak; DoS that takes down a single tenant; injection that escapes intended scope. | Acknowledge < 24h. Patch within 30 days. | Coordinated 90-day max. |
| **MEDIUM** | Information disclosure that does NOT include secrets; inefficient parser that allows resource amplification < 10×; missing defense-in-depth that doesn't directly enable an exploit on its own. | Acknowledge < 72h. Patch within 90 days. | Coordinated; public disclosure when patch ships. |
| **LOW** | Hardening recommendations; better defaults; documentation gaps that increase misuse risk. | Acknowledge < 1 week. Patch best-effort, often bundled with next minor release. | Public on PR/changelog, no embargo. |

We use CVSS v3.1 as a starting framework but reserve the right to adjust
based on real-world impact (e.g., a CVSS-7 issue that requires a
chain-of-three is treated lower than a CVSS-6 one-shot).

---

## 3. Reporting

### Primary channel
Email **security@ubava.ee** with subject prefix `[hiveguard-mcp-wrapper]`.

Include:
- Affected version(s) — `pip show hiveguard-mcp-wrapper`
- Reproduction steps (minimal repro preferred — a single Python script
  that demonstrates the issue)
- Expected vs actual behavior
- Your assessment of severity (we will reassess but your view matters)
- How you would like to be credited (or "anonymous")
- Whether you have published or plan to publish before our fix ships

PGP key fingerprint: published at https://ubava.ee/.well-known/security.txt
(once the launch ships — until then, plain email; do NOT include exploit
payloads in the email body, just descriptions).

### Secondary channel (if email is unavailable or compromised)

If you suspect our email infrastructure is compromised or you cannot use
email, contact us via:
- Direct message to `@HWyn2020` on GitHub (request a secure channel; do
  NOT send the report itself there)
- Encrypted message via Signal: number provided on request after initial
  GitHub DM

### What NOT to do
- Do **not** open a public GitHub issue
- Do **not** post to Twitter/X, Mastodon, Bluesky, Discord, Slack, or
  Reddit before we have shipped a patch
- Do **not** test against production deployments you do not own

---

## 4. What you can expect from us

Within the SLA (see §2), you will receive:

1. **Acknowledgment** — a human reply (not an autoresponder) confirming
   we received the report, with a tracking ID.
2. **Triage assessment** — within the SLA, we share our severity rating
   and our planned fix timeline. If we disagree with your severity, we
   explain why; you can push back.
3. **Patch development** — we develop the fix in a private branch. If
   you want to contribute or review, we will share the branch with you
   under embargo.
4. **Pre-disclosure copy** — at least 7 days before public disclosure
   for CRITICAL/HIGH, we share the draft advisory with you for review.
5. **Patch release** — versioned release, security advisory published
   on the GitHub repo, CVE filed if applicable.
6. **Public disclosure** — full writeup in `CHANGELOG.md` + GitHub
   Security Advisory, with credit to you (or "anonymous reporter" if
   preferred). For CRITICAL issues, we additionally email the
   subscribers of `hiveguard-security-announce@ubava.ee` (mailing list
   to be set up before launch).
7. **Post-mortem** — for CRITICAL issues only, a public post-mortem is
   published within 30 days of the patch release. Template at end of
   this document.

If we miss an SLA deadline: we will tell you, with a reason and a
revised target. We will not silently slip.

---

## 5. Triage flow (for on-call engineer)

When a report arrives at security@ubava.ee:

### Step 1 — Acknowledge (< SLA per severity, default 24h)
- Reply with tracking ID format `HGW-YYYY-NNN` (year + sequential)
- Move report to private security tracker (encrypted notes file in
  ops/security-reports/ — NOT a GitHub issue, NOT Linear)
- Tag: `triage`, `unassigned`

### Step 2 — Reproduce (within first 48h)
- Spin up a clean Python venv with the affected version
- Follow the reporter's repro steps EXACTLY (no creative re-interpretation)
- If repro fails: reply to reporter with "reproduction failed at step
  N — can you clarify?" — do NOT close as "not reproducible" without
  giving the reporter a chance to clarify
- If repro succeeds: capture exact stack trace / observed output, save
  alongside the report

### Step 3 — Severity assessment
- Use §2 matrix. Document your reasoning. If unsure, escalate one level
  (i.e., CRITICAL when uncertain between HIGH/CRITICAL).
- Identify which threat model entry from SECURITY.md (T1-T6) the issue
  falls under. If it falls under NONE, this is an indicator we missed a
  threat — flag this in the post-mortem.

### Step 4 — Patch development
- Create a private branch named `security/HGW-YYYY-NNN` from `main`
- Write the patch + a regression test that fails BEFORE the fix and
  passes AFTER. The test must live in `tests/test_security_advisories/`
  with the tracking ID in the filename.
- Run the full test suite + the new test. Both must pass.
- Run mypy clean.
- Code review from a second engineer (no exceptions, even for
  one-line fixes — the second pair of eyes catches the regression test
  weaknesses, not just the fix correctness).

### Step 5 — Pre-disclosure
- Draft advisory using the template at end of this document.
- Send draft to reporter for review. Wait for OK or 7 days, whichever
  comes first. Address any factual corrections.

### Step 6 — Release
- Bump version per SemVer:
  - MAJOR for breaking API changes (rare for security patches)
  - MINOR for new defensive features
  - PATCH for bug fixes (most security patches)
- Cut release branch, tag, build wheel, push to PyPI.
- Publish GitHub Security Advisory.
- File CVE if applicable (via GitHub's CVE Numbering Authority for
  open-source projects, or directly with MITRE).
- Update SECURITY.md "Hardening rounds" section with the finding.

### Step 7 — Public disclosure
- For CRITICAL/HIGH: send announcement to mailing list AND publish a
  blog post on hiveguard.ee (or the UBava blog if HG site not yet up).
- For MEDIUM/LOW: changelog entry + GHSA only.

### Step 8 — Post-mortem (CRITICAL only)
- Within 30 days of patch release.
- Public Markdown file in `docs/postmortems/HGW-YYYY-NNN.md`.
- Template at end of this document.

---

## 6. CVE policy

We will request a CVE for any vulnerability with severity HIGH or
CRITICAL. We will request a CVE for MEDIUM if:
- The issue is exploitable by a remote unauthenticated attacker, OR
- The issue involves cryptographic primitives (even if low-impact)

For LOW issues we typically do not request a CVE; we ship the fix and
note it in the changelog.

GitHub Security Advisories are the primary disclosure channel; CVE is
filed as a secondary identifier for ecosystem visibility (security
scanners, Dependabot, etc).

---

## 7. Secondary impact: HiveGuard core

If the report affects `hiveguard-security-core` (the dependency):
- Open a parallel tracking ID `HGC-YYYY-NNN` against that repo.
- Coordinate fix in both repos. The wrapper patch may need to wait for
  the core patch.
- Disclosure timeline: gated on the slower of the two patches.

---

## 8. What if we are wrong about severity?

If a researcher disputes our severity rating:
- We discuss in writing (email or shared doc, not real-time chat)
- If we cannot agree, we offer the researcher the option to publish
  THEIR severity assessment alongside ours in the public advisory
- We do NOT use disagreement about severity as grounds to slow our
  response — the patch ships at the higher of the two ratings

---

## 9. Out-of-band emergency channel

If a CRITICAL issue is being actively exploited:
- Reporter should contact us via Signal (number on request via GitHub
  DM) AND email simultaneously
- We will mobilize within 6 hours regardless of business hours
- We will coordinate with affected operators directly (if known) before
  public disclosure
- Emergency disclosures (active exploitation, no patch) follow CERT/CC's
  guidance: prefer private notification of operators over public
  disclosure unless public disclosure is the only way to alert
  potential victims

---

## 10. Bug bounty

Not yet. We are bootstrapped (one founder, no funding round yet) and
cannot reliably pay bounties. If you discover something significant,
contact us — we will publicly credit you, may offer non-monetary
recognition (UBava swag, blog feature, advisory-board listing), and if
we are in a position to pay we will. We will not promise bounties we
cannot deliver.

---

## 11. Templates

### 11.1 — Security advisory template

```markdown
# GHSA-xxxx-xxxx-xxxx — [short title]

**Severity:** [CRITICAL/HIGH/MEDIUM/LOW]
**Affected versions:** hiveguard-mcp-wrapper >= X.Y.Z, < A.B.C
**Patched version:** A.B.C
**CVE:** CVE-YYYY-NNNNN (if applicable)
**Reported by:** [name or "anonymous"]
**Reported on:** YYYY-MM-DD
**Patched on:** YYYY-MM-DD
**Disclosed on:** YYYY-MM-DD

## Summary
[One paragraph — what's the vulnerability, what's the impact]

## Details
[Technical description. Threat-model entry (T1-T6). Why our existing
defenses didn't catch this.]

## Impact
[Who is affected, under what conditions, what an attacker gains]

## Workarounds
[If any are available without upgrading]

## Patched
[How the fix works, why we chose this approach over alternatives]

## Timeline
- YYYY-MM-DD: Reported via security@ubava.ee
- YYYY-MM-DD: Acknowledged
- YYYY-MM-DD: Reproduced and assessed
- YYYY-MM-DD: Patch developed
- YYYY-MM-DD: Patch released as version A.B.C
- YYYY-MM-DD: Public disclosure

## Credit
[Reporter credit]
```

### 11.2 — Post-mortem template (CRITICAL only)

```markdown
# Post-mortem — HGW-YYYY-NNN: [short title]

## What happened
[Plain English. No jargon. What did the bug do, what was the impact.]

## Timeline
[Detailed. From first internal observation through to disclosure.]

## Root cause
[Why did this slip through our existing defenses? Be specific. "A bug"
is not a root cause.]

## Why didn't our tests catch this?
[The single most important section. Be honest. Did we test the right
things at all? Did we test the right things at the wrong layer? Did
hypothesis fail to find this because of a strategy gap?]

## What we changed
- Code changes (link to PRs)
- Test changes (the regression test, plus any broader test gaps closed)
- Process changes (if applicable — e.g., "added mutation testing to CI")

## What we WON'T change (and why)
[Resist the urge to add a process for every finding. Some findings are
just bugs. Document explicitly when you decide NOT to add a guard.]

## Acknowledgments
[Reporter, reviewers, anyone who helped.]
```

---

## 12. Maintenance of this document

This file is updated whenever:
- The severity matrix changes
- An SLA changes
- A new disclosure channel is added (e.g., Signal number rotates)
- A real incident reveals a process gap

Last reviewed: 2026-05-07 (initial version, pre-launch).
Next scheduled review: 90 days post-launch, then every 6 months.

Reviewer must be a different person from the original author (Henry
Wyndham wrote v0; another reviewer signs off on each subsequent
revision).
