<!--
  Sync Impact Report:
  - Version change: 0.0.0 → 1.0.0 (initial constitution)
  - Added principles: I–VII (7 core principles)
  - Added sections: Security & Privacy Requirements, Development Workflow & Quality Gates
  - Governance: Defined amendment procedure and compliance review
  - No placeholders deferred
-->
# Lumio Constitution

## Core Principles

### I. Consent-First Analysis
Every analysis operation requires explicit, informed user consent. No scan, fetch, or AI explanation runs without the user's separate, revocable agreement. Consent is granular: URL scans, email parsing, link extraction, and AI explanations each require their own consent step. The system must never pre-fetch, pre-analyze, or speculate on user intent.

### II. Deterministic Risk Bands Over Promises
Reports present observable evidence and coverage limits—not safety guarantees. A risk band (e.g., "Low", "Medium", "High", "Inconclusive") reflects completed checks and their results. The system MUST NOT claim a URL or message is "safe." Inconclusive results are valid outcomes when coverage is insufficient. AI explanations are advisory only and MUST NOT alter the deterministic risk band.

### III. Transient Data Processing
Submitted content (URLs, `.eml` files, extracted links) is processed in-memory and discarded. Reports reside in worker memory for a maximum of 15 minutes and are never written to databases, filesystems, or logs. Raw email content, addresses, URL paths, queries, and fragments are excluded from reports and logs. The database stores only HMAC-derived abuse-quota counters—not raw IPs, scan inputs, or results.

### IV. Strong Isolation Boundaries
Analysis runs in disposable Microsandbox microVMs with strict capability limits:
- URL guests: DNS + public TCP 80/443 only; no private, loopback, host, or metadata ports
- Email guests: Zero network access
- REA (Node) runs only as a passive CDP observer within the same Chromium session; it never navigates or evaluates
- Guests receive no secrets, no host credentials, and are destroyed after each scan
- The worker host is a private TLS endpoint; it is never publicly exposed

### V. Test-First Development (NON-NEGOTIABLE)
TDD is mandatory: tests are written, user-approved, and failing before implementation. The Red-Green-Refactor cycle is strictly enforced.
- Worker tests use fake analyzers and local HTTP fixtures; they do not boot Microsandbox
- Integration tests cover contract changes, inter-service communication, and shared schemas
- Real VM isolation, egress enforcement, and Chromium behavior are smoke-tested on the Vultr worker VM (not in CI)

### VI. Observability & Debuggability
Structured logging is required at all service boundaries. Reports include bounded numeric counts and a completeness label—never raw page text, error messages, form values, cookies, or response bodies. Text I/O protocols (stdin/args → stdout, stderr for errors) ensure debuggability. JSON and human-readable formats are supported for all CLI and API outputs.

### VII. Simplicity & YAGNI
Start simple. Avoid premature abstraction, organizational-only libraries, and speculative features. Each library or service must have a clear, independent purpose and be independently testable. Complexity must be justified in PR reviews. Prefer composition over inheritance; prefer explicit over implicit.

## Security & Privacy Requirements

- **Private CA & mTLS**: Worker API uses a private CA; API host trusts only that CA. Certificates and keys are managed via host secret management—never committed.
- **Token Authentication**: Worker-to-API communication uses a random token (≥32 chars) passed via header; tokens never enter guest VMs.
- **Image Digest Pinning**: Guest images are built on a trusted host, digest-pinned (`sha256:<digest>`), and loaded with `PullPolicy.NEVER`. Startup validates local manifest digest against the pinned digest.
- **Resource Limits**: 1 vCPU, 2 GiB guest memory; 90 s browser timeout; 180 s hard VM lifetime. Queue: 1 active + 10 queued scans.
- **Input Validation**: URLs must be public HTTP(S), standard ports, no credentials. `.eml` ≤ 10 MiB; API body ≤ 15 MiB (base64). Up to 50 safe links listed per email; each scanned in a new sandbox after separate consent.
- **No Secrets in Guests**: Guests receive scan input via stdin only; no files, env vars, or mounted secrets.

## Development Workflow & Quality Gates

- **Type Safety**: TypeScript strict mode; `pnpm run typecheck` must pass. Python: type hints required; `mypy` or equivalent in CI.
- **Code Review**: All PRs require review verifying constitution compliance. Complexity must be justified. Security-sensitive changes (auth, isolation, data handling) require a second reviewer.
- **Testing Gates**: Unit tests for all new logic. Integration tests for contract changes and cross-service flows. Worker tests run in CI with fake analyzers; real VM tests are manual on the worker host.
- **Dependency Hygiene**: `pnpm install --frozen-lockfile` in CI. Overrides only for security fixes; document rationale. Python: `uv.lock` committed; `pyproject.toml` source of truth.
- **Deployment**: Guest images built on trusted host, transferred via trusted channel, digest-verified on worker. Coolify may deploy the app; Microsandbox supervisor remains a host service. Worker port 8001 restricted to API private address at firewall.

## Governance

This constitution supersedes all other practices. Amendments require:
1. A written proposal with rationale and migration plan
2. Review and approval by project maintainers
3. Version bump per semantic versioning:
   - MAJOR: Backward-incompatible principle removals or redefinitions
   - MINOR: New principle/section added or materially expanded guidance
   - PATCH: Clarifications, wording, typo fixes, non-semantic refinements
4. Updated `RATIFICATION_DATE` (original adoption) and `LAST_AMENDED_DATE` (this change)
5. All PRs/reviews must verify compliance; non-compliant changes are blocked

**Version**: 1.0.0 | **Ratified**: 2026-12-05 | **Last Amended**: 2026-12-05
