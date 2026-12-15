# Lumio

**Bringing threats to light.** Lumio is a consent-based analyzer for suspicious
URLs and email. It reports observable evidence and coverage limits; it does not
promise that a URL or message is safe.

**Live demo:** [Lumio](https://45.77.201.163.sslip.io)

## What Lumio does

- Analyzes a URL or an uploaded `.eml` message after the user gives consent.
- Shows evidence, a deterministic risk band, and which checks completed or
  were unavailable.
- Extracts links from an email without visiting them (up to 50 links per email).
  A link is scanned only after the user selects it and gives separate consent.
- Offers an optional, separately consented explanation of a report. The
  explanation uses a redacted evidence summary and does not change the
  deterministic risk band.

Lumio does not click page controls, submit forms, or take remediation actions.
Reports describe observed signals and may be incomplete; use other trusted
checks for important decisions.

## Data handling

- Submitted email and URL content is processed transiently by the analysis
  service. Raw email content and addresses are not report fields or log data.
- URL reports omit paths, queries, and fragments. Reports stay in worker memory
  for up to 15 minutes and are not written to the database or filesystem.
- The database stores HMAC-derived abuse-quota counters, not raw IP addresses
  or scan reports. The current per-client limits are 15 scans per day and 15
  lifetime scans, with a separate per-minute burst limit (2 starts per minute).
- Email analysis runs without network access. URL analysis runs in a disposable
  Microsandbox microVM and allows DNS plus public HTTP and HTTPS only.

### Operational limits

| Limit | Value |
|-------|-------|
| EML upload size | 10 MiB |
| API request body | 15 MiB (base64-encoded email) |
| Extracted email links | 50 |
| Concurrent active scans | 1 |
| Queued scans | 10 |
| Daily scans per client | 15 |
| Lifetime scans per client | 15 |
| Per-minute burst limit | 2 scan starts |

### URL restrictions

- Public HTTP(S) only — standard ports 80 and 443
- No credentials in URLs
- DNS resolution limited to public names
- Egress restricted to public HTTP(S) destinations
- Private, loopback, link-local, and reserved IP ranges are blocked

### Worker isolation details

- KVM-backed disposable Microsandbox VMs per analysis
- Email guests: no network access
- URL guests: DNS + public TCP 80/443 only
- Private TLS with CA verification (API trusts only the mounted CA)
- Digest-pinned guest OCI images (verified before every scan)
- Resource limits per guest: 1 vCPU, 2 GiB RAM
- Browser timeout: 90 seconds (browser checks)
- Hard VM lifetime limit: 180 seconds
- Agent follow-up cap: 180 seconds from scan start (hard cap)

### AI follow-up boundary

- Optional, separately consented explanations
- Uses a redacted evidence summary sent to Vultr (no raw email, full URL, or email link list)
- The deterministic risk band **never changes** based on AI output
- Follow-up actions (browser visit, link visit) require explicit user approval per step
- Agent review window limited by `ANALYSIS_AGENT_REVIEW_SECONDS` (max 180s)
- The browser only sends approve/decline; the server dispatches the stored, validated proposal

### Deployment requirements

- Private worker TLS/CA setup (worker CA cert mounted in API container)
- KVM access on the worker host (`/dev/kvm` readable/writable)
- Restricted firewall ingress: TCP/8001 limited to app VM's private address
- Environment variables for app and worker (see `deploy/README.md`)
- PostgreSQL with HMAC-derived quota tables (run `deploy/provision-db.sh`)
- Coolify + Traefik for web; private Docker network for API
- Worker runs as a systemd service (not a container)

### Internal naming note

The codebase uses **Veridict** for the analysis worker service (directory names, Docker labels, log prefixes) while the product is branded **Lumio**.

## Architecture

- **Web app:** React and Vite.
- **API:** Express and PostgreSQL; the database is used for quota counters,
  not scan reports.
- **Analysis worker:** a separate Python service on a Vultr VM. Each analysis
  runs in a disposable KVM-backed Microsandbox guest. The API reaches the
  worker over authenticated private TLS; the worker is not a public endpoint.
- **URL analysis:** the guest may access public web ports 80 and 443 only.
- **Email analysis:** the guest has no network access.
- **pnpm workspace** with packages: `@workspace/veridict` (frontend), `@workspace/api-server`,
  `@workspace/api-client-react`, `@workspace/api-spec`, `@workspace/api-zod`, `@workspace/db`.

## Development

### Available commands

```sh
# Install dependencies
pnpm install --frozen-lockfile

# Type checking (all workspace packages)
pnpm run typecheck

# Build all packages
pnpm run build

# Run tests with coverage
pnpm run test:coverage

# Lint (Biome)
pnpm run lint

# Auto-fix lint issues
pnpm run lint:fix

# Format (Prettier)
pnpm run format
```

### Local development servers

```sh
# API server (requires database and worker env configured)
pnpm --filter @workspace/api-server run dev

# Web app
pnpm --filter @workspace/veridict run dev
```

### Worker tests

```sh
PYTHONPATH=services/veridict-analysis-worker \
  python -m unittest discover -s services/veridict-analysis-worker/tests -v
```

These worker tests use a fake analyzer and local fixtures; they do not boot
Microsandbox. The Replit development environment does not expose `/dev/kvm`, so
real guest-isolation and egress checks must be performed on the worker host.

## Contributing

- Follow the existing code style (Biome + Prettier).
- All changes must pass `pnpm run check:full` (typecheck, lint, tests, coverage).
- Do not commit secrets or `.env` files.
- Write tests for new behavior; do not skip or delete existing tests.
- Update relevant documentation (README, deploy guides, worker README).

## Release process

1. Ensure `main` is green (all CI checks pass).
2. Create a version bump PR with conventional commits.
3. Tag the release after merge: `git tag vX.Y.Z && git push origin vX.Y.Z`.
4. Docker images are built and published via the CI pipeline.

## Support

- Issues: [GitHub Issues](https://github.com/0xTariq-dev/Lumio/issues)
- Security: See `SECURITY.md` (if present) or email the maintainers.

## License

This project is licensed under the [MIT License](LICENSE).
