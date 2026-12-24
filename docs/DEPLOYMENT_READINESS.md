# SentinelX — Deployment Readiness Review

> **Verdict: NOT READY for public internet or multi-user production deployment.**  
> SentinelX is suitable for **local, single-user demonstration and portfolio review only when bound to the loopback interface**. Do not expose the unauthenticated application to an isolated shared network or public network.

---

## Readiness Checklist (Verified Against Codebase)

| Area | Current Implementation | Production Readiness | Action Required Before Public Deployment |
| --- | --- | --- | --- |
| **Environment Variables** | `.env.example` defines `HOST` (`127.0.0.1`), `PORT` (`3000`), `TRUST_PROXY` (`false` safe default, validated), `SENTINELX_DB_PATH`, `SENTINELX_VAULT_DIR`, `SENTINELX_GENERATED_REPORTS_DIR`. Zero secrets required. | Ready (local) | Configure explicit `TRUST_PROXY` IP/CIDR allowlist only behind a known reverse proxy; never use `true`. |
| **Database Persistence** | `node:sqlite` (`data/sentinelx.db`, WAL mode, `PRAGMA foreign_keys = ON`). Excluded by `.gitignore`. | Local only | Ephemeral container filesystems lose `data/`. Mount a durable persistent volume with automated backups (or migrate to managed PostgreSQL for multi-user scale). |
| **Generated Report Persistence** | Stored in `data/generated-reports/` using UUIDv4 names (`0o600`, `flag: 'wx'`). | Local only | Requires durable volume storage, disk-quota monitoring, and retention policies. |
| **Evidence Storage Persistence** | Stored in `data/vault/` using UUIDv4 names (`0o600`, `flag: 'wx'`). | Local only | Requires durable volume storage, backup parity with SQLite metadata, and optional AV scanning. |
| **File Permissions** | Vault and report files written with `0o600`; static serving uses `dotfiles: 'ignore'`. | Ready | Verify host directory ownership/umask (`0o700`) and run Node as a non-root user. |
| **Production Start Command** | `npm start` → `node server.js` (defaults to **`127.0.0.1:3000`**; explicit `HOST=0.0.0.0` supported for controlled containers; graceful `SIGTERM`/`SIGINT` SQLite close). | Ready (local) | Set `HOST=0.0.0.0` only inside isolated/proxied container environments; never expose unauthenticated port `3000` publicly. |
| **Error Handling** | `src/middleware/errorHandler.js` returns safe `{ error, code }` JSON without stack traces or internal paths; handles `400`, `404`, `405`, `413`, `500`. | Ready | Add structured error reporting/correlation IDs if operated in production. |
| **Security Headers & Fonts** | Strict `'self'` CSP (incl. `frame-ancestors 'self'`, zero Google Fonts domains), `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `CORP: same-origin`, `Cache-Control: no-store` on `/api/*`, `x-powered-by` disabled; self-hosted Apache-2.0 `JetBrains Mono` + system sans-serif fallback. | Partial | Add **HSTS** and **TLS termination** at a reverse proxy (Caddy/Nginx/Cloud load balancer). |
| **Health Check Endpoint** | `GET /api/health` executes SQLite `SELECT 1` and returns `503` if the database readiness check fails. | Ready (basic) | Add external dependency checks only if new dependencies are introduced. |
| **Logging Behavior** | Minimal stdout startup message (`server.js`) and `console.error` of `err?.message` on unhandled `500` errors (`errorHandler.js`). No secret or payload logging. | Basic | Add structured JSON access/audit logging (with PII/secret redaction) and log rotation for hosted environments. |
| **Dependency Configuration** | Only 2 runtime dependencies (`express ^4.21.2`, `pdfkit ^0.21.0`). Synchronized `package-lock.json` passes `npm ci`; `npm audit` reports `0` vulnerabilities. `engines.node >= 22.13.0`. | Ready | Keep automated CI & Dependabot/renovate updates enabled. |
| **Accessibility Regression** | Playwright + axe-core, contrast, keyboard, runtime, and responsive checks run in CI across 17 UI states. | Automated baseline | Continue manual NVDA/VoiceOver testing and formal WCAG review. |
| **Authentication & RBAC** | **Not implemented** (single-user local workspace). | Out of scope for current local demonstration | Keep the service loopback-only. A public or multi-user product requires a separately designed identity provider, session lifecycle, account ownership model, authorization policy, recovery process, and security review; do not treat the local workspace as production-ready. |
| **Rate Limiting & Abuse Controls** | In-process per-IP API limiter (default 300 requests/minute), `429` response and `Retry-After`; existing JSON `64kb` and upload `5MB` caps remain. | Partial (single process) | Replace with a shared limiter at a trusted gateway or shared datastore before multi-instance/public deployment; configure endpoint-specific budgets and quotas. |
| **Transport Security (TLS)** | Plain HTTP listener only; no HSTS is emitted by the app. | Out of scope for loopback-only demo | Configure TLS 1.2+ and HTTP→HTTPS redirects plus HSTS at a trusted reverse proxy before any network deployment. |

---

## Additional Request Protections

- State-changing requests reject `Sec-Fetch-Site: cross-site` and mismatched `Origin` / `Referer` host values. Requests from non-browser clients that omit both headers remain supported. This is a browser CSRF mitigation, not a substitute for authenticated sessions and synchronizer tokens in a future multi-user application.
- API requests are subject to an in-process per-IP fixed-window rate limit (default 300/minute). It is intentionally not described as production-grade distributed abuse protection: counters reset on restart and are not shared across instances.
- `GET /api/health` performs a SQLite `SELECT 1` readiness probe and returns HTTP 503 if the database check fails.

## Why Public Deployment Is Currently Unsafe

Deploying SentinelX directly to a public URL without remediation would allow any unauthenticated visitor to:
- Read, alter, or delete user assessments, findings, and generated reports.
- Upload files up to `5 MB` each until disk exhaustion occurs.
- Trigger CPU/memory-heavy PDF and inline-image HTML report generation repeatedly without rate limits.
- Access traffic in cleartext unless wrapped by TLS termination.

Additionally, runtime state is stored locally inside `data/`, which is unsuitable for stateless/ephemeral serverless hosting without a persistent volume. While `server.js` now defaults to loopback (`127.0.0.1`), setting `HOST=0.0.0.0` in a container without an authenticating reverse proxy exposes all endpoints to the network.

---

## Recommended Local Demonstration Setup

```bash
# 1. Verify Node.js runtime (>= 22.13.0 required)
node -v

# 2. Clone and install dependencies reproducibly
git clone https://github.com/aditya77288-web/web-application-security-lab.git
cd web-application-security-lab
npm ci

# 3. Verify integrity before starting
npm run lint && npm run build && npm test && npx playwright install chromium && npm run a11y

# 4. Run locally (data is created under ./data/, gitignored)
cp .env.example .env   # optional; defaults work out of the box
npm start
```

Open `http://127.0.0.1:3000`. SentinelX defaults to loopback-only binding (`HOST=127.0.0.1`). For this project's local academic demonstration, keep the loopback default and do not set `HOST=0.0.0.0`. Any network-facing deployment requires a separate security design and review first.

Note that HTML previews of archived PDF reports (`GET /api/v1/reports/:id/preview?mode=html`) are **live re-renders** from current SQLite data (labeled with warning banners and `X-SentinelX-Preview-Mode: live-rerender`); download and verify the archived PDF for exact historical integrity.

To reset runtime demo data cleanly without touching preserved original artifacts (`evidence/`, `reports/`, `scripts/`), stop the server and delete the gitignored `data/` directory; SentinelX will recreate and re-seed `data/sentinelx.db` on next start.
