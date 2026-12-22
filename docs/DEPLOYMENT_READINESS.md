# SentinelX — Deployment Readiness Review

> **Verdict: NOT READY for public internet or multi-user production deployment.**  
> SentinelX is safe and ready for **local, single-user demonstration and portfolio review** on a trusted loopback interface or isolated lab network.

---

## Readiness Checklist (Verified Against Codebase)

| Area | Current Implementation | Production Readiness | Action Required Before Public Deployment |
| --- | --- | --- | --- |
| **Environment Variables** | `.env.example` defines `PORT`, `SENTINELX_DB_PATH`, `SENTINELX_VAULT_DIR`, `SENTINELX_GENERATED_REPORTS_DIR`. Zero secrets required. | Ready (local) | Document backup paths and restrict env file permissions in hosted environments. |
| **Database Persistence** | `node:sqlite` (`data/sentinelx.db`, WAL mode, `PRAGMA foreign_keys = ON`). Excluded by `.gitignore`. | Local only | Ephemeral container filesystems lose `data/`. Mount a durable persistent volume with automated backups (or migrate to managed PostgreSQL for multi-user scale). |
| **Generated Report Persistence** | Stored in `data/generated-reports/` using UUIDv4 names (`0o600`, `flag: 'wx'`). | Local only | Requires durable volume storage, disk-quota monitoring, and retention policies. |
| **Evidence Storage Persistence** | Stored in `data/vault/` using UUIDv4 names (`0o600`, `flag: 'wx'`). | Local only | Requires durable volume storage, backup parity with SQLite metadata, and optional AV scanning. |
| **File Permissions** | Vault and report files written with `0o600`; static serving uses `dotfiles: 'ignore'`. | Ready | Verify host directory ownership/umask (`0o700`) and run Node as a non-root user. |
| **Production Start Command** | `npm start` → `node server.js` (binds `0.0.0.0:PORT`, graceful `SIGTERM`/`SIGINT` SQLite close). | Local / Container | **Important:** Default bind host `0.0.0.0` listens on all interfaces; for strictly local use, place behind loopback firewalling or restrict to `127.0.0.1` via host/proxy config. |
| **Error Handling** | `src/middleware/errorHandler.js` returns safe `{ error, code }` JSON without stack traces or internal paths; handles `400`, `404`, `405`, `413`, `500`. | Ready | Add structured error reporting/correlation IDs if operated in production. |
| **Security Headers** | CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `CORP: same-origin`, `Cache-Control: no-store` on `/api/*`, `x-powered-by` disabled. | Partial | Add **HSTS** and **TLS termination** at a reverse proxy (Caddy/Nginx/Cloud load balancer). |
| **Health Check Endpoint** | `GET /api/health` returns `200` with `{ status: 'ok', service: 'sentinelx-web-lab', timestamp }`. | Ready (basic) | Note: `/api/health` does not currently run a SQLite `SELECT 1` readiness probe; add a DB check if used by orchestrators. |
| **Logging Behavior** | Minimal stdout startup message (`server.js`) and `console.error` of `err?.message` on unhandled `500` errors (`errorHandler.js`). No secret or payload logging. | Basic | Add structured JSON access/audit logging (with PII/secret redaction) and log rotation for hosted environments. |
| **Dependency Configuration** | Only 2 runtime dependencies (`express ^4.21.2`, `pdfkit ^0.21.0`). Synchronized `package-lock.json` passes `npm ci`; `npm audit` reports `0` vulnerabilities. `engines.node >= 22.13.0`. | Ready | Keep automated CI & Dependabot/renovate updates enabled. |
| **Authentication & RBAC** | **Not implemented** (single-user local workspace). | **BLOCKER** | Must implement strong authentication, session management, CSRF protection, and role-based access control before any public or multi-user exposure. |
| **Rate Limiting & Abuse Controls** | **Not implemented** (local JSON `64kb` and upload `5MB` caps exist). | **BLOCKER** | Add per-IP/user rate limiting (especially on `/api/v1/reports/generate`, `/api/v1/reports/preview`, and `/api/v1/evidence/upload`) before exposing to untrusted traffic. |
| **Transport Security (TLS)** | Plain HTTP listener only. | **BLOCKER** | Enforce HTTPS/TLS 1.2+ and HTTP→HTTPS redirects at a reverse proxy. |

---

## Why Public Deployment Is Currently Unsafe

Deploying SentinelX directly to a public URL without remediation would allow any unauthenticated visitor to:
- Read, alter, or delete user assessments, findings, and generated reports.
- Upload files up to `5 MB` each until disk exhaustion occurs.
- Trigger CPU/memory-heavy PDF and inline-image HTML report generation repeatedly without rate limits.
- Access traffic in cleartext unless wrapped by TLS termination.

Additionally, `server.js` binds to `0.0.0.0` (standard for container previews) and stores state locally inside `data/`, which is unsuitable for stateless/ephemeral serverless hosting without a persistent volume.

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
npm run lint && npm run build && npm test

# 4. Run locally (data is created under ./data/, gitignored)
cp .env.example .env   # optional; defaults work out of the box
npm start
```

Open `http://localhost:3000`. Keep host firewall rules restricting inbound access to port `3000` when running on shared Wi-Fi or university networks.

To reset runtime demo data cleanly without touching preserved original artifacts (`evidence/`, `reports/`, `scripts/`), stop the server and delete the gitignored `data/` directory; SentinelX will recreate and re-seed `data/sentinelx.db` on next start.
