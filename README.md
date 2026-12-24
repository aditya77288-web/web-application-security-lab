# SentinelX — Web Application Security Assessment & Hardening Lab

A local, security-hardened web application security assessment, vulnerability tracking, evidence integrity, retesting, and reporting platform built with **Node.js**, **Express 4**, **vanilla ES modules**, **SQLite (`node:sqlite`)**, and **`pdfkit`**.

[![SentinelX CI](https://github.com/aditya77288-web/web-application-security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/aditya77288-web/web-application-security-lab/actions/workflows/ci.yml)

> **Security & Authorization Notice:** SentinelX is a **local, single-user workspace without built-in authentication or RBAC**. It has **not** been independently penetration-tested or externally certified. All original assessment evidence in this repository comes from a local, deliberately vulnerable **OWASP Juice Shop** training container and an isolated Python SQLite script. Assess only systems you own or hold explicit written authorization to test.

### Portfolio & Technical Documentation
- **[Architecture & Data Flow](docs/ARCHITECTURE.md)** ([SVG Diagram](docs/architecture-diagram.svg))
- **[Security Policy & Controls](SECURITY.md)**
- **[Local Application Threat Model](docs/THREAT_MODEL.md)**
- **[Final Demonstration & Reproducibility Guide](docs/DEMO_GUIDE.md)**
- **[Academic Project Overview (UK MSc Portfolio)](docs/PROJECT_OVERVIEW.md)**
- **[Technical Portfolio Summary & CV/LinkedIn Copy](docs/PORTFOLIO_SUMMARY.md)**
- **[Deployment Readiness Review](docs/DEPLOYMENT_READINESS.md)**
- **[Portfolio Screenshot Gallery](docs/portfolio-assets/SCREENSHOT_GALLERY.md)** ([Inventory](docs/portfolio-assets/README.md))

---

## 1. Project Overview

SentinelX evolves an initial OWASP Juice Shop laboratory assessment into a full-lifecycle, persistent security assessment platform while preserving every original lab artifact verbatim:

- Five original Burp Suite / SQL demonstration screenshots (`evidence/*.png.png`)
- The original Word assessment report (`reports/OWASP_Juice_Shop_Web_Application_Security_Assessment_Report_UPDATED.docx`)
- The recovered Python parameterized SQL demonstration script (`scripts/secure_sql_demo.py`)

## 2. Problem Statement

Manual introductory security assessments frequently suffer from fragmented evidence, unverified integrity, weak remediation governance, and inconsistent reporting:

- Screenshots are stored loosely without cryptographic checksums or linkage to findings.
- Provisional anomalies are easily overstated as confirmed exploitable vulnerabilities.
- Findings are marked "fixed" without distinct after-test evidence or immutable audit history.
- Assessment tooling itself can introduce vulnerabilities (XSS, SQL injection, path traversal, MIME spoofing) if not engineered defensively.

## 3. Project Objectives

1. Preserve original OWASP Juice Shop lab artifacts and findings accurately without fabrication.
2. Provide structured CRUD workflows for authorized assessments, OWASP Top 10 (2021) / CWE findings, and server-authoritative FIRST CVSS v3.1 scoring.
3. Build a tamper-evident Evidence Vault isolated outside public static directories with magic-byte validation and SHA-256 verification.
4. Enforce controlled remediation retesting before any finding can transition to `Verified Fixed`.
5. Generate accurate, print-ready A4 PDF and HTML reports directly from SQLite snapshots.
6. Demonstrate defensive coding practices with minimal runtime dependencies (`express`, `pdfkit`).

## 4. Key Features

- **Executive Security Dashboard** — Live SQLite KPIs, SVG severity distribution ring, remediation status bars, recent findings, assessment overview, and activity log.
- **Assessment Management** — Full CRUD, search/filter/sort, scope/limitation tracking, `authorizationConfirmed` gate, safe `http://`/`https://` URL validation, date-range checks, history timeline, and cascade deletion protecting original seed records.
- **Vulnerability Intelligence** — Full CRUD, OWASP Top 10 (2021) & CWE catalogs, server-authoritative FIRST CVSS v3.1 base scoring, linked Vault evidence, linked retests, and immutable `status_history`.
- **Security Tools** — Interactive FIRST CVSS v3.1 Base Score Calculator (vector parser, presets, Roundup math) and interactive SQL Injection Prevention Lab (safe JavaScript regex/array simulation — no SQL execution) paired with a read-only viewer for `scripts/secure_sql_demo.py` (which uses real `sqlite3 :memory:`).
- **Evidence Vault** — Upload (`PNG`, `JPEG`, `WebP`, `TXT`, `JSON`, max `5 MB`), magic-byte/MIME anti-spoofing, duplicate SHA-256 blocking, UUIDv4 `0o600` storage outside `public/`, symlink refusal, live SHA-256 verification, sandboxed inline preview, metadata editing, and safe downloads.
- **Vulnerability Retesting Center** — Before/after evidence linking, request/response comparison panes, mandatory evidence on `Successfully Remediated`, controlled lifecycle transitions, and locking of retests that closed findings as `Verified Fixed`.
- **Professional Reporting** — Dedicated **Reports** view generating versioned A4 **PDF** and print-friendly **HTML** reports, live unsaved sandboxed HTML preview, SHA-256 integrity verification, safe deletion, `"Not recorded"` missing-data accuracy, and preserved original `.docx` download.
- **Fluid Glass UI** — Responsive desktop/tablet/mobile interface, persisted dark/light themes, keyboard focus styles, native `<dialog>` modals, and zero `innerHTML` DOM construction.

## 5. Technical Architecture

SentinelX uses a four-layer local architecture — see **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** and the full vector diagram below:

![SentinelX System Architecture](docs/architecture-diagram.svg)

```text
web-application-security-lab/
├── .github/workflows/ci.yml       # CI: npm ci, lint, build, test on Node 22.x
├── .env.example                   # Optional local configuration variables
├── .gitignore                     # Excludes node_modules, /data/, *.db*, .env
├── SECURITY.md                    # Security controls & honest limitations
├── docs/                          # Architecture SVG, data flows, academic & portfolio docs
│   └── portfolio-assets/          # Verified 15-screenshot gallery & inventory
├── package.json                   # Scripts, engines (>=22.13.0), express & pdfkit
├── package-lock.json              # Synchronized npm lockfile
├── bun.lock                       # Existing Bun lockfile (preserved)
├── server.js                      # HTTP server entrypoint & graceful shutdown
├── src/
│   ├── app.js                     # Express wiring, middleware order, 405/404 fallbacks
│   ├── config/paths.js            # Canonical paths, size caps, env overrides
│   ├── data/                      # classifications.js & preserved seed.js
│   ├── middleware/                # securityHeaders, errorHandler, multipart, validate
│   ├── routes/                    # v1 REST routers & preserved legacy endpoints
│   └── services/                  # store, cvss, fileVault, report*, sqlDemoService
├── public/                        # Static vanilla UI (index.html, styles/, js/)
├── evidence/                      # Preserved original PNG screenshots (*.png.png)
├── reports/                       # Preserved original DOCX + redesigned PORTFOLIO DOCX/PDF
├── scripts/secure_sql_demo.py     # Recovered Python parameterized SQLite demo
├── tests/                         # api, phase2, phase3, phase5, security test suites
└── data/                          # Runtime-only (gitignored): sentinelx.db, vault/, generated-reports/
```

## 6. Technology Stack

| Layer | Technology |
| --- | --- |
| Runtime | Node.js `>=22.13.0` (ES Modules, built-in `node:sqlite`, `node:crypto`, `node:zlib`) |
| Backend | Express `^4.21.2` |
| Database | SQLite (`node:sqlite` / `DatabaseSync`, WAL mode, foreign keys enabled) |
| Report Export | `pdfkit ^0.21.0` (A4 PDF) & standalone XSS-escaped HTML5 |
| Frontend | Vanilla HTML, CSS custom properties, ES Modules (zero frontend build step) |
| Auxiliary Demo | Python 3 `sqlite3` (`scripts/secure_sql_demo.py`) |
| Testing & CI | `node --test`, `node --check`, GitHub Actions (`ubuntu-latest`, Node `22.x`) |

No React, TypeScript, Firebase, or external database servers are used.

## 7. Application Workflow

1. **Create Assessment** — Confirm written authorization, define scope/limitations, and record valid `http://` or `https://` target URL.
2. **Record Findings** — Classify with OWASP Top 10 (2021) / CWE references and optional CVSS v3.1 vector (computed authoritatively by the server).
3. **Preserve Evidence** — Upload verified screenshots/logs into the **Evidence Vault** (SHA-256 hashed, isolated outside `public/`) and link them to assessments, findings, or retests.
4. **Remediate & Retest** — Transition findings `Open → In Remediation → Retest Pending`, submit before/after evidence and verification notes, and move to `Verified Fixed` only through a qualifying `Successfully Remediated` retest.
5. **Generate Reports** — Preview live unsaved HTML or save versioned **PDF** / **Print-Friendly HTML** reports; verify SHA-256 checksums and download cleanly.

## 8. Database Design

On startup, `src/services/store.js` creates `data/sentinelx.db` (WAL mode, `PRAGMA foreign_keys = ON`) with seven relational tables and indexes:

| Table | Purpose |
| --- | --- |
| `assessments` | Assessment metadata, authorization confirmation, scope, limitations, seed flag |
| `findings` | Vulnerabilities/observations, OWASP/CWE, CVSS v3.1, confirmation state, lifecycle status |
| `evidence` | Original & uploaded evidence metadata, UUID filename, MIME, size, SHA-256, relational links |
| `retests` | Before/after evidence IDs, request/response comparisons, outcome, verification notes |
| `status_history` | Immutable chronological audit log of every finding status transition |
| `activity_log` | Workspace-wide audit entries across assessments, findings, evidence, and retests |
| `generated_reports` | Versioned report snapshots (`assessment_id ON DELETE SET NULL`, `assessment_ref NOT NULL`, SHA-256, counts, options) |

Idempotent startup seeding preserves `ASM-JUICE-001`, `F-01`, `T-02`, and `EV-ORIG-01..05` (with live on-disk SHA-256 digests). All queries use parameterized prepared statements inside explicit transactions where multi-step integrity matters.

## 9. API Architecture

### Core v1 Endpoints
| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/dashboard` | Live totals (including `reportCount`), distributions, recent findings & activity |
| `GET` | `/api/v1/reference` | Enums, allowed transitions, OWASP/CWE catalogs, report presets, max upload size |
| `GET` / `POST` | `/api/v1/assessments` | List (search/filter/sort) or create assessment (`authorizationConfirmed: true`) |
| `GET` / `PUT` / `DELETE` | `/api/v1/assessments/:id` | Detail, update, or delete (`?cascade=true` for non-protected user records) |
| `GET` | `/api/v1/assessments/:id/history` | Assessment and linked finding activity history |
| `GET` / `POST` | `/api/v1/findings` | List or create finding (server-authoritative CVSS v3.1) |
| `GET` / `PUT` / `DELETE` | `/api/v1/findings/:id` | Detail, update (blocks direct `Verified Fixed`), or delete |
| `GET` | `/api/v1/findings/:id/history` | Immutable status history, linked evidence & retests |
| `POST` | `/api/v1/findings/:id/transition` | Controlled lifecycle transition with verification notes |
| `POST` | `/api/v1/cvss/calculate` | Official FIRST CVSS v3.1 base score calculation |
| `GET` | `/api/v1/evidence` | List Vault evidence (search/filter/sort) |
| `POST` | `/api/v1/evidence/upload` | Secure `multipart/form-data` upload (max 5 MB, magic bytes, SHA-256) |
| `GET` / `PUT` / `DELETE` | `/api/v1/evidence/:id` | Inspect, edit metadata, or delete non-protected unused upload |
| `GET` | `/api/v1/evidence/:id/file` | Sandboxed inline preview (`default-src 'none'; sandbox`, `nosniff`) |
| `GET` | `/api/v1/evidence/:id/download` | Attachment download with sanitized filename |
| `GET` | `/api/v1/evidence/:id/verify` | Live on-disk SHA-256 & byte-size check |
| `GET` | `/api/v1/retests/dashboard` | Live retest outcome totals & recent verification activity |
| `GET` / `POST` | `/api/v1/retests` | List or create retest record (optional valid transition) |
| `GET` / `PUT` | `/api/v1/retests/:id` | Retest comparison detail or update (locks `Verified Fixed` retests) |
| `POST` | `/api/v1/retests/:id/transition` | Apply controlled transition backed by this retest |
| `GET` | `/api/v1/reports` | List generated PDF/HTML reports with search, filters, sort & stats |
| `POST` | `/api/v1/reports/preview` | Render unsaved HTML preview directly from SQLite |
| `POST` | `/api/v1/reports/generate` | Generate, save (`0o600` UUID file), and version a PDF or HTML report |
| `GET` / `DELETE` | `/api/v1/reports/:id` | Inspect report metadata or delete only the generated report & file |
| `GET` | `/api/v1/reports/:id/preview` | Sandboxed inline HTML/PDF preview (`?mode=html` is a **live re-render** from current SQLite data with warning banners, not an immutable snapshot) |
| `GET` | `/api/v1/reports/:id/download` | Safe attachment download with sanitized filename |
| `GET` | `/api/v1/reports/:id/verify` | On-disk SHA-256 & byte-size integrity check |

### Preserved Legacy Endpoints
- `GET /api/health` — Liveness and SQLite readiness response (`status`, `service`, `timestamp`); returns HTTP 503 if the database probe fails
- `GET /api/overview` — Original OWASP Juice Shop assessment overview JSON
- `GET /api/evidence` — Original five preserved screenshots with SHA-256 checksums
- `GET /evidence/:filename` — Allowlisted raw screenshot serving with sandbox CSP
- `GET /api/report` — Downloads preserved original `.docx` report
- `GET /api/sql-demo`, `POST /api/sql-demo`, `GET /api/sql-demo/source` — Isolated SQL lab & Python source reader

## 10. Security Controls

Full technical details and limitations are documented in **[SECURITY.md](SECURITY.md)**:

- **Input validation**: Strict type, length, enum, URL-scheme, ISO calendar-date, and server-side CVSS v3.1 enforcement (`src/middleware/validate.js`).
- **SQL injection prevention**: 100% parameterized `node:sqlite` prepared statements, escaped `LIKE` wildcards, and allowlisted sort keys.
- **XSS & clickjacking prevention**: Zero `innerHTML` in `public/js/`, strict `'self'` CSP (`frame-ancestors 'self'`, `style-src 'self'`, `font-src 'self'`, zero Google Fonts domains), `X-Frame-Options: SAMEORIGIN`, HTML + CSS-string escaping in reports, zero `<script>` tags in generated HTML, and `<iframe sandbox="" src="...">` previews served with a dedicated `HTML_PREVIEW_CSP` header.
- **Self-hosted fonts**: Apache-2.0 `JetBrains Mono` (400/500) served locally from `public/fonts/` paired with a system sans-serif fallback stack (`Plus Jakarta Sans` removed to eliminate external requests).
- **Secure file & report handling**: Custom bounded streaming multipart parser, magic-byte/MIME/extension agreement, dangerous-content rejection, UUIDv4 filenames (`0o600`, `flag: 'wx'`) outside `public/`, `path.resolve` boundary checks, `fs.lstat()` symlink refusal, sanitized download filenames, SHA-256 verification, and explicit live-re-render warnings on archived PDF `?mode=html` previews.
- **HTTP hardening & errors**: Default loopback binding (`127.0.0.1`), `TRUST_PROXY=false` default (validated allowlist/hop-count helper rejecting unconditional `true`), same-origin/Fetch Metadata checks for state-changing requests, in-process per-IP API rate limiting (`300/minute` default), SQLite readiness probe, `x-powered-by` disabled, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `CORP: same-origin`, `Cache-Control: no-store` on `/api/*`, `64kb` JSON cap, `405` fallback enforcement, and safe JSON errors without stack disclosure.

## 11. Vulnerability Assessment Methodology

Original historical evidence (`ASM-JUICE-001`) preserves strict factual accuracy:

- **`F-01`** (*Database Error Detail Disclosure / Potential SQL Injection*): `Medium`, **Provisional**, `Open`, unscored (no CVSS vector fabricated). Screenshot evidence shows an HTTP 500 exposing SQLite error text, which does not conclusively demonstrate exploitable SQL injection.
- **`T-02`** (*Basic Cross-Site Scripting (XSS) Checks*): `Informational`, **Not Demonstrated**, `Open`, unscored. Two basic payloads did not trigger alerts; this does not prove the entire target is free of XSS.
- **`EV-ORIG-05`** (*Python SQL Injection Prevention Demo Output*): Isolated demonstration linked only to `ASM-JUICE-001` (`findingId: null`), not a patch or retest of OWASP Juice Shop.

## 12. Evidence Vault Workflow

1. Open **Vault** → **Upload Evidence** and choose a `PNG`, `JPEG`, `WebP`, `TXT`, or `JSON` file (`<= 5 MB`).
2. Add title, caption, description, category, and optional assessment/finding/retest links.
3. Server verifies multipart framing, magic bytes, MIME/extension match, dangerous-content rules, and SHA-256 uniqueness, then stores the file as `data/vault/<uuid>.<ext>` (`0o600`).
4. Use **Verify Integrity** anytime to recompute the on-disk SHA-256 digest and confirm byte size matches SQLite. Protected seed items (`EV-ORIG-01..05`) and evidence linked to retests cannot be deleted.

## 13. Retesting Workflow

1. Move a finding through controlled transitions: `Open → In Remediation → Retest Pending → Verified Fixed` (plus `Accepted Risk` / `False Positive`).
2. Upload distinct before-test and after-test evidence to the **Evidence Vault**.
3. Create a retest record documenting remediation performed, original/retest requests and responses, verification notes (`>= 10` characters), and outcome (`Vulnerability Still Present`, `Partially Remediated`, `Inconclusive`, or `Successfully Remediated`).
4. Only a `Successfully Remediated` retest with after-test evidence can transition a finding from `Retest Pending` to `Verified Fixed`. Closing retests are locked (`409 LOCKED_VERIFIED_RETEST`) so regressions require a new retest record.

## 14. Professional Reporting

Open **Reports** → **+ Generate Report** to produce versioned (`v1.0`, `v2.0`, …) deliverables from live SQLite data:

- **12 sections**: Cover Page & Metadata, Document Control/TOC, Executive Summary, Scope & Limitations, Testing Methodology (original lab methodology scoped strictly to `ASM-JUICE-001`), Findings Summary & Severity Counts, Detailed Vulnerability Findings, Evidence Appendix (SHA-256 + embedded PNG/JPEG or capped text excerpts), Retesting Results, Remediation Recommendations, Conclusion, and Authorized-Testing Disclaimer.
- **Export formats**: Downloadable A4 **PDF** (`pdfkit`, headers, footers, `Page X of Y`, severity bar chart, auto-paginating tables, PNG zlib pre-validation) and standalone print-friendly **HTML** (`@page` A4 rules, page breaks, zero scripts/CDNs).
- **Accuracy guarantees**: Missing values render as `Not recorded`; provisional/unverified findings carry explicit notices; `Verified Fixed` claims are cross-checked against qualifying retests; original `.docx` remains downloadable verbatim.

## 15. Installation Instructions

Requires **Node.js `>=22.13.0`** (for unflagged built-in `node:sqlite`) and **npm `>=10`**. Python 3 is optional (only for running `scripts/secure_sql_demo.py` standalone).

```bash
git clone https://github.com/aditya77288-web/web-application-security-lab.git
cd web-application-security-lab
npm ci
```

## 16. Environment Configuration

Copy `.env.example` to `.env` if you want to override defaults (no API keys or secrets are needed):

| Variable | Default | Description |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Interface to bind (`127.0.0.1` loopback by default; set `0.0.0.0` only explicitly in controlled container environments) |
| `PORT` | `3000` | HTTP port the Express server listens on |
| `SENTINELX_DB_PATH` | `data/sentinelx.db` | Optional SQLite database path (supports `:memory:` in tests) |
| `SENTINELX_VAULT_DIR` | `data/vault` | Optional isolated Evidence Vault directory |
| `SENTINELX_GENERATED_REPORTS_DIR` | `data/generated-reports` | Optional generated PDF/HTML report directory |
| `TRUST_PROXY` | `false` | Reverse-proxy trust setting (`false` default ignores spoofed `X-Forwarded-*`; allows `loopback`, `linklocal`, `uniquelocal`, `0–10`, or comma-separated IP/CIDR allowlist; rejects `true`) |

## 17. Local Execution Instructions

```bash
# Development / local workspace (binds to 127.0.0.1:3000)
npm run dev

# Production-mode local start
NODE_ENV=production npm start

# Explicit container binding (use only behind an isolated network / reverse proxy)
HOST=0.0.0.0 PORT=3000 npm start

# Standalone original Python SQL demonstration
cd scripts && python3 secure_sql_demo.py
```

Open `http://127.0.0.1:3000`. See **[docs/DEPLOYMENT_READINESS.md](docs/DEPLOYMENT_READINESS.md)** before considering any non-local hosting.

## 18. Automated Testing Instructions

```bash
npm run lint     # Syntax check (node --check) across server.js, src/, public/js/, tests/
npm run build    # Verifies presence of 18 required app, script, and original report files
npm test         # Runs Node.js test suite (tests/*.test.js)
npm run a11y     # Runs repeatable Playwright + axe-core, contrast, keyboard & responsive checks
npm audit        # Checks npm dependencies for known advisories
```

Latest recorded local verification: **`75` tests across `20` suites — `75` passed, `0` failed**, **`0` `axe-core` violations across 17 scanned application states**, **`0` measured contrast failures**, **`0` console errors**, **`0` failed requests**, **`0` external requests**, **`0` horizontal-overflow issues**, and **`0` vulnerabilities** in the `npm audit --audit-level=high` run. GitHub Actions CI runs dependency installation and audit, lint, build, Playwright Chromium installation, automated tests, and browser accessibility/responsive checks on Node.js `22.x`.

## 19. Screenshots

A curated set of **15 verified portfolio screenshots** is available in **[docs/portfolio-assets/SCREENSHOT_GALLERY.md](docs/portfolio-assets/SCREENSHOT_GALLERY.md)** (inventory: **[docs/portfolio-assets/README.md](docs/portfolio-assets/README.md)**), covering the dashboard, architecture diagram, dark/light themes, assessments, findings, Evidence Vault, retesting center, reports & sandboxed preview, CVSS v3.1 calculator, SQL injection lab, and tablet/mobile layouts.

![SentinelX Executive Security Dashboard](docs/portfolio-assets/screenshots/01-dashboard.png)

*(Fourteen frames are genuine Playwright Chromium captures of the live app; `11-security-architecture.png` renders [`docs/architecture-diagram.svg`](docs/architecture-diagram.svg). The five original historical lab screenshots remain untouched inside `evidence/`.)*

## 20. Limitations & Future Improvements

### Current Limitations
- **Single-user local workspace**: No authentication, RBAC, TLS termination, or rate limiting. Do not expose SentinelX directly to the public internet.
- **Not externally audited**: No independent penetration test or security certification has been performed.
- **Narrow historical target scope**: Original OWASP Juice Shop testing covered one search endpoint and two basic XSS checks.
- **PDF image support**: Inline PDF embedding supports verified PNG and JPEG images up to `2 MB`; WebP evidence is listed by metadata and SHA-256 hash.
- **Dynamic DOCX export**: Out of scope; the preserved original `.docx` remains downloadable verbatim.
- **Runtime warning**: Built-in `node:sqlite` emits a standard `ExperimentalWarning` in Node.js 22.x.
- **Root-level duplicate artifacts**: Original root copies of the 5 PNGs and `.docx` remain intentionally untouched (verified byte-identical by SHA-256) to preserve historical repository structure.
- **Manual assistive-tech verification pending**: Automated Playwright Chromium + `axe-core`, keyboard, and contrast checks are completed (`0` violations across 17 scanned states), but manual screen-reader testing (NVDA/VoiceOver) has not been performed and no formal WCAG certification is claimed.

### Planned Future Improvements
- Add proper session-based authentication, RBAC, CSRF protection, and reverse-proxy TLS deployment templates.
- Support PostgreSQL persistence for concurrent multi-user deployments.
- Add optional normalized import of external tool outputs (e.g., SARIF / OWASP ZAP) while preserving manual verification gates.
- Add full end-to-end visual-diff regression snapshots and manual screen-reader testing.
- Add optional malware scanning and detached digital signatures for exported reports.
