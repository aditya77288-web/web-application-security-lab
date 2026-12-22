# SentinelX — Web Application Security Assessment & Hardening Lab

A local cybersecurity assessment, vulnerability tracking, evidence management, and secure-coding demonstration platform built with **Node.js**, **Express 4**, **vanilla ES modules**, and **SQLite (`node:sqlite`)**.

> **Important Security Notice:** All original testing documented in this repository was conducted against a local, deliberately vulnerable **OWASP Juice Shop** training container (`http://localhost:3000`). SentinelX is a **local single-user workspace** without built-in user authentication or multi-user access control. Test only systems you own or hold explicit written authorization to assess.

---

## Project Overview & Objectives

SentinelX upgrades the original *Web Application Security Assessment & Hardening Lab* into a structured, persistent security assessment workspace covering Phases 1–3 while preserving all original lab artifacts verbatim:

- Preserve all five original Burp Suite / demonstration screenshots (`evidence/*.png.png`), the original DOCX report (`reports/*.docx`), and the recovered Python demonstration (`scripts/secure_sql_demo.py`).
- Manage authorized assessments, vulnerability findings, OWASP Top 10 / CWE classifications, and server-calculated FIRST CVSS v3.1 base scores.
- Store and verify evidence files inside an isolated, SHA-256 verified vault (`data/vault/`) outside publicly served directories.
- Track vulnerability remediation retests with side-by-side before/after comparisons and controlled status lifecycle transitions (`Open → In Remediation → Retest Pending → Verified Fixed`).
- Demonstrate why parameterized SQL queries prevent input from altering query structure using both an interactive browser simulation and the preserved Python script.

Original assessment accuracy is strictly preserved:
- **`F-01`** (*Database Error Detail Disclosure / Potential SQL Injection*): `Medium` (**Provisional**), `Open`, unscored (no CVSS vector fabricated). Recorded evidence shows an HTTP 500 exposing SQLite error text, but does not conclusively prove exploitable SQL injection.
- **`T-02`** (*Basic Cross-Site Scripting (XSS) Checks*): `Informational`, `Not Demonstrated`, `Open`, unscored. Two basic payloads did not trigger alerts; this does not prove the entire target is free of XSS.
- **`EV-ORIG-05`** (*Python SQL Injection Prevention Demo Output*): Isolated demonstration linked only to `ASM-JUICE-001` (`findingId: null`), not a patch or retest of OWASP Juice Shop.

---

## Implemented vs. Planned Functionality

### Implemented (Phases 1–5)
- **Executive Security Dashboard** — Live SQLite metrics, SVG severity distribution ring, remediation status bars, recent findings, assessment breakdown, and audit activity log.
- **Assessment Management** — Full CRUD, search, status filtering, sorting, history timeline, explicit authorization confirmation enforcement, safe `http://` / `https://` URL validation, date-range checks, and confirmed cascade deletion protecting original seed records.
- **Vulnerability Intelligence** — Full CRUD, OWASP Top 10 (2021) & CWE references, search/filter/sort, server-authoritative FIRST CVSS v3.1 score calculation, linked Vault evidence, linked retests, and immutable lifecycle status history.
- **Security Tools** — Interactive FIRST CVSS v3.1 Base Score Calculator (vector parser, presets, exact Roundup math) and interactive SQL Injection Prevention Lab (plus read-only viewer for `scripts/secure_sql_demo.py`).
- **Evidence Vault** — Upload (PNG, JPEG, WebP, TXT, JSON up to 5 MB), magic-byte & MIME anti-spoofing verification, duplicate SHA-256 detection, UUID filenames stored outside `public/`, live on-disk SHA-256 verification, symlink rejection, sandboxed inline viewing, safe downloads, metadata editing, and relational linking.
- **Vulnerability Retesting Center** — Retest creation and comparison UI, live dashboard metrics, before/after evidence linking, request/response comparison panes, evidence-required enforcement on `Successfully Remediated`, controlled lifecycle transitions, and locking of retests that closed a finding as `Verified Fixed`.
- **Professional Security Assessment Reporting (Phase 5)** — Dedicated **Reports** dashboard with live unsaved HTML preview, downloadable **PDF** (A4 via `pdfkit`, cover page, headers, footers, `Page X of Y`, severity vector bar chart, tables, embedded PNG/JPEG evidence) and print-friendly **HTML** exports, per-assessment version history, SHA-256 integrity checks, safe deletion, `"Not recorded"` missing-data accuracy, provisional/unverified labels, and preserved original `.docx` report download.
- **Archive & Methodology** — Original five preserved screenshots with lightbox preview and SHA-256 copy, methodology objectives, test matrix, scope limitations, preferred reporting language, and `.docx` report download.
- **Fluid Glass UI** — Responsive desktop/tablet/mobile layout, default dark theme with persisted light/dark toggle, safe DOM construction (`textContent` / `createElement` — zero `innerHTML`), and strict Content Security Policy.

### Planned / Not Implemented (Out of Scope)
- Multi-user authentication, sessions, and role-based access control (RBAC).
- Automated external scanner orchestration (OWASP ZAP, active API fuzzers, automated security-header crawler).
- Dynamic DOCX report generation (the preserved original `.docx` report remains downloadable verbatim).
- Automated headless browser testing (postponed).

---

## Architecture & Technology Stack

| Layer | Technology |
| --- | --- |
| Runtime | Node.js `>=22.13.0` (ES Modules, built-in `node:sqlite`) |
| Backend | Express `^4.21.2` with modular routers, middleware, and services |
| Persistence | Local SQLite database (`data/sentinelx.db`, WAL mode, foreign keys enabled) |
| Evidence Storage | Local filesystem vault (`data/vault/`, UUID filenames, `0o600` permissions) outside `public/` |
| Report Generation | Pure Node.js `pdfkit` (A4 PDF export) and strict XSS-escaped print-friendly HTML stored in `data/generated-reports/` |
| Frontend | Vanilla HTML, CSS (`tokens.css`, `layout.css`, `components.css`), and ES Modules |
| Testing & Lint | Built-in Node.js test runner (`node --test`) and syntax check (`node --check`) |

No React, TypeScript, Firebase, or unnecessary third-party frameworks are used.

---

## Project Structure

```text
web-application-security-lab/
├── .github/workflows/ci.yml       # GitHub Actions CI (lint, build, test on Node 22.x)
├── .env.example                   # Environment variable placeholders
├── .gitignore                     # Excludes node_modules, data/, .env, logs
├── package.json                   # Scripts, engines (>=22.13.0), Express dependency
├── package-lock.json              # Reproducible npm lockfile
├── bun.lock                       # Existing Bun lockfile (preserved)
├── server.js                      # HTTP server entrypoint & graceful shutdown
├── src/
│   ├── app.js                     # Express app wiring & middleware order
│   ├── config/paths.js            # Canonical paths, limits, env overrides
│   ├── data/
│   │   ├── classifications.js     # Enums, OWASP/CWE catalogs, allowed transitions
│   │   └── seed.js                # Preserved original lab overview & evidence catalog
│   ├── middleware/
│   │   ├── errorHandler.js        # Safe JSON error responses (no stack leaks)
│   │   ├── multipart.js           # Zero-dependency streaming multipart parser
│   │   ├── securityHeaders.js     # CSP, nosniff, CORP, Referrer/Permissions Policy
│   │   └── validate.js            # Request validators & CVSS server enforcement
│   ├── routes/                    # v1 REST APIs (incl. /api/v1/reports) & legacy
│   └── services/
│       ├── cvss.js                # Official FIRST CVSS v3.1 base calculator
│       ├── evidenceService.js     # Preserved original PNG allowlist & digest cache
│       ├── fileVault.js           # Magic-byte verification, UUID writes, path guards
│       ├── reportDataBuilder.js   # Aggregates accurate SQLite report snapshots
│       ├── reportHtmlGenerator.js # XSS-escaped, print-friendly HTML renderer
│       ├── reportPdfGenerator.js  # PDFKit A4 generator with headers/footers/pages
│       ├── reportService.js       # Safe original DOCX download path resolver
│       ├── reportStorage.js       # UUID report storage, SHA-256 & symlink guards
│       ├── sqlDemoService.js      # Isolated SQL demo simulator & source reader
│       └── store.js               # SQLite schema, seeding, CRUD, audit history
├── public/
│   ├── index.html                 # App shell & native <dialog> modals
│   ├── styles/                    # tokens.css, layout.css, components.css
│   └── js/                        # api.js, app.js, dom.js, modal.js, theme.js, views/
├── evidence/                      # Preserved original lab screenshots (*.png.png)
├── reports/                       # Preserved original DOCX assessment report
├── scripts/
│   └── secure_sql_demo.py         # Recovered Python/SQLite parameterized demo
├── tests/
│   ├── api.test.js                # Phase 1 security, API, SQL demo & theme tests
│   ├── phase2.test.js             # Phase 2 SQLite CRUD, CVSS 3.1 & restart tests
│   ├── phase3.test.js             # Phase 3 Vault, retesting & lifecycle tests
│   ├── phase5.test.js             # Phase 5 PDF/HTML reporting, escaping & history tests
│   └── security.test.js           # Security regression suite (multipart, symlinks, locks)
└── data/                          # Runtime-only (gitignored): sentinelx.db, vault/, generated-reports/
```

---

## Runtime Requirements

- **Node.js `>=22.13.0`** (required for unflagged built-in `node:sqlite` / `DatabaseSync`). Verified on `v22.24.0`.
- **npm `>=10`** (for reproducible installs using `package-lock.json`).
- **Python 3** (optional, only if running `scripts/secure_sql_demo.py` directly).

---

## Installation & Startup

```bash
# Install dependencies reproducibly from package-lock.json
npm ci

# Start the server (development / local workspace)
npm run dev

# Start in production mode
NODE_ENV=production npm start
```

The server binds to `0.0.0.0` on `PORT` (default `3000`). Open `http://localhost:3000`.

### Environment Variables (`.env.example`)

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | HTTP port the Express server listens on |
| `SENTINELX_DB_PATH` | `data/sentinelx.db` | Optional override for SQLite database path (supports `:memory:` in tests) |
| `SENTINELX_VAULT_DIR` | `data/vault` | Optional override for isolated Evidence Vault directory |
| `SENTINELX_GENERATED_REPORTS_DIR` | `data/generated-reports` | Optional override for generated PDF/HTML report storage directory |

No API keys or secrets are required by the current application.

---

## Database Initialization & Persistence

- On startup, `createStore()` automatically creates the parent directory for `data/sentinelx.db`, enables `PRAGMA foreign_keys = ON` and `PRAGMA journal_mode = WAL`, creates all tables (`assessments`, `findings`, `evidence`, `retests`, `status_history`, `activity_log`, `generated_reports`) and indexes, and idempotently seeds:
  - `ASM-JUICE-001` (protected original lab assessment)
  - `F-01` and `T-02` (protected original findings)
  - `EV-ORIG-01` through `EV-ORIG-05` (real on-disk SHA-256 checksums for preserved screenshots)
  - Initial `status_history` rows for `F-01` and `T-02`
- All SQL operations use parameterized prepared statements.
- Data and uploaded vault files persist across server restarts.

---

## API Endpoints

### Core v1 APIs
| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/dashboard` | Live dashboard totals, distributions, recent findings & activity |
| `GET` | `/api/v1/reference` | Status enums, allowed transitions, OWASP/CWE catalogs, max upload size |
| `GET` / `POST` | `/api/v1/assessments` | List (search/filter/sort) or create assessment (`authorizationConfirmed: true` required) |
| `GET` / `PUT` / `DELETE` | `/api/v1/assessments/:id` | Detail, update, or delete (`?cascade=true` for linked user findings/retests) |
| `GET` | `/api/v1/assessments/:id/history` | Audit activity entries for an assessment and its findings |
| `GET` / `POST` | `/api/v1/findings` | List (search/filter/sort) or create finding (server-computed CVSS 3.1) |
| `GET` / `PUT` / `DELETE` | `/api/v1/findings/:id` | Detail, update (blocks direct `Verified Fixed`), or delete |
| `GET` | `/api/v1/findings/:id/history` | Immutable status history, linked evidence, and linked retests |
| `POST` | `/api/v1/findings/:id/transition` | Controlled lifecycle transition with verification notes |
| `POST` | `/api/v1/cvss/calculate` | Official FIRST CVSS v3.1 base score calculation |
| `GET` | `/api/v1/evidence` | List Vault evidence (search/filter/sort) |
| `POST` | `/api/v1/evidence/upload` | Secure `multipart/form-data` upload (max 5 MB, magic bytes, SHA-256) |
| `GET` / `PUT` / `DELETE` | `/api/v1/evidence/:id` | Inspect metadata, edit metadata, or delete non-protected unused upload |
| `GET` | `/api/v1/evidence/:id/file` | Sandboxed inline preview (`CSP: default-src 'none'; sandbox`, `nosniff`) |
| `GET` | `/api/v1/evidence/:id/download` | Safe download with sanitized `Content-Disposition: attachment` |
| `GET` | `/api/v1/evidence/:id/verify` | Live on-disk SHA-256 & byte-size integrity verification |
| `GET` | `/api/v1/retests/dashboard` | Live retest outcome totals & recent verification activity |
| `GET` / `POST` | `/api/v1/retests` | List or create retest record (optional valid lifecycle transition) |
| `GET` / `PUT` | `/api/v1/retests/:id` | Retest comparison detail or update (locks `Verified Fixed` retests) |
| `POST` | `/api/v1/retests/:id/transition` | Apply controlled finding status transition backed by this retest |
| `GET` | `/api/v1/reports` | List generated PDF/HTML reports (search, assessment/format filter, sort, stats) |
| `POST` | `/api/v1/reports/preview` | Render unsaved print-friendly HTML preview directly from SQLite |
| `POST` | `/api/v1/reports/generate` | Generate, save (`0o600` UUID file), and version a PDF or HTML report |
| `GET` / `DELETE` | `/api/v1/reports/:id` | Inspect report metadata or safely delete generated report & file |
| `GET` | `/api/v1/reports/:id/preview` | Sandboxed inline HTML/PDF preview (`?mode=html` for PDF HTML snapshot) |
| `GET` | `/api/v1/reports/:id/download` | Download generated PDF/HTML with sanitized `Content-Disposition: attachment` |
| `GET` | `/api/v1/reports/:id/verify` | Verify stored report SHA-256 checksum and size on disk |

### Preserved Legacy Endpoints
- `GET /api/health` — Service health response
- `GET /api/overview` — Original assessment overview JSON
- `GET /api/evidence` — Original five preserved screenshots with SHA-256 checksums
- `GET /evidence/:filename` — Allowlisted raw screenshot serving (with sandbox CSP)
- `GET /api/report` — Downloads preserved `.docx` report
- `GET /api/sql-demo`, `POST /api/sql-demo`, `GET /api/sql-demo/source` — SQL demo simulation & recovered Python script

---

## Evidence Upload Security Controls

- **Max size:** 5 MB strict cap (`413 FILE_TOO_LARGE`).
- **Allowed formats only:** PNG, JPEG, WebP, UTF-8 TXT, and strictly parsed JSON.
- **Blocked content:** HTML, SVG, XML, script/iframe/object/embed tags, executables (`MZ`, ELF, Mach-O), shebang scripts, PDFs, ZIP/OOXML archives, empty files, and malformed JSON.
- **Anti-spoofing:** File magic bytes, filename extension, and claimed MIME type must agree (`400 MIME_SPOOF_DETECTED`).
- **Multipart hardening:** Zero-dependency streaming parser checks boundary characters, rejects missing/unterminated boundaries, handles aborted/incomplete streams, caps part count (`25`), blocks prototype-pollution field names, and enforces single-file uploads.
- **Storage isolation:** UUID filenames with mode `0o600` stored strictly outside `public/`; symlink and path-traversal attempts are refused.
- **Integrity & audit protection:** SHA-256 duplicate prevention (`409 DUPLICATE_EVIDENCE`), live `/verify` recomputation, immutable original evidence (`409 PROTECTED_RECORD`), and deletion protection while referenced by any retest (`409 EVIDENCE_IN_USE`).

---

## Retesting Workflow

1. Create or select a finding and move it through controlled transitions:
   `Open → In Remediation → Retest Pending → Verified Fixed` (plus `Accepted Risk` / `False Positive`).
2. Upload distinct before-test and after-test evidence to the **Evidence Vault**.
3. Create a retest record in the **Retesting Center** documenting remediation performed, original/retest requests and responses, verification details (`>=10` characters), and outcome:
   - `Vulnerability Still Present`
   - `Partially Remediated`
   - `Inconclusive`
   - `Successfully Remediated` (requires distinct after-test evidence + documented verification details)
4. Only a `Successfully Remediated` retest with after-test evidence and verification notes can transition a finding from `Retest Pending` to `Verified Fixed`.
5. Retests that have transitioned a finding to `Verified Fixed` are locked against downgrading or stripping after-test evidence (`409 LOCKED_VERIFIED_RETEST`). If a regression occurs, create a new retest and reopen the finding so audit history remains intact.

---

## Professional Security Assessment Reporting (Phase 5)

Open the **Reports** tab to generate, preview, verify, download, and manage versioned assessment reports sourced strictly from SQLite:

1. Click **+ Generate Report**, select an assessment, export format (**PDF** or **Print-Friendly HTML**), classification label, optional author name, optional executive summary note, and section toggles (evidence images/excerpts, retesting results, testing methodology).
2. Click **Live Preview** to inspect an unsaved, script-disabled HTML snapshot directly in a sandboxed modal iframe (`sandbox=""`), or **Generate & Save** to persist a versioned file (`v1.0`, `v2.0`, ...) in `data/generated-reports/`.
3. Included sections: Cover Page & Metadata, Document Control/TOC, Executive Summary, Scope & Limitations, Testing Methodology, Findings Summary & Severity Counts, Detailed Vulnerability Findings (with CVSS 3.1, OWASP/CWE, status history, and provisional/unverified callouts), Evidence Appendix (with SHA-256 checksums and embedded PNG/JPEG or capped text excerpts), Retesting Results, Remediation Recommendations, and Final Conclusion & Disclaimer.
4. **Data accuracy:** Missing fields display as `Not recorded`; no vulnerabilities, CVSS scores, or remediation outcomes are fabricated; `Verified Fixed` findings are cross-checked against actual qualifying `Successfully Remediated` retests with after-test evidence.
5. **Security controls:** Strict HTML and CSS-string escaping, zero `<script>` tags, strict CSP (`default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'none'; sandbox`), UUID filenames outside `public/` with mode `0o600`, `path.resolve` boundary checks, symlink rejection via `fs.lstat()`, sanitized download filenames, and SHA-256 integrity verification.

---

## Testing, Linting & Build

```bash
npm run lint     # Node.js syntax check (--check) across server.js, src/, public/js/, tests/
npm run build    # Verifies required application, script, and original report assets exist
npm test         # Runs full Node.js test suite (tests/*.test.js)
```

To run the standalone original Python demonstration:

```bash
cd scripts && python3 secure_sql_demo.py
```

---

## Known Limitations

- **Single-user local workspace:** No authentication, user accounts, or multi-user authorization exist in this version. Do not expose SentinelX directly to untrusted networks or the public internet without adding proper authentication and reverse-proxy TLS termination.
- **Node.js `node:sqlite` status:** Emits a standard `ExperimentalWarning` on startup in Node.js 22.x.
- **Preserved root duplicates:** Root-level copies of the original 5 PNGs and `.docx` report remain untouched to avoid losing historical GitHub repository structure.
- **Manual assessment scope:** Original OWASP Juice Shop testing was limited to one search endpoint and two basic XSS checks.
- **PDF image embedding:** Inline PDF rendering supports verified PNG and JPEG images (capped at 2 MB per image); WebP assets are recorded by metadata and SHA-256 hash.
- **Browser rendering verification:** Headless browser testing (Playwright) is postponed and was not installed in this environment.

---

## Authorization & Responsible Testing Disclaimer

Use SentinelX strictly for documenting assessments of systems you own or have explicit, written authorization to test. All original evidence and SQL demonstrations included in this repository come from an isolated local training lab (`OWASP Juice Shop` and an in-memory SQLite script).
