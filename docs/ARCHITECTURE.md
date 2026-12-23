# SentinelX — Architecture & Data Flow

This document describes the **actual implemented architecture** of SentinelX (`web-application-security-lab`). It reflects the codebase as built across Phases 1–6 (including subsequent browser QA fixes) and makes no claims about unimplemented components (such as authentication, RBAC, external scanners, or cloud databases).

---

## System Architecture Diagram

![SentinelX System Architecture](architecture-diagram.svg)

### Layer Overview (Mermaid Reference)

```mermaid
flowchart TB
  subgraph Client["1 · Frontend Interface (public/ — Vanilla ES Modules)"]
    UI["Fluid Glass UI\nindex.html · tokens/layout/components.css"]
    Views["Views: Overview · Assessments · Findings\nVault · Retesting · Reports · Tools · Archive"]
    ApiClient["api.js · dom.js · modal.js · toast.js\nZero innerHTML · iframe sandbox='' preview"]
  end

  subgraph Backend["2 · Express 4 Backend (server.js · src/app.js)"]
    MW["Middleware:\nsecurityHeaders.js · express.json(64kb)\nvalidate.js · multipart.js · errorHandler.js"]
    RoutesV1["v1 Routers:\ndashboard · assessments · findings\nevidenceVault · retests · reports · cvss"]
    RoutesLegacy["Legacy Routers:\noverview · evidence · report · sqlDemo"]
  end

  subgraph Services["3 · Domain & Security Services (src/services/)"]
    StoreSvc["store.js · cvss.js\nclassifications.js · seed.js"]
    VaultSvc["fileVault.js · evidenceService.js"]
    ReportSvc["reportDataBuilder.js · reportHtmlGenerator.js\nreportPdfGenerator.js · reportStorage.js"]
    LabSvc["sqlDemoService.js · reportService.js"]
  end

  subgraph Storage["4 · Isolated Local Persistence (Outside public/)"]
    DB[("SQLite (WAL, FK ON)\ndata/sentinelx.db")]
    VaultDir[("Evidence Vault\ndata/vault/ (0o600 UUID)")]
    ReportsDir[("Generated Reports\ndata/generated-reports/ (0o600 UUID)")]
    Preserved[("Preserved Lab Assets\nevidence/ · reports/ · scripts/")]
  end

  UI --> Views --> ApiClient
  ApiClient -->|"HTTP JSON / multipart"| MW
  MW --> RoutesV1 & RoutesLegacy
  RoutesV1 --> StoreSvc & VaultSvc & ReportSvc
  RoutesLegacy --> LabSvc & VaultSvc
  StoreSvc --> DB
  VaultSvc --> VaultDir
  VaultSvc --> Preserved
  ReportSvc --> DB & VaultDir & ReportsDir & Preserved
  LabSvc --> Preserved
```

---

## Component Responsibilities

| Layer | Files | Responsibility |
| --- | --- | --- |
| **Frontend** | `public/index.html`, `public/styles/*.css`, `public/js/**` | Responsive Fluid Glass UI with persisted dark/light themes, safe DOM construction (`createElement` / `textContent`), skip link, view-change announcer, roving-tabindex ARIA tablists, focus-trapped native `<dialog>` modals, accessible form validation, atomic theme transitions, and empty-sandboxed `<iframe>` report preview. |
| **HTTP Entrypoint** | `server.js` | Binds Express to `process.env.HOST || '127.0.0.1'` and `PORT` (default `3000`; `HOST=0.0.0.0` only when explicitly configured), logs the actual bound address, closes SQLite cleanly on `SIGTERM`/`SIGINT`, and exits non-zero on startup failure. |
| **App Composition** | `src/app.js` | Disables `x-powered-by`, applies validated `trust proxy` (`resolveTrustProxy`, defaulting to `false` to ignore spoofed `X-Forwarded-*` headers), mounts security headers, caps JSON payloads at `64kb` (`strict: true`), mounts all v1 and legacy routers, serves `public/` (including self-hosted `public/fonts/`) with `dotfiles: 'ignore'`, enforces `405` on non-GET/HEAD fallback requests, and finishes with centralized error handling. |
| **Middleware** | `src/middleware/{securityHeaders,errorHandler,multipart,validate}.js` | Strict `'self'` CSP (`frame-ancestors 'self'`, zero Google Fonts domains), `X-Frame-Options: SAMEORIGIN`, safe JSON error responses without stack disclosure (`Connection: close` on rejected incomplete upload streams), streaming multipart parser with listener/buffer cleanup, null-prototype headers, boundary/part/prototype guards, and strict request validation including server-side CVSS enforcement. |
| **Persistence** | `src/services/store.js` | Built-in `node:sqlite` (`DatabaseSync`) with WAL mode, `PRAGMA foreign_keys = ON`, parameterized queries, transactional writes, idempotent original-lab seeding, and immutable finding status history. |
| **Evidence Vault** | `src/services/fileVault.js`, `src/services/evidenceService.js` | Format allowlist (`PNG`, `JPEG`, `WebP`, `TXT`, `JSON`), magic-byte/extension/MIME agreement checks, dangerous-content rejection, SHA-256 duplicate blocking, UUID storage (`0o600`), symlink refusal (`fs.lstat`), and live integrity verification. |
| **Retesting & Scoring** | `src/services/cvss.js`, `src/routes/retests.js`, `src/services/store.js` | Official FIRST CVSS v3.1 Base Score calculation, controlled status transition machine, mandatory after-test evidence for `Verified Fixed`, and immutability locks on retests that closed findings. |
| **Reporting Engine** | `src/services/report{DataBuilder,HtmlGenerator,PdfGenerator,Storage}.js` | Shared SQLite snapshot builder (no fabricated data), strict HTML/CSS-escaped print-friendly HTML renderer, `pdfkit` A4 PDF renderer with PNG zlib pre-validation, and UUID-isolated storage with SHA-256 verification. |
| **Original Lab Assets** | `evidence/`, `reports/`, `scripts/secure_sql_demo.py` | Verbatim preserved screenshots, original `.docx` report, and recovered Python parameterized SQL demonstration script. |

---

## Application Data Flows

### 1. Request Handling & Error Pipeline
```text
Browser ──► securityHeaders ──► express.json(64kb) [skipped for multipart]
        ──► Route Handler ──► validate.js / multipart.js
        ──► Domain Service ──► Parameterized SQLite / Safe Filesystem
        ──► JSON / Binary Response (Cache-Control: no-store on /api/*)
        ──► On error: errorHandler.js (400 / 404 / 405 / 409 / 413 / 500 JSON; no stack trace)
```

### 2. Assessment, Finding & CVSS v3.1 Lifecycle
1. User creates an assessment via `POST /api/v1/assessments` with `authorizationConfirmed: true` and a validated `http://` or `https://` target URL.
2. User adds findings via `POST /api/v1/findings`. If a CVSS v3.1 vector is supplied, `validate.js` invokes `src/services/cvss.js` on the server to compute the authoritative base score and severity; client-supplied score mismatches cannot override it.
3. Findings begin in `Open` (or another allowed state other than `Verified Fixed`). Direct edits cannot set `Verified Fixed`.
4. Every creation, update, deletion, and status change writes to `activity_log`; status changes also append to immutable `status_history`.

### 3. Evidence Vault Upload & Verification Flow
1. Browser sends `multipart/form-data` to `POST /api/v1/evidence/upload` (max `5 MB`, max `1` file, max `25` parts).
2. `multipart.js` streams and validates boundaries, rejects prototype-pollution field/header keys, detaches listeners and drops partial buffers on error/end, and marks rejected oversized/incomplete streams with `Connection: close`.
3. `fileVault.js` checks file size, extension, claimed MIME type, magic bytes, dangerous content patterns (HTML/SVG/XML/executables/shebangs/PDF/ZIP), and strict UTF-8 / JSON parsing for text formats.
4. SHA-256 digest is computed; duplicates return `409 DUPLICATE_EVIDENCE`.
5. Payload is written outside `public/` to `data/vault/<uuid>.<ext>` with mode `0o600` and exclusive creation (`flag: 'wx'`).
6. SQLite metadata row is inserted transactionally. On preview/download/verify, `resolveSafeVaultPath()` enforces the directory boundary and `fs.lstat()` rejects symlinks.

### 4. Retesting & `Verified Fixed` Gate
1. A tester links distinct **before** and **after** evidence IDs, documents remediation performed, original/retest request/response pairs, and verification notes (`>= 10` characters).
2. Transitioning a finding to `Verified Fixed` requires:
   - Current state `Retest Pending`.
   - Linked retest outcome `Successfully Remediated`.
   - Non-empty after-test evidence ID and verification details.
3. Once a retest closes a finding as `Verified Fixed`, `store.js` locks that retest against outcome downgrades or removal of after-test evidence (`409 LOCKED_VERIFIED_RETEST`). Regressions require creating a new retest record.

### 5. Report Generation, Preview & Verification Flow
1. Browser sends generation options to `POST /api/v1/reports/preview` (unsaved HTML) or `POST /api/v1/reports/generate` (saved PDF or HTML).
2. `reportDataBuilder.js` constructs a single canonical snapshot directly from SQLite, enforcing `"Not recorded"` fallbacks, `Provisional`/`Suspected`/`Not Demonstrated` notices, exact severity/status counts, cross-checked retest verification status, and 2 MB / magic-byte-verified image loading.
3. Output is rendered by either:
   - `reportHtmlGenerator.js` (strict HTML escaping + dedicated CSS-string escaping for `@page` running headers/footers, zero `<script>`, zero external CDNs), or
   - `reportPdfGenerator.js` (`pdfkit` A4 layout with WinAnsi text sanitization, PNG chunk + `zlib.inflateSync` pre-validation, tables, embedded images, headers, and `Page X of Y` footers).
4. Saved reports are written to `data/generated-reports/<uuid>.<pdf|html>` (`0o600`, `flag: 'wx'`), SHA-256 hashed, and recorded in `generated_reports` with auto-incremented version labels (`v1.0`, `v2.0`, …). If persistence fails, the written file is cleaned up.
5. HTML previews are served with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox` plus `X-Frame-Options: SAMEORIGIN` via `GET /api/v1/reports/preview` or `GET /api/v1/reports/:id/preview` and rendered inside `<iframe sandbox="" src="...">`. For archived PDFs viewed with `?mode=html`, the route explicitly emits `X-SentinelX-Preview-Mode: live-rerender` and renders unmistakable warning banners in both the preview modal and HTML explaining it is rebuilt live from current SQLite data and is **not** an immutable historical snapshot. Archived PDFs and archived HTML files remain immutable and SHA-256-verifiable via `/verify` and `/download`.

### 6. Isolated SQL Injection Demonstration Flow
1. `POST /api/sql-demo` accepts a validated string (`username`, max `200` characters).
2. `sqlDemoService.js` runs a safe **JavaScript regex/array simulation** (no SQL or shell execution) over the demo users (`alice`, `bob`, `charlie`) to illustrate naive string concatenation versus parameterized binding (`?`). It does **not** execute real SQLite queries against `data/sentinelx.db` or OWASP Juice Shop.
3. `GET /api/sql-demo/source` returns the preserved `scripts/secure_sql_demo.py` source read-only; running that Python script standalone executes **real in-memory SQLite (`sqlite3 :memory:`)**.

---

## Intentional Storage Separation

Runtime user data is strictly separated from both `public/` (static assets) and version-controlled source files:

- `data/sentinelx.db` (+ `-wal` / `-shm`) — ignored by `.gitignore` (`/data/`, `*.db*`)
- `data/vault/` — isolated uploaded evidence (`0o600`, UUID filenames)
- `data/generated-reports/` — isolated generated PDF/HTML reports (`0o600`, UUID filenames)
- `evidence/`, `reports/`, `scripts/` — preserved original assessment artifacts kept read-only by the application
