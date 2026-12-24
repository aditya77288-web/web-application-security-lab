# Security Policy & Architecture (`SECURITY.md`)

> **Important Disclosure:** SentinelX is a **local, single-user security assessment workspace without built-in authentication, session management, or role-based access control (RBAC)**. It has **not** undergone an independent third-party penetration test and holds **no** external security certifications. Do **not** expose it directly to the public internet or untrusted networks.

---

## 1. Security Architecture & Trust Model

SentinelX treats all HTTP inputs, uploaded files, database text fields, and generated report contents as untrusted. The application separates responsibilities across four concentric boundaries:

1. **Client Layer (`public/`)**: Pure vanilla ES modules rendered strictly via safe DOM helpers (`document.createElement`, `textContent`) with zero `innerHTML`/`outerHTML`/`document.write`/`eval` usage.
2. **HTTP & Middleware Layer (`src/app.js`, `src/middleware/`)**: Disables `x-powered-by`, applies defensive HTTP headers and CSP, limits JSON payloads to `64kb` (`strict: true`), parses multipart streams with strict limits, rejects unsupported HTTP methods (`405`), and catches errors without leaking stack traces or filesystem paths.
3. **Service & Validation Layer (`src/services/`, `src/middleware/validate.js`)**: Enforces fail-closed schema validation, server-authoritative CVSS v3.1 scoring, magic-byte file verification, strict HTML/CSS escaping, PNG pre-validation prior to PDF generation, and controlled finding lifecycle transitions.
4. **Isolated Persistence Layer (`data/` outside `public/`)**: Runtime SQLite database (`data/sentinelx.db`), uploaded evidence (`data/vault/`), and generated reports (`data/generated-reports/`) reside strictly outside statically served directories and are excluded from Git via `.gitignore`.

---

## 2. Input Validation

Implemented in `src/middleware/validate.js`:

- Rejects non-object bodies, unexpected types (e.g., arrays or objects passed where strings are expected), empty required fields, and over-length strings with deterministic `400` JSON errors.
- Enforces strict enum membership against `src/data/classifications.js` (severities, statuses, confirmation states, OWASP Top 10 2021 codes, CWE IDs, evidence categories, retest results, report formats, report classifications).
- Validates `targetUrl` using `new URL()`: allows only `http:` and `https:` schemes and rejects embedded credentials (`user:pass@host`).
- Validates ISO `YYYY-MM-DD` calendar dates (rejecting invalid dates like `2026-02-31`).
- Requires explicit `authorizationConfirmed: true` before creating an assessment.
- Enforces server-side FIRST CVSS v3.1 base score calculation whenever a vector is supplied, preventing client-supplied score tampering.

---

## 3. SQL Injection Prevention

- All runtime database access in `src/services/store.js` uses **`node:sqlite` (`DatabaseSync`) prepared statements with parameterized placeholders (`?`)**. User input is never interpolated into SQL strings.
- `LIKE` search terms escape SQL wildcard characters (`\`, `%`, `_`) via `escapeLikePattern()`.
- Dynamic sort clauses map user keys through explicit, frozen allowlists rather than interpolating column names or directions.
- The educational **SQL Injection Lab** (`src/services/sqlDemoService.js`) uses a safe **JavaScript regex/array simulation** across demo users (`alice`, `bob`, `charlie`) — it executes **no** SQL or shell commands. By contrast, the preserved `scripts/secure_sql_demo.py` executes real parameterized `sqlite3` queries against an isolated in-memory SQLite database (`:memory:`).

---

## 4. Cross-Site Scripting (XSS) Prevention

- **Frontend DOM safety**: All views construct DOM nodes programmatically via `public/js/dom.js` (`el()` and `textContent`). A static check confirms zero `innerHTML`, `outerHTML`, `document.write`, `eval`, or blocking native dialog calls (`alert`/`confirm`/`prompt`/`open`) in `public/js/`.
- **Strict Content Security Policy (CSP)** applied by `src/middleware/securityHeaders.js`:
  - `default-src 'self'`
  - `script-src 'self'`
  - `style-src 'self'`
  - `font-src 'self'` *(self-hosted Apache-2.0 `JetBrains Mono` 400/500 in `public/fonts/`; system sans-serif fallback stack; zero external Google Fonts requests)*
  - `img-src 'self' data:`
  - `connect-src 'self'`
  - `object-src 'none'`
  - `base-uri 'self'`
  - `form-action 'self'`
  - `frame-ancestors 'self'`
- **HTML Report XSS hardening** (`src/services/reportHtmlGenerator.js`):
  - Escapes all dynamic text via `escapeHtml()`.
  - Uses a dedicated `escapeCssString()` sanitizer for CSS `@page` running headers/footers where HTML entities are not decoded.
  - Validates external links via `safeExternalHref()`.
  - Emits zero `<script>` tags and loads zero external CDNs or fonts.
- **Sandboxed previews & archived-report integrity**:
  - Uploaded evidence previews (`/api/v1/evidence/:id/file`) and HTML report previews (`/api/v1/reports/preview`, `/api/v1/reports/:id/preview`) serve a strict sandbox CSP (`default-src 'none'; … script-src 'none'; frame-ancestors 'self'; sandbox`) plus `X-Frame-Options: SAMEORIGIN`.
  - The Reports UI displays HTML previews inside `<iframe sandbox="" src="...">` (all capabilities disabled), loading `/api/v1/reports/preview` or `/api/v1/reports/:id/preview` so the response's dedicated `HTML_PREVIEW_CSP` header applies safely without loosening the main app CSP. *(An unused `srcdoc` fallback branch remains in `public/js/views/reports.js` helper signature.)*
  - Requesting `GET /api/v1/reports/:id/preview?mode=html` for an archived PDF **re-renders HTML live from current SQLite data** (marked with `X-SentinelX-Preview-Mode: live-rerender` and prominent warning banners in both the preview modal and generated HTML). It is **not** an immutable historical snapshot; only `GET /api/v1/reports/:id/download` (or default PDF preview) and `GET /api/v1/reports/:id/verify` return and verify the original SHA-256-hashed PDF bytes.

---

## 5. File Upload Validation (`Evidence Vault`)

Implemented in `src/middleware/multipart.js` and `src/services/fileVault.js`:

- **Size limit**: Strict `5 MB` cap (`413 FILE_TOO_LARGE`).
- **Multipart stream hardening**: Custom zero-dependency streaming parser checks boundary characters, rejects missing/unterminated boundaries, detaches listeners and frees partial buffers on failure/end, flags rejected oversized/incomplete upload streams with `Connection: close` to prevent keep-alive corruption, caps part count at `25`, permits only `1` file per upload, uses null-prototype header maps, and blocks prototype-pollution field/header names (`__proto__`, `constructor`, `prototype`).
- **Format allowlist**: Only `PNG`, `JPEG`, `WebP`, UTF-8 `TXT`, and strictly parsed `JSON`.
- **Anti-spoofing**: Claimed MIME type, filename extension, and raw **magic-byte signature** must agree (`400 MIME_SPOOF_DETECTED`).
- **Dangerous content blocking**: Rejects HTML, SVG, XML, script/iframe/object/embed tags, Windows PE (`MZ`), ELF, Mach-O, shebang scripts (`#!`), PDF, ZIP/OOXML archives, empty files, non-UTF-8/NUL bytes in text files, and invalid JSON.
- **Stored filenames**: Client-supplied filenames are never used as disk paths; files are saved using server-generated **UUIDv4 filenames** with mode `0o600` and exclusive creation (`flag: 'wx'`).
- **Pre-PDF PNG validation**: `src/services/reportPdfGenerator.js` validates PNG chunks and decompresses image data via `zlib.inflateSync` before handing buffers to `pdfkit`, preventing corrupt PNGs from crashing or hanging PDF generation.

---

## 6. Path Traversal & Symlink Protection

- **Vault files (`fileVault.js`)**: `resolveSafeVaultPath()` validates storage filenames against a strict UUID+extension regex and verifies `path.resolve(vaultDir, name)` remains inside `path.resolve(vaultDir) + path.sep`.
- **Generated reports (`reportStorage.js`)**: `resolveSafeReportPath()` applies the same UUID+extension regex and trailing-separator `path.resolve()` boundary check.
- **Preserved original assets (`evidenceService.js`, `reportService.js`)**: Original screenshots and `.docx` downloads resolve strictly through explicit allowlists.
- **Download filename sanitization**: Strips control characters, Unicode bidi overrides, repeated dot traversal sequences (`..+`), and leading/trailing dots/hyphens before setting `Content-Disposition: attachment`.
- **Symlink rejection**: Vault and report readers invoke `fs.lstat()` and explicitly reject symbolic links and non-regular files (`isSymbolicLink()` / `!isFile()`).
- **Static serving**: `express.static(PUBLIC_DIR, { dotfiles: 'ignore' })` prevents serving dotfiles and never exposes `data/`, `src/`, `tests/`, or `.env*`.

---

## 7. Evidence Integrity & SHA-256 Verification

- On ingestion (and on startup for original `EV-ORIG-01..05` screenshots), SentinelX computes the real **SHA-256 digest** of the file bytes and records it in SQLite.
- Duplicate vault uploads matching an existing SHA-256 hash are rejected with `409 DUPLICATE_EVIDENCE`.
- `GET /api/v1/evidence/:id/verify` and `GET /api/v1/reports/:id/verify` re-read the file on disk (after boundary and symlink checks) and compare both the recomputed **SHA-256 hash** and **byte size** against SQLite, reporting any tampering or missing file.
- Original seed evidence (`EV-ORIG-01..05`) is marked protected and cannot be overwritten or deleted (`409 PROTECTED_RECORD`). Evidence referenced by any retest cannot be deleted (`409 EVIDENCE_IN_USE`).

---

## 8. Secure Report Storage

- Generated PDF and HTML reports are stored outside `public/` under `data/generated-reports/` (overrideable via `SENTINELX_GENERATED_REPORTS_DIR`).
- Files use UUIDv4 filenames, `0o600` file permissions, and exclusive creation (`flag: 'wx'`).
- If database insertion fails after writing a report file, the orphaned file is cleaned up.
- Report downloads include `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and sandbox CSP headers.
- Deleting a generated report removes only its `generated_reports` row and UUID file; assessments, findings, evidence, retests, and the preserved original `.docx` report are never modified.

---

## 9. HTTP Security Headers

Applied globally in `src/middleware/securityHeaders.js` (plus `app.disable('x-powered-by')`):

| Header | Value |
| --- | --- |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `SAMEORIGIN` (clickjacking fallback alongside `frame-ancestors 'self'`) |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `X-Permitted-Cross-Domain-Policies` | `none` |
| `Content-Security-Policy` | Restrictive `'self'` policy with `frame-ancestors 'self'` (stricter sandbox CSP with `frame-ancestors 'self'` on report previews/downloads) |
| `Cache-Control` | `no-store` on `/api` and `/api/*` |
| `X-SentinelX-Preview-Mode` | `live-unsaved`, `live-rerender`, or `archived-file` on report preview routes |

*Note:* `Strict-Transport-Security` (HSTS) is intentionally **not** set by the local HTTP server; TLS termination and HSTS must be configured on a reverse proxy if ever deployed over HTTPS. `server.js` binds to loopback **`127.0.0.1`** by default (`process.env.HOST || '127.0.0.1'`); set `HOST=0.0.0.0` only explicitly inside a controlled container environment. Express `trust proxy` defaults to **`false`** (`TRUST_PROXY` validated by `resolveTrustProxy()` in `src/app.js`; rejects unconditional `true` and invalid entries) so spoofed `X-Forwarded-*` headers are ignored unless an explicit proxy range/hop count is configured.

---

## 10. Request Origin & Rate Protection

- State-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) reject browser Fetch Metadata marked `cross-site` and reject mismatched or malformed `Origin` / fallback `Referer` host values. Non-browser clients with neither header are allowed for local automation. This is a CSRF mitigation for browser requests, not a replacement for CSRF tokens bound to authenticated sessions in a future multi-user design.
- API requests use an in-process per-IP fixed-window limiter (default 300 requests/minute), returning `429 RATE_LIMITED` and `Retry-After`. It resets on process restart and is not shared between instances; a public or horizontally scaled deployment must use a trusted gateway or shared limiter with endpoint-specific quotas.

## 11. Error Handling

- `src/middleware/errorHandler.js` intercepts malformed JSON (`400 INVALID_JSON`), oversized payloads (`413 PAYLOAD_TOO_LARGE`), intentional `AppError` instances (`4xx`), and unexpected server failures (`500 INTERNAL_ERROR`).
- API error responses return consistent `{ error, code }` JSON without stack traces, SQL errors, or internal filesystem paths.
- Unmatched `/api/*` routes return `404 NOT_FOUND`; non-`GET`/`HEAD` requests to the SPA fallback return `405 METHOD_NOT_ALLOWED` with `Allow: GET, HEAD`.

---

## 12. Database Transactions & Audit Integrity

- `data/sentinelx.db` enables `PRAGMA foreign_keys = ON` and `PRAGMA journal_mode = WAL`.
- Multi-step operations (creating/deleting assessments, transitioning finding statuses, linking retests, recording report history) execute inside explicit SQLite transactions (`BEGIN` / `COMMIT` / `ROLLBACK`).
- `status_history` and `activity_log` maintain chronological audit trails. Retests that transitioned a finding to `Verified Fixed` are locked against downgrading or removing after-test evidence (`409 LOCKED_VERIFIED_RETEST`).

---

## 13. Known Security Limitations

1. **No authentication or RBAC**: SentinelX is designed strictly as a **local, single-user** application. Anyone who can reach the listening port can read, modify, upload, generate, and delete records.
2. **No TLS/HTTPS**: The built-in Express listener serves plain HTTP.
3. **No authentication, RBAC, or authenticated-session CSRF tokens**: Origin/Fetch Metadata checks and the in-process rate limiter are defense-in-depth only; a multi-user deployment still requires a designed identity/session/authorization model and shared production abuse controls.
4. **No antivirus/malware scanning engine**: Upload controls rely on strict allowlisting, magic-byte validation, dangerous-pattern checks, isolation, and sandboxed serving rather than external AV signatures.
5. **Single-process SQLite**: `node:sqlite` (`DatabaseSync`) emits an `ExperimentalWarning` on Node.js 22.x and is not designed for concurrent multi-node horizontal scaling.
6. **No independent security audit**: Controls are verified by automated unit/integration tests and code inspection only — not by third-party penetration testing or formal certification.
7. **Manual assistive-technology review pending**: Playwright + axe-core accessibility, contrast, keyboard, runtime, and responsive checks now run in CI (`npm run a11y`: 0 axe violations and 0 contrast failures across 17 states in the latest local verification). Manual screen-reader testing (NVDA/VoiceOver) and formal WCAG certification have not been performed.
8. **Live PDF HTML re-render**: `GET /api/v1/reports/:id/preview?mode=html` intentionally re-renders HTML from current SQLite data rather than rasterizing the archived PDF; warning banners mark it as non-immutable.

---

## 14. Responsible Use & Vulnerability Reporting

Test only systems you own or hold explicit written authorization to assess. If you discover a security defect in SentinelX itself, please report it privately via the repository maintainer's GitHub profile or issue tracker with minimal reproduction steps and no sensitive target data.
