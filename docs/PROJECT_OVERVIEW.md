# SentinelX — Academic Project Overview

**Prepared for:** UK Postgraduate (MSc Cyber Security) Application Portfolio  
**Repository:** <https://github.com/aditya77288-web/web-application-security-lab>  
**Runtime Stack:** Node.js `>=22.13.0`, Express 4, Vanilla ES Modules, `node:sqlite`, `pdfkit`

---

## 1. Project Introduction

SentinelX is a local web application security assessment, evidence management, vulnerability retesting, and reporting platform built as an iterative engineering upgrade to an initial OWASP Juice Shop laboratory assessment. Rather than remaining a static folder of screenshots and a word-processed document, the project transforms manual assessment outputs into a structured, persistent, and security-hardened software system designed around defensive engineering principles.

## 2. Motivation

During introductory web security testing, practitioners frequently encounter a gap between discovering an anomaly and managing the full remediation lifecycle accurately. Screenshots are often scattered across local directories without integrity hashes, findings are prematurely marked fixed without reproducible verification evidence, provisional observations are overstated as confirmed exploits, and final reports are manually assembled in ways that introduce formatting drift or omitted limitations.

SentinelX was developed to practise solving those workflow and engineering problems directly: enforcing honest evidentiary standards in data modeling, implementing defensive coding controls inside the assessment tool itself, and producing reproducible, print-ready technical reports from a single source of truth.

## 3. Research & Problem Context

Contemporary application security practice relies on structured taxonomies (such as OWASP Top 10 and CWE), standardized severity scoring (FIRST CVSS v3.1), chain-of-custody integrity verification (cryptographic hashing), and controlled remediation tracking. At the same time, security tooling itself represents an attractive attack surface if poorly constructed — susceptible to stored XSS via untrusted finding descriptions, path traversal via evidence downloads, MIME spoofing during uploads, or SQL injection inside management APIs.

The project explores two interconnected engineering questions within a self-contained postgraduate portfolio scope:
1. How can a lightweight, minimal-dependency web application model the complete assessment-to-retest-to-report lifecycle while preserving strict evidentiary honesty (distinguishing confirmed vulnerabilities from provisional observations and isolated demonstrations)?
2. Which defense-in-depth controls are necessary to harden an internal evidence-handling and reporting tool against common web application risks (injection, XSS, spoofing, path traversal, and accidental data loss)?

*(Note: This is an applied software engineering and security lab project, not a peer-reviewed academic study or formal empirical evaluation.)*

## 4. Objectives

1. **Preserve original lab artifacts verbatim**: Retain all five original OWASP Juice Shop / demonstration screenshots, the original DOCX report, and the recovered Python parameterized SQL script without alteration.
2. **Model structured assessment workflows**: Support authorized assessments, OWASP Top 10 (2021) / CWE-classified findings, server-authoritative FIRST CVSS v3.1 base scoring, and audit activity logging backed by SQLite.
3. **Establish tamper-evident evidence handling**: Store uploaded artifacts outside web-accessible directories using UUID filenames, strict format/magic-byte verification, SHA-256 digests, duplicate blocking, and live integrity verification.
4. **Enforce controlled remediation verification**: Prevent findings from being marked `Verified Fixed` without a linked `Successfully Remediated` retest, distinct after-test evidence, and documented verification details, and lock closed retests against retroactive tampering.
5. **Generate accurate, escaped technical reports**: Render versioned A4 PDF and print-friendly HTML reports strictly from persisted database records, explicitly labeling missing fields (`Not recorded`) and unverified observations (`Provisional`, `Not Demonstrated`).
6. **Maintain minimal dependencies and reproducible verification**: Rely on standard Node.js capabilities (`node:sqlite`, `node:test`, `node --check`) with only two runtime dependencies (`express` and `pdfkit`), validated automatically via CI.

## 5. System Architecture

SentinelX adopts a four-layer local architecture (detailed in [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) and [`docs/architecture-diagram.svg`](architecture-diagram.svg)):

- **Presentation Layer (`public/`)**: Framework-free HTML, CSS custom properties (Fluid Glass dark/light themes), and vanilla ES modules communicating with JSON and multipart REST APIs.
- **HTTP & Middleware Layer (`server.js`, `src/app.js`, `src/middleware/`)**: Express 4 server defaulting to loopback (`127.0.0.1`, explicit `HOST` override), enforcing strict `'self'` CSP (`frame-ancestors 'self'`, zero Google Fonts domains), `X-Frame-Options: SAMEORIGIN`, JSON body size caps (`64kb`), streaming multipart parsing, input validation, and safe error serialization.
- **Domain Service Layer (`src/services/`)**: Modular services encapsulating SQLite persistence, CVSS v3.1 math, file vault validation, report data snapshotting, HTML/PDF rendering, and the safe JavaScript regex/array SQL injection simulation (separate from the real `sqlite3 :memory:` Python script `scripts/secure_sql_demo.py`).
- **Persistence Layer (`data/` + preserved lab folders)**: Runtime SQLite database in WAL mode with foreign keys enabled, isolated `0o600` UUID evidence vault, isolated `0o600` UUID generated reports directory, and read-only preserved original assets.

## 6. Key Design Decisions

- **Vanilla ES Modules over frontend frameworks**: Eliminated complex build pipelines and reduced third-party supply-chain surface while demonstrating mastery of browser APIs, safe DOM construction, accessible native `<dialog>` modals, and CSS layout architecture.
- **Built-in `node:sqlite` (`DatabaseSync`) over external database servers**: Enabled zero-configuration local persistence with full relational integrity, WAL concurrency, and parameterized prepared statements (accepting Node 22's experimental warning trade-off, documented explicitly).
- **Custom streaming multipart parser over third-party upload libraries**: Kept the upload attack surface auditable and tightly bounded (25-part cap, single-file enforcement, strict boundary validation, prototype-pollution key rejection).
- **Single canonical report snapshot (`reportDataBuilder.js`)**: Ensured HTML previews, saved HTML exports, and generated PDF reports compute identical severity counts, evidence links, and accuracy callouts from the same database query path.
- **Single-user local boundary**: Deliberately avoided implementing improvised custom authentication or storing mock passwords; instead, the application clearly documents that it is restricted to local single-user use and must not be deployed publicly without dedicated identity and transport controls.

## 7. Security Engineering Principles Applied

- **Least privilege & isolation**: Runtime data, uploads, and generated reports reside outside `public/` with restrictive `0o600` file permissions and `dotfiles: 'ignore'` static serving.
- **Fail-closed validation**: Requests, file types, URL schemes, dates, enums, and state transitions are rejected unless they strictly satisfy server-side allowlists.
- **Defense in depth**: Evidence files pass extension, MIME, magic-byte, dangerous-pattern, and size checks before storage, and are still served with `nosniff`, `sandbox` CSP, and `Content-Disposition: attachment` on download.
- **Separation of code and data**: Applied uniformly to SQLite prepared statements, safe DOM rendering (`textContent`), HTML/CSS report escaping, and the SQL injection prevention lab.
- **Auditability & non-repudiation (local)**: SHA-256 checksums, immutable `status_history` rows, and locked `Verified Fixed` retests preserve the provenance of remediation claims.
- **Honest risk representation**: Systems should never fabricate findings, CVSS scores, or remediation outcomes to appear more complete.

## 8. Implementation Details

SentinelX was delivered across five incremental engineering phases:

- **Phase 1 — Hardening & Foundation**: Modularized Express backend, added security headers/CSP, JSON error handling, input validation, preserved original artifacts, recovered `scripts/secure_sql_demo.py`, and implemented the Fluid Glass dark/light UI.
- **Phase 2 — Persistence & Vulnerability Intelligence**: Implemented SQLite schema and idempotent seeding, Assessment and Finding CRUD, OWASP Top 10 (2021) / CWE references, server-authoritative FIRST CVSS v3.1 calculator, and live executive dashboard metrics.
- **Phase 3 — Evidence Vault & Retesting Center**: Implemented streaming multipart uploads, magic-byte verification, SHA-256 deduplication and live verification, UUID storage, retest comparison records, controlled status transitions, and `Verified Fixed` immutability locks.
- **Phase 4 — Security Validation**: Audited API routes, multipart parsing, symlink handling, lock invariants, and error disclosure paths; expanded automated regression tests (`tests/security.test.js`) and fixed identified edge cases.
- **Phase 5 — Professional Security Reporting**: Added `generated_reports` persistence, `reportDataBuilder.js`, XSS-escaped print-friendly HTML generation, pure Node.js `pdfkit` A4 PDF generation (with PNG chunk/zlib pre-validation), sandboxed preview UI, and versioned download/verify endpoints.

## 9. Testing Methodology

Verification combines automated integration/security testing with static checks and live HTTP smoke testing:

- **Automated test runner (`node --test tests/*.test.js`)**: The latest verified local run passed `75` tests with `0` failures across `20` suites, covering API contracts, SQLite persistence and CRUD, CVSS v3.1 calculations, evidence uploads and integrity, retest lifecycle enforcement, report generation and escaping, request-origin protections, rate limiting, and regression cases for malformed multipart streams, symlinks, prototype-pollution keys, and corrupt PNG handling.
- **Syntax & build verification**: `npm run lint` runs syntax checks across `server.js`, `src/`, `public/js/`, and `tests/`; `npm run build` verifies required application, script, and original report files.
- **Supply-chain audit**: The latest verified `npm audit --audit-level=high` run reported zero vulnerabilities; `npm ci` verifies lockfile-based installation.
- **GitHub Actions CI (`.github/workflows/ci.yml`)**: Runs dependency installation and audit, lint, build, Playwright Chromium installation, automated tests, and browser accessibility/responsive checks on Node.js `22.x` for pushes and pull requests to `main`.
- **Browser verification**: The Playwright + axe-core check covers 17 application states; the latest verified local run reported zero axe violations, zero contrast failures, zero console errors, zero failed requests, zero external requests, and zero horizontal-overflow issues.
- **Static DOM sink check**: Automated checks confirm zero `innerHTML`/`outerHTML`/`document.write`/`eval` usage in frontend views.

## 10. Results Supported by Project Evidence

- **Original lab records accurately preserved and hashed** inside `data/sentinelx.db`:
  - `ASM-JUICE-001` (*OWASP Juice Shop Local Security Assessment*, `In Progress`, `isOriginalSeed = true`).
  - `F-01` (*Database Error Detail Disclosure / Potential SQL Injection*): `Medium`, **Provisional**, `Open`, unscored (no CVSS vector fabricated). Screenshot evidence shows an HTTP 500 exposing SQLite error text; does not conclusively demonstrate exploitable SQL injection.
  - `T-02` (*Basic Cross-Site Scripting (XSS) Checks*): `Informational`, **Not Demonstrated**, `Open`, unscored (two basic payloads did not trigger alerts; does not prove target-wide XSS absence).
  - `EV-ORIG-01` through `EV-ORIG-05`: Verified identical SHA-256 digests between root historical copies and `evidence/*.png.png`, plus matching `.docx` digest between root and `reports/`.
- **Automated verification (executed locally after Accessibility & Final Hardening)**: `75` tests across `20` suites passing (`0` failed), `0` vulnerabilities in the latest `npm audit --audit-level=high` run, `0` `axe-core` violations across 17 scanned states, `0` measured contrast failures, `0` console errors, `0` failed requests, `0` external requests, and `0` horizontal-overflow issues in the latest verified browser run.
- **Security defect discovered and fixed during Phase 5 testing**: Passing a corrupt PNG with an invalid zlib checksum caused `pdfkit@0.21.0` to hang inside `doc.image()`. Adding structural PNG chunk + `zlib.inflateSync` pre-validation resolved the hang permanently and is covered by a regression test.

## 11. Limitations

- **Single-user local workspace**: No authentication or RBAC; the app binds to `127.0.0.1` by default and includes same-origin/Fetch Metadata request checks plus an in-process per-IP API rate limiter. The built-in server uses plain HTTP; TLS/HSTS are intentionally outside the local-only application boundary.
- **Narrow original target scope**: Historical OWASP Juice Shop testing covered a single search endpoint and two basic XSS checks — it is not a full web application penetration test.
- **Experimental SQLite binding**: Built-in `node:sqlite` emits an experimental runtime warning in Node.js 22.x.
- **PDF image support**: Inline PDF embedding supports verified PNG and JPEG images up to 2 MB; WebP evidence is listed by metadata and SHA-256 hash.
- **Manual assistive-technology review pending**: Playwright + axe-core accessibility, contrast, keyboard, runtime, and responsive checks run in CI across 17 UI states. Manual screen-reader verification (NVDA/VoiceOver) and formal WCAG certification have not been performed.
- **No dynamic DOCX generation**: Only the preserved original `.docx` report is downloadable in Word format.

## 12. Demonstration & Reproducibility

A repeatable clean-install procedure, local startup check, 8–10 minute walkthrough, portfolio evidence checklist, runtime-data reset procedure, and accurate claims/limitations are documented in [`docs/DEMO_GUIDE.md`](DEMO_GUIDE.md).

## 13. Future Research & Engineering Directions

The current project scope is intentionally personal, local, and single-user. The following are optional research extensions, not prerequisites for completing or presenting the current application:
1. **External scanner ingestion**: Import normalized SARIF / OWASP ZAP / Burp Suite findings with provenance tagging while preserving provisional-versus-confirmed workflows.
2. **Manual accessibility review**: Conduct NVDA/VoiceOver testing and document any findings alongside the existing automated CI checks.
3. **Report authenticity**: Explore detached digital signatures (for example, Ed25519) to complement existing SHA-256 integrity verification.
4. **Expanded deployment model (only if scope changes)**: Reassess identity, authorization, TLS termination, persistent storage, and shared abuse controls before considering any network-facing or multi-user deployment.

## 13. Conclusion

SentinelX demonstrates how foundational cybersecurity principles — parameterized queries, strict input and file validation, cryptographic integrity checking, safe output escaping, controlled verification lifecycles, and honest technical reporting — translate directly into maintainable full-stack engineering. By preserving original lab evidence honestly and explicitly documenting both its security controls and its current single-user boundaries, the project provides a transparent, technically grounded artefact for postgraduate cybersecurity study.
