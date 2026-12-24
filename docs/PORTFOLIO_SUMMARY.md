# SentinelX — Technical Portfolio Summary

- **Project Title:** SentinelX — Web Application Security Assessment & Hardening Lab
- **Repository:** <https://github.com/aditya77288-web/web-application-security-lab>
- **Short Description:** A local, security-hardened full-stack web application security assessment workspace supporting OWASP Top 10 / CWE finding management, server-authoritative FIRST CVSS v3.1 scoring, a SHA-256 verified Evidence Vault, gated vulnerability retesting, parameterized SQL injection education, and versioned PDF/HTML security report generation.
- **Problem Addressed:** Replaces fragmented assessment folders (unhashed screenshots, editable spreadsheets, and manually copied reports) with a single persistent workflow that enforces evidentiary accuracy, prevents unverified "fixed" claims, and hardens the assessment tool itself against common web vulnerabilities.
- **Technologies Used:** Node.js `>=22.13.0` (ES Modules, `node:sqlite`, `node:test`, `node:crypto`, `node:zlib`), Express `^4.21.2`, `pdfkit ^0.21.0`, vanilla HTML/CSS/JavaScript (Fluid Glass dark/light UI), Python 3 (preserved SQL demo script), GitHub Actions CI.

---

## Main Cybersecurity Concepts Demonstrated

- Secure coding & OWASP Top 10 (2021) / CWE mapping
- Server-authoritative FIRST CVSS v3.1 base score calculation
- Parameterized SQL queries & SQL injection prevention
- Context-aware XSS prevention (safe DOM APIs, HTML/CSS escaping, strict CSP, sandboxed iframes)
- Secure file handling (magic-byte/MIME/extension anti-spoofing, streaming multipart hardening, UUID isolation, `0o600` permissions, symlink rejection)
- Evidence chain-of-custody integrity (SHA-256 hashing, deduplication, live on-disk verification)
- Controlled vulnerability remediation & retest lifecycle governance
- Professional, evidence-backed security reporting (honest labeling of `Provisional` / `Not Demonstrated` findings)

---

## Three Strongest Technical Contributions

1. **Isolated, Anti-Spoofed Evidence Vault (`src/middleware/multipart.js`, `src/services/fileVault.js`)**  
   Implemented a zero-dependency streaming multipart parser (25-part cap, single-file enforcement, boundary validation, prototype-pollution key rejection) paired with magic-byte/MIME/extension agreement checks, dangerous-content blocking, SHA-256 duplicate prevention, UUIDv4 storage outside `public/` (`0o600`, `flag: 'wx'`), `fs.lstat()` symlink refusal, and live on-disk integrity verification.

2. **Canonical Evidence-Backed Report Engine (`src/services/report*.js`)**  
   Built a single SQLite snapshot builder feeding both a strict HTML/CSS-escaped print-friendly HTML renderer (zero scripts/CDNs, CSS `@page` pagination) and a pure Node.js `pdfkit` A4 PDF generator (cover page, severity chart, auto-paginating tables, embedded PNG/JPEG evidence, headers, and `Page X of Y` footers). Pre-validates PNG chunks and zlib streams to prevent corrupt images from hanging PDF rendering.

3. **Evidentiary Integrity & Locked Retesting Workflow (`src/services/store.js`, `src/services/cvss.js`)**  
   Designed a controlled lifecycle state machine backed by SQLite transactions and immutable `status_history`. Findings cannot be marked `Verified Fixed` without a linked `Successfully Remediated` retest containing distinct after-test evidence and verification details, and closing retests are locked against retroactive tampering (`409 LOCKED_VERIFIED_RETEST`). CVSS v3.1 vectors are recalculated authoritatively on the server.

---

## Security Engineering Decisions

- **Minimal runtime dependencies (`express`, `pdfkit`)**: Reduced supply-chain attack surface and relied on built-in Node.js modules for SQLite, cryptography, zlib validation, HTTP tests, and syntax linting.
- **Zero `innerHTML` in the client UI**: Every view renders strictly through `createElement` and `textContent`, reinforced by a restrictive CSP and `<iframe sandbox="" src="...">` previews backed by a dedicated preview-route `HTML_PREVIEW_CSP` header.
- **Fail-closed validation & safe error handling**: Every endpoint validates types, bounds, enums, URL schemes, and calendar dates; malformed JSON and unexpected errors return safe `{ error, code }` JSON without leaking stack traces or filesystem paths.
- **Honest security boundaries**: SentinelX deliberately remains a personal, local, single-user educational/testing application. It binds to loopback by default and uses request-origin checks and an in-process per-IP rate limiter; authentication, RBAC, and network-facing deployment are outside the current scope.

---

## Testing Evidence

- **Automated test suite (`npm test`)**: **75 tests across 20 suites — 75 passed, 0 failed** (covers API validation, SQLite CRUD, CVSS v3.1 math, restart persistence, multipart/upload spoofing, symlink refusal, retest locks, HTML/CSS escaping, PDF generation, corrupt-PNG non-hanging regression, SHA-256 tamper detection, and safe deletion).
- **Syntax & build checks**: `npm run lint` completed successfully; `npm run build` verified the required application files.
- **Dependency audit**: `npm audit` reported **0 vulnerabilities**; `npm ci` verified reproducible lockfile installation.
- **CI Pipeline**: `.github/workflows/ci.yml` executes `npm ci`, `npm audit --audit-level=high`, lint, build, Playwright Chromium installation, automated tests, and browser accessibility/responsive checks on Node.js `22.x`.

---

## Known Limitations

- Personal, single-user local architecture (no built-in authentication or RBAC). The app binds to loopback by default and includes in-process request protection; its built-in HTTP server does not provide TLS.
- Not independently penetration-tested or externally certified.
- Original OWASP Juice Shop lab scope covered one search endpoint and two basic XSS checks.
- 15 verified Playwright Chromium screenshots are available in `docs/portfolio-assets/SCREENSHOT_GALLERY.md`; automated Playwright + axe-core accessibility/responsive checks run in CI across 17 states. Manual screen-reader verification and formal WCAG certification remain outstanding.
- Uses Node.js built-in `node:sqlite`, which emits an experimental runtime warning in Node 22.x.

---

## Concise CV / LinkedIn Project Section

> **SentinelX — Web Application Security Assessment & Hardening Lab** | *Node.js, Express, SQLite, JavaScript, Python, PDFKit*  
> Built a local, security-hardened web security assessment platform managing authorized assessments, OWASP Top 10 / CWE findings, server-authoritative FIRST CVSS v3.1 scoring, and evidence-backed PDF/HTML report generation. Engineered a SHA-256 verified Evidence Vault (streaming multipart parser, magic-byte/MIME validation, UUID `0o600` storage outside `public/`, symlink refusal), enforced controlled retest-to-`Verified Fixed` lifecycle locks, and applied strict CSP, sandboxed iframe previews, parameterized SQL, and zero-`innerHTML` DOM rendering. Validated with 56 automated integration/security tests, GitHub Actions CI, and zero `npm audit` vulnerabilities. *(Local single-user lab project; no built-in auth/RBAC.)*  
> **GitHub:** <https://github.com/aditya77288-web/web-application-security-lab>
