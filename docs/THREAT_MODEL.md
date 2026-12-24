# SentinelX — Local Application Threat Model

## 1. Purpose and Scope

This threat model documents the security boundaries and residual risks of SentinelX as it is currently implemented: a **personal, local, single-user educational and testing application**.

It is not a threat model for a public service, hosted SaaS product, or multi-user deployment. SentinelX has no built-in authentication, account model, or role-based access control. The server binds to `127.0.0.1` by default. Do not expose the application directly to an untrusted network.

This document is a design-level analysis based on the repository implementation. It is not an independent penetration test, formal risk certification, or proof that every possible attack has been eliminated.

## 2. Security Objectives

1. Keep the application and its runtime data accessible only within the intended local-use boundary.
2. Preserve confidentiality and integrity of local assessments, findings, evidence, and generated reports against ordinary web-originated attacks.
3. Reject malformed, oversized, unexpected, or spoofed input before it reaches sensitive processing.
4. Prevent user-controlled data from becoming executable SQL, browser script, report markup, or filesystem paths.
5. Preserve traceability of assessment changes, evidence integrity, and remediation verification.
6. Represent uncertainty honestly: provisional observations must not be presented as confirmed vulnerabilities or verified remediation.

## 3. Assets

| Asset | Location / representation | Security concern |
| --- | --- | --- |
| Assessment and finding records | SQLite database under `data/` | Unauthorized read, modification, deletion, or corruption |
| Evidence files | `data/vault/` | Disclosure, substitution, malicious content, path traversal, or tampering |
| Generated reports | `data/generated-reports/` | Disclosure, substitution, unsafe preview, or deletion |
| Audit history | SQLite `activity_log` and `status_history` tables | Loss of traceability or misleading remediation history |
| Original lab evidence | `evidence/`, `reports/`, `scripts/` | Accidental modification or misrepresentation of source evidence |
| Application configuration | Environment variables and local filesystem | Unsafe host binding, proxy trust, or storage-path configuration |

Runtime data is excluded from version control. Evidence and generated report files are stored outside the public static directory.

## 4. Trust Boundaries and Data Flows

1. **Browser to local HTTP server:** Browser requests, form values, query parameters, and uploaded files are untrusted. Requests pass through security headers, API rate limiting, same-origin mutation checks, body parsing, route validation, and centralized error handling.
2. **HTTP routes to domain services:** Route inputs remain untrusted until validated. Services enforce prepared SQL statements, controlled state transitions, file validation, output escaping, and report-generation rules.
3. **Domain services to local persistence:** SQLite and filesystem operations form the persistence boundary. Paths are resolved and constrained; uploaded/generated files use server-generated UUID names and restrictive file permissions.
4. **Report and evidence preview to browser:** Stored content is served through constrained routes and sandboxed preview contexts rather than being treated as trusted application markup.

## 5. Adversary Assumptions

The current design considers accidental or malicious web-originated input, including:

- A user submitting malformed API data or unexpected values.
- A browser page on another origin attempting a state-changing request.
- A user attempting SQL injection, stored/reflected XSS, or unsafe report content through application fields.
- An uploader attempting MIME spoofing, oversized uploads, dangerous file formats, duplicate evidence, or path manipulation.
- A request attempting to access files through traversal or symlink manipulation.
- Repeated API requests attempting to exhaust application resources.

The design does **not** assume that the application can protect data from a person or process that already has unrestricted access to the same operating-system account, local database, or filesystem.

## 6. Threats, Controls, and Residual Risk

| Threat | Potential impact | Implemented controls | Residual risk / status |
| --- | --- | --- | --- |
| Untrusted network access to unauthenticated endpoints | Read, alter, upload, or delete workspace data | Loopback binding by default (`127.0.0.1`); explicit warning against public exposure | No authentication or RBAC. Manually changing `HOST` can expose the app; local-only operation remains a required boundary. |
| Cross-site state-changing request (CSRF-style) | Unauthorized mutation through a victim browser | Rejects Fetch Metadata marked `cross-site`; validates `Origin` or fallback `Referer` host on mutations | Non-browser clients with neither header are allowed. This is not a substitute for authenticated-session CSRF tokens in a future identity model. |
| API request flooding | CPU, memory, or storage pressure | In-process per-IP fixed-window limiter (default 300 requests/minute); JSON body cap; upload size cap | Counters reset on restart and are not shared across processes. No endpoint-specific quotas or durable abuse controls. |
| SQL injection | Unauthorized database reads or writes | Parameterized SQLite prepared statements; escaped LIKE wildcards; allowlisted sort keys | Controls reduce injection risk but do not replace ongoing code review and regression testing. |
| Cross-site scripting / unsafe report markup | Script execution or deceptive content in the application or preview | Safe DOM construction using `textContent`; restrictive CSP; HTML/CSS escaping; sandboxed previews | Browser and dependency behavior can change; manual browser and security review remain useful. |
| Malicious or spoofed file upload | Stored active content, parser faults, or unsafe downloads | 5 MB cap; one-file and part-count limits; extension/MIME/magic-byte agreement; dangerous-format rejection; UUID filenames; `0o600`; files outside `public/`; sandboxed serving | No antivirus or malware-scanning engine is integrated. Strict format validation is not a malware verdict. |
| Path traversal or symlink substitution | Read or overwrite files outside intended storage | Strict UUID filename validation, resolved-path boundary checks, symlink refusal, explicit allowlists for preserved assets | A fully compromised local OS account can bypass application-level filesystem boundaries. |
| Evidence or report tampering | Misleading assessment conclusions or false remediation claims | SHA-256 digests, live on-disk verification, duplicate blocking, protected original evidence, retest evidence requirements, locked verified retests | SHA-256 detects changes relative to stored metadata; it is not a digital signature. A local attacker able to alter both files and database records may defeat this trust model. |
| Database or local storage loss | Loss of assessment history and evidence | SQLite transactions, foreign keys, WAL mode, runtime files excluded from Git | No automatic backup, replication, or recovery service is provided. The user is responsible for local backups. |
| Cleartext transport outside loopback | Traffic observation or modification | Server defaults to loopback; TLS is not enabled by the built-in HTTP server | Plain HTTP is not suitable for untrusted networks. TLS termination and HSTS are outside current local scope. |

## 7. Security-Relevant Implementation References

- Request composition and middleware order: `src/app.js`
- Loopback binding and graceful shutdown: `server.js`
- Same-origin mutation guard and local API rate limiter: `src/middleware/requestProtection.js`
- HTTP security headers and CSP: `src/middleware/securityHeaders.js`
- Input validation and CVSS enforcement: `src/middleware/validate.js`
- Multipart upload parsing: `src/middleware/multipart.js`
- Evidence storage and integrity checks: `src/services/fileVault.js`
- SQLite persistence and lifecycle enforcement: `src/services/store.js`
- Report rendering and storage: `src/services/reportHtmlGenerator.js`, `src/services/reportPdfGenerator.js`, and `src/services/reportStorage.js`

## 8. Verification Evidence

The repository includes automated API, persistence, validation, evidence, retesting, reporting, and request-protection tests. The CI workflow runs dependency installation and audit, lint, build, Playwright Chromium installation, automated tests, and browser accessibility/responsive checks.

The latest recorded local verification is documented in the project README and academic overview. Automated checks are evidence of the tested cases only; they do not establish that the application is free from vulnerabilities.

## 9. Explicitly Out of Scope

The following are intentionally not implemented for the current personal local application:

- User accounts, authentication, password recovery, sessions, and RBAC.
- Multi-user tenancy, collaborative workflows, and actor-based audit identity.
- Public internet hosting, TLS termination, HSTS, and production reverse-proxy configuration.
- Distributed rate limiting, endpoint quotas, and multi-instance scaling.
- Antivirus scanning, managed backups, and disaster-recovery services.
- Independent third-party penetration testing or formal security certification.

If the deployment or user model changes, this threat model must be revisited before enabling network access. The current application must not be treated as a public or multi-user service.

## 10. Responsible Use

Use SentinelX only for educational testing and assessments of systems you own or are explicitly authorized in writing to test. The presence of an assessment form or URL field does not grant permission to test a target.
