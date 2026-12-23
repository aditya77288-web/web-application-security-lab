# SentinelX — Verified Portfolio Screenshot Gallery

This gallery documents **15 genuine, high-resolution screenshots** of **SentinelX — Web Application Security Assessment & Hardening Lab**, curated for UK MSc Cyber Security portfolio review.

- **Capture Method:** Real headless Chromium (`playwright-core`) against the live local Express + SQLite application bound to loopback (`http://127.0.0.1:<port>/`) following **Accessibility & Final Hardening**, using an isolated temporary SQLite database, vault, and reports directory so workspace `data/` remains clean. Fourteen UI screenshots (`01`–`10`, `12`–`15`) were freshly recaptured and visually inspected; `11-security-architecture.png` remains unchanged.
- **Data Integrity:** Seeded baseline database (`ASM-JUICE-001`, `F-01`, `T-02`, `EV-ORIG-01..05`, `0` retests, `0` generated reports, `1` seeded activity log entry) for shots `01`–`07` and `09`–`15`. Shot `08` generates one ephemeral archived PDF (`RPT-731E9C84 · v1.0`) in the isolated temp database specifically to demonstrate the authentic live HTML re-render warning banners and SHA-256 integrity verification state. No mock findings, fabricated CVSS assignments, or AI-generated images are used.
- **Typography, Accessibility & Runtime Hygiene:** Self-hosted Apache-2.0 `JetBrains Mono` (`400`/`500`) verified loaded with system sans-serif fallback stack, `0` `axe-core` violations and `0` contrast failures (`< 4.5:1`) across 17 scanned states (`scripts/a11y-check.mjs`), `0` external network requests, `0` console errors, `0` failed network requests, `0` horizontal overflow (`1440px`, `768px`, `390px`), `0` broken visible images, reduced motion enabled, and zero toasts or loading states. Manual screen-reader testing (NVDA/VoiceOver) remains pending.
- **Original Evidence Preservation:** All historical OWASP Juice Shop lab screenshots remain untouched inside [`evidence/`](../../evidence/) and all original/portfolio report documents remain untouched inside [`reports/`](../../reports/).

For the technical capture inventory and viewport metadata table, see [`README.md`](README.md).

---

## 1. Application Overview

### 01 — Executive Security Dashboard
![01 — Executive Security Dashboard](screenshots/01-dashboard.png)

- **File:** `screenshots/01-dashboard.png` (`1440×1843`, full page, Dark theme)
- **Technical Description:** Main overview (`#overview`) rendering live SQLite KPI metrics, SVG severity distribution ring, remediation lifecycle bars, recent findings, assessment overview card, and workspace activity log at the clean seeded baseline.
- **Cybersecurity Capability Demonstrated:** Centralized vulnerability posture reporting backed by real persistent metrics without hardcoded counts or inflated risk indicators.

### 11 — System & Security Architecture
![11 — System & Security Architecture](screenshots/11-security-architecture.png)

- **File:** `screenshots/11-security-architecture.png` (`1280×790`, Dark canvas)
- **Technical Description:** Four-layer SentinelX runtime architecture spanning the zero-build static client (`public/`), Express 4 security middleware and REST routers, domain/security services, and isolated persistence (`data/sentinelx.db`, `data/vault/`, `data/generated-reports/`).
- **Note:** SentinelX does not include a separate in-app Architecture view; this PNG is rendered directly in Chromium from the repository's authentic vector diagram [`docs/architecture-diagram.svg`](../architecture-diagram.svg).
- **Cybersecurity Capability Demonstrated:** Defense-in-depth system design with explicit trust boundaries, isolated storage outside `public/`, and honest disclosure of the local single-user architecture.

### 12 — Dark Theme (Fluid Glass)
![12 — Dark Theme (Fluid Glass)](screenshots/12-dark-theme.png)

- **File:** `screenshots/12-dark-theme.png` (`1440×900`, above-the-fold viewport, Dark theme)
- **Technical Description:** Above-the-fold dashboard capture in SentinelX's primary deep-navy/violet/cyan Fluid Glass dark theme, aligned frame-for-frame with the light theme capture below.
- **Cybersecurity Capability Demonstrated:** Accessible high-contrast dark-mode analyst workspace built strictly with CSS custom properties, strict CSP, and zero `innerHTML` DOM construction.

### 13 — Light Theme (Fluid Glass)
![13 — Light Theme (Fluid Glass)](screenshots/13-light-theme.png)

- **File:** `screenshots/13-light-theme.png` (`1440×900`, above-the-fold viewport, Light theme)
- **Technical Description:** Identical viewport framing toggled to Light theme with settled transitions, showing translucent frosted surfaces, updated `>= 4.5:1` contrast (including donut legend labels raised from `1.31:1` to `8.04:1`), and consistent KPI/chart geometry.
- **Cybersecurity Capability Demonstrated:** Persisted theme preference handling and accessible presentation design suitable for prolonged technical review sessions.

---

## 2. Security Assessment

### 02 — Assessment Overview & Scope Record
![02 — Assessment Overview & Scope Record](screenshots/02-assessment-overview.png)

- **File:** `screenshots/02-assessment-overview.png` (`1440×900`, Dark theme)
- **Technical Description:** Assessment Management list view displaying the search/status/sort toolbar, `+ New Assessment` action, and the protected seeded `ASM-JUICE-001` record (`OWASP Juice Shop Local Security Assessment`, `http://localhost:3000`, `In Progress`, `2` findings, `View`/`Edit`/`Delete` controls).
- **Cybersecurity Capability Demonstrated:** Authorized engagement governance requiring explicit written authorization confirmation and clear scoping boundaries before recording findings.

### 03 — Findings Dashboard
![03 — Findings Dashboard](screenshots/03-findings-dashboard.png)

- **File:** `screenshots/03-findings-dashboard.png` (`1440×900`, Dark theme)
- **Technical Description:** Findings workspace listing the two preserved historical records — `F-01` (*Database Error Detail Disclosure / Potential SQL Injection*, `Medium`, **Provisional**, unscored) and `T-02` (*Basic Cross-Site Scripting (XSS) Checks*, `Informational`, **Not Demonstrated**, unscored) — with single-row search and filter controls.
- **Cybersecurity Capability Demonstrated:** Evidentiary discipline that distinguishes provisional anomalies and negative test results from confirmed exploitable vulnerabilities.

### 04 — Finding Details & Classification Modal
![04 — Finding Details & Classification Modal](screenshots/04-finding-details.png)

- **File:** `screenshots/04-finding-details.png` (`1440×900`, Dark theme)
- **Technical Description:** Expanded detail modal for `F-01` (`Medium · Provisional`) scrolled to Remediation Recommendation, Verification Notes (confirming no CVSS vector was assigned), and all four linked Evidence Vault items (`EV-ORIG-01..04`) with SHA-256 digests and direct Inspect/SQL Lab/Edit actions.
- **Cybersecurity Capability Demonstrated:** Structured vulnerability taxonomy (OWASP/CWE), traceability from finding to raw evidence, and refusal to fabricate unverified CVSS scores.

---

## 3. Evidence and Retesting

### 05 — Evidence Vault (Integrity-Tracked Storage)
![05 — Evidence Vault (Integrity-Tracked Storage)](screenshots/05-evidence-vault.png)

- **File:** `screenshots/05-evidence-vault.png` (`1440×1400`, full page, Dark theme)
- **Technical Description:** Evidence Vault grid displaying all five immutable original lab screenshots (`EV-ORIG-01..05`) with MIME tags, SHA-256 digests, finding/assessment linkage, and Inspect/Download/Verify actions.
- **Cybersecurity Capability Demonstrated:** Tamper-evident evidence chain-of-custody using SHA-256 hashing, magic-byte/MIME validation, UUIDv4 `0o600` isolation outside `public/`, and symlink refusal.

### 06 — Vulnerability Retesting Center
![06 — Vulnerability Retesting Center](screenshots/06-retesting-center.png)

- **File:** `screenshots/06-retesting-center.png` (`1440×1094`, full page, Dark theme)
- **Technical Description:** Retesting Center presenting outcome summary cards (`0` across all states at baseline), workflow progression (`Open → In Remediation → Retest Pending → Verified Fixed`), filter toolbar, and honest empty-state notice confirming the original OWASP Juice Shop lab was not patched or retested.
- **Cybersecurity Capability Demonstrated:** Gated remediation verification requiring distinct after-test evidence and locked closing retest records before a finding can become `Verified Fixed`.

---

## 4. Reporting

### 07 — Reports Dashboard
![07 — Reports Dashboard](screenshots/07-reports-dashboard.png)

- **File:** `screenshots/07-reports-dashboard.png` (`1440×1041`, full page, Dark theme)
- **Technical Description:** Dedicated Reports view showing generated report counters, search/assessment/format/sort filter bar, clean empty baseline state, `+ Generate Report` trigger, and the protected immutable original `.docx` archive card.
- **Cybersecurity Capability Demonstrated:** Versioned, auditable security deliverable management with SHA-256 integrity tracking and separation between newly generated snapshots and historical baseline reports.

### 08 — Archived PDF Preview (Live HTML Re-Render & Integrity Check)
![08 — Archived PDF Preview (Live HTML Re-Render & Integrity Check)](screenshots/08-report-preview.png)

- **File:** `screenshots/08-report-preview.png` (`1440×900`, Dark shell / print report frame)
- **Technical Description:** Preview modal for an archived PDF (`RPT-731E9C84 · ASM-JUICE-001 · v1.0`, `1.33 MB`) displaying the SHA-256 digest (`d23c7d4cc8a2d9182e5bb2f1b444e1655b6beaf832037d6cf096cc13d52ea155`), green **Verified** on-disk integrity banner returned by `Verify Integrity`, the outer modal amber warning (**Live Re-Render — Not an Immutable Historical Snapshot**), and the inner amber warning banner inside the script-disabled `<iframe sandbox="">` (`?mode=html`, timestamped `2026-12-23 10:25:22 UTC`).
- **Cybersecurity Capability Demonstrated:** Honest distinction between immutable SHA-256-verified archived PDFs and live HTML re-renders from current SQLite data, paired with strict Content Security Policy (`HTML_PREVIEW_CSP`), `X-Frame-Options: SAMEORIGIN`, HTML/CSS escaping, and iframe sandboxing.

---

## 5. Security Testing

### 09 — FIRST CVSS v3.1 Base Score Calculator
![09 — FIRST CVSS v3.1 Base Score Calculator](screenshots/09-cvss-calculator.png)

- **File:** `screenshots/09-cvss-calculator.png` (`1440×1391`, full page, Dark theme)
- **Technical Description:** Interactive server-authoritative FIRST CVSS v3.1 Base Score Calculator showing vector parsing, base metric groups, Roundup calculation sub-scores (Impact, Exploitability, Scope multiplier, metric weights), reference presets, and explicit manual review warning.
- **Note:** Displays the default unscored **`0.0 Informational` baseline** (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N`). Neither `F-01`, `T-02`, nor any assessment finding has an assigned CVSS score.
- **Cybersecurity Capability Demonstrated:** Standardized quantitative vulnerability severity modeling with authoritative server-side calculation and guidance against speculative scoring.

### 10 — SQL Injection Prevention Lab
![10 — SQL Injection Prevention Lab](screenshots/10-sql-injection-comparison.png)

- **File:** `screenshots/10-sql-injection-comparison.png` (`1440×1921`, full page, Dark theme)
- **Technical Description:** Side-by-side comparison studio contrasting string-concatenated SQL against parameterized prepared statements (`?` placeholders). Shows the interactive test lookup (`' OR '1'='1' --`, returning `["alice","bob","charlie"]` in the simulated unsafe query vs `[]` parameterized) above the full baseline script output (`"alice"` normal query and `"' OR '1'='1' --"` logic-manipulation demonstration) plus the read-only link to `scripts/secure_sql_demo.py`.
- **Note:** The web SQL Lab (`POST /api/sql-demo`, `src/services/sqlDemoService.js`) is a **safe JavaScript regex/array simulation** over `alice`, `bob`, and `charlie` — it executes **no** SQL, SQLite, or shell commands, and is **not** connected to OWASP Juice Shop or `data/sentinelx.db`. Real in-memory SQLite execution (`sqlite3 :memory:`) occurs only when running the preserved standalone Python script `scripts/secure_sql_demo.py`.
- **Cybersecurity Capability Demonstrated:** Practical understanding of SQL injection root causes and defensive remediation via parameterized queries.

---

## 6. Responsive Interface

### 14 — Tablet Responsive Layout
![14 — Tablet Responsive Layout](screenshots/14-tablet-responsive.png)

- **File:** `screenshots/14-tablet-responsive.png` (`768×1024`, viewport capture, Dark theme)
- **Technical Description:** Tablet breakpoint adapting the KPI grid, centered severity ring, stacked actions, and pinned bottom navigation dock cleanly within `768px` width with zero horizontal overflow.
- **Cybersecurity Capability Demonstrated:** Clean responsive engineering enabling comfortable triage and review across tablet form factors without losing navigation access.

### 15 — Mobile Responsive Layout
![15 — Mobile Responsive Layout](screenshots/15-mobile-responsive.png)

- **File:** `screenshots/15-mobile-responsive.png` (`390×844`, viewport capture, Dark theme)
- **Technical Description:** Mobile breakpoint stacking dashboard controls and metrics cleanly with all 8 bottom dock navigation buttons (`Dash`, `Scope`, `Finds`, `Vault`, `Retest`, `Rpts`, `Tools`, `Arch`) fitting without clipping or horizontal scrolling.
- **Cybersecurity Capability Demonstrated:** Mobile-ready usability and careful layout engineering across small viewports while maintaining readable typography and touch targets.
