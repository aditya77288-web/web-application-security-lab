# SentinelX — Real Chromium Browser QA Report

**Test Date:** 2026-12-22 (UTC)  
**Target URL:** `http://127.0.0.1:3000/`  
**Browser Tooling:** Real Chromium via `playwright-cli` v0.1.22 (headless Chromium)  
**Database Baseline:** `data/sentinelx.db` (`ASM-JUICE-001`, `F-01`, `T-02`, `EV-ORIG-01..05`, `0` retests, `0` saved reports)

> **Archival Note (Screenshot Refresh):** This report preserves the exact outcomes and test matrix of the initial **2026-12-22 Chromium QA pass**, which captured `11` screenshots (`01-dashboard-dark.png` through `11-mobile-dashboard-dark.png`). Those older screenshot filenames have since been **superseded and replaced** by the curated **15-screenshot portfolio gallery** in [`docs/portfolio-assets/SCREENSHOT_GALLERY.md`](portfolio-assets/SCREENSHOT_GALLERY.md) (inventory: [`docs/portfolio-assets/README.md`](portfolio-assets/README.md)). Manual screen-reader testing (NVDA/VoiceOver) and CI-integrated visual regression checks remain pending.

---

## 1. Executive Summary

SentinelX was exercised end-to-end in a real Chromium browser across all primary views (**Dashboard**, **Assessments**, **Findings**, **Evidence Vault**, **Retesting Center**, **Reports**, **Report Preview**, **Tools — CVSS 3.1 & SQL Lab**, and **Archive — Evidence Gallery & Test Matrix**), interactive modals, form validation, search/filtering, SHA-256 integrity verification, PDF generation/preview/deletion, light/dark themes, keyboard accessibility, and responsive desktop (`1440×900`), tablet (`768×1024`), and mobile (`390×844`) viewports.

- **Browser QA Run 1 (Full Suite):** `28/30` assertions passed (`2` test-script selector/count mismatches confirmed as passing in Run 2).
- **Browser QA Run 2 (Targeted Post-Fix Re-Verification):** `4/4` assertions passed (Assessment modal validation scoped to `#modal-body .form-feedback`, cover-page metadata contrast fix, clean CVSS screenshot, paired SQL Lab comparisons `6` total = `3` unsafe + `3` safe).
- **Final Console & Network Health:** `0` console errors, `0` console warnings, `0` uncaught page errors, `0` failed network requests (`HTTP >= 400`).
- **Visual Screenshots Captured & Inspected (Initial QA Pass):** `11/11` genuine PNG screenshots captured during that QA run *(later superseded by the 15-screenshot gallery — see Archival Note above)*.

---

## 2. Executed Browser QA Matrix

| # | Area | Check | Result | Actual Observed Outcome |
| - | ---- | ----- | ------ | ----------------------- |
| 1 | Dashboard | Hidden `#global-error` banner stays hidden | PASS | `display: none` (`visible=false`) |
| 2 | Dashboard | Single `banner` ARIA landmark (no nesting) | PASS | `bannerCount=1`, `nestedBanner=false` |
| 3 | Dashboard | Singular/plural hero metadata grammar | PASS | `1 assessment · 2 open findings · 5 vault evidence · 0 retests` |
| 4 | Dashboard | Desktop (`1440×900`) no horizontal overflow | PASS | `scrollWidth <= innerWidth` |
| 5 | Dashboard | Active nav tab exposes `aria-current="page"` | PASS | `aria-current="page"` on Dashboard |
| 6 | Dashboard | Recent Activity button aligned on heading row | PASS | `aligned=true` |
| 7 | Assessments | Nav tab exposes `aria-current="page"` | PASS | `aria-current="page"` on Assessments |
| 8 | Assessments | Detail modal opens for `ASM-JUICE-001` | PASS | Title: `OWASP Juice Shop Local Security Assessment` |
| 9 | Assessments | Detail modal closes cleanly with `Escape` | PASS | `dialog.open === false` |
| 10 | Assessments | Empty New Assessment submit validates fields | PASS | Run 2 (scoped `#modal-body .form-feedback`): `"Assessment name, target name, and target URL are required."` |
| 11 | Findings | Severity filter & search toolbar | PASS | `all=2`, `Medium=1`, `search("XSS")=1` |
| 12 | Evidence Vault | All 5 originals displayed & SHA-256 verifies | PASS | `cards=5`, `verified=true` |
| 13 | Retesting | `+ New Retest` modal renders form & closes on `Escape` | PASS | `dialog.open === true`, `form` count `1` |
| 14 | Reports | `+ Generate Report` modal renders form & buttons | PASS | `#rpt-assessment`, `#rpt-format`, `3` footer buttons rendered |
| 15 | Reports | Live Preview uses sandboxed `src` (not `srcdoc`) | PASS | `<iframe sandbox="" src="/api/v1/reports/preview?...">`, `hasSrcdoc=false` |
| 16 | Reports | Live Preview headers, clean ToC, and `F-01` | PASS | `HTTP 200`, `HTML_PREVIEW_CSP` (`default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; script-src 'none'; ... sandbox`), `<li>Executive Summary</li>` without double numbering |
| 17 | Reports | Live Preview modal closes with `Escape` | PASS | `dialog.open === false` |
| 18 | Reports | Generate & Save PDF persists to history table | PASS | Created temporary `RPT-84E7DA23` (`rows=1`) |
| 19 | Reports | Raw PDF preview endpoint serves valid PDF + CSP | PASS | `HTTP 200`, `application/pdf`, magic bytes `%PDF-`, `1,393,880` bytes, `CSP: default-src 'none'; sandbox` |
| 20 | Reports | Saved Preview modal loads CSP-scoped URL | PASS | `/api/v1/reports/RPT-84E7DA23/preview?mode=html` |
| 21 | Reports | Saved PDF report SHA-256 integrity verifies | PASS | On-disk SHA-256 & byte size verified |
| 22 | Reports | Delete confirmation button uses destructive style | PASS | `1` button with class `.btn-danger` |
| 23 | Reports | Delete Report removes temporary QA PDF safely | PASS | `rows=0` after confirmation |
| 24 | Reports | Cover metadata even-row striping contrast fix | PASS | `.cover-meta-grid tbody tr:nth-child(even) { background: transparent; }` verified in response HTML & screenshot |
| 25 | Tools — CVSS | Live CVSS 3.1 vector calculation | PASS | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N` |
| 26 | Tools — SQL Lab | Unsafe vs parameterized comparisons rendered | PASS | Run 2: `6` cards (`3` unsafe + `3` safe paired presets) |
| 27 | Archive | Evidence Gallery (`5` cards) & Test Matrix render | PASS | `cards=5`, `matrixRows=12` |
| 28 | Themes | Light theme toggle updates state & pressed attr | PASS | `data-theme="light"`, `aria-pressed="false"` (and reverted to dark) |
| 29 | Accessibility | Keyboard `Tab` moves focus to interactive controls | PASS | Focused `<button>` (`Dashboard`) |
| 30 | Responsive | Tablet (`768×1024`) no horizontal overflow | PASS | `scrollWidth <= innerWidth` |
| 31 | Responsive | Mobile (`390×844`) no overflow & 8 dock buttons fit | PASS | `overflow=false`, `dockVisible=true`, `btnCount=8`, `allFit=true` |

*Note on Run 1 vs Run 2:* In Run 1, Check #10 returned empty because `document.querySelector('.form-feedback')` matched the first hidden element outside `#modal-body`, and Check #26 asserted `outcomes === 2` when the SQL Lab renders `3` preset pairs (`6` outcome cards). Both were corrected and re-executed with `PASS` in Run 2.

---

## 3. Defects Found & Fixed During QA

### Previously Fixed (Verified Preserved & Re-Tested in Chromium)
1. **Empty Report modals (`public/js/views/reports.js`):** Mismatched `openModal` (`body`/`footer`/`wide`/`compact`) and `openConfirmModal` (`danger`) keys prevented forms, iframe previews, footer buttons, and destructive styling from rendering. Fixed to `bodyNodes`/`footerNodes`/`size`/`destructive`.
2. **Unstyled Report Preview & 6 CSP errors (`src/routes/reports.js`, `public/js/views/reports.js`):** `<iframe sandbox="" srcdoc="...">` inherited the main app's strict `style-src 'self'` CSP, blocking report `<style>` and inline width styles. Added `GET /api/v1/reports/preview` serving `HTML_PREVIEW_CSP` and loaded previews via `iframe.src`.
3. **Double-numbered Table of Contents (`src/services/reportHtmlGenerator.js`):** Removed hardcoded `1. `, `2. `, … prefixes inside `<ol class="toc-list">`.
4. **Always-visible empty error banner & layout polish (`public/styles/components.css`):** Added `.error-banner[hidden] { display: none; }`, capped `.toolbar-row .field-select` width (`max-width: 250px`), and tuned `.section-heading-row > div:first-child` (`flex: 1 1 200px`).
5. **Nested `banner` ARIA landmarks (`public/index.html`):** Removed redundant `role="banner"` inside `<header>`.
6. **Hero metadata pluralization (`public/js/views/overview.js`):** Fixed `"1 assessments"` to `"1 assessment"` (and pluralized open findings and retests).

### Newly Discovered & Fixed During This Visual Inspection Pass
7. **Unreadable even rows on Report Cover metadata table (`src/services/reportHtmlGenerator.js`):** Global `tbody tr:nth-child(even) { background: #f8fafc; }` applied a near-white background behind light text (`#f1f5f9`) inside the dark gradient `.cover-meta-grid`. Fixed by adding `.cover-meta-grid tbody tr:nth-child(even) { background: transparent; }` and verified via live HTTP response + re-captured `07-report-preview.png`.

---

## 4. Visually Inspected Screenshot Inventory

All `11` screenshots in `docs/portfolio-assets/screenshots/` were captured from the live local server (`http://127.0.0.1:3000/`) using headless Chromium and directly opened and visually inspected:

| File | View / State | Viewport | Visual Notes |
| ---- | ------------ | -------- | ------------ |
| `01-dashboard-dark.png` | Dashboard (Dark) | `1440×900` (full page) | Clean hero, SVG ring, KPI ribbon, distribution bars, aligned Recent Activity button, no empty error banner |
| `02-assessment-details.png` | Assessments detail modal (`ASM-JUICE-001`) | `1440×900` | Scope, authorization status, linked findings, footer actions crisp and readable |
| `03-findings-dashboard.png` | Findings dashboard | `1440×900` (full page) | Single-row filter toolbar, `F-01` Provisional Medium & `T-02` Not Demonstrated Informational |
| `04-evidence-vault.png` | Evidence Vault | `1440×900` (full page) | All 5 immutable originals (`EV-ORIG-01..05`) with SHA-256 digests and Inspect/Download actions |
| `05-retesting-center.png` | Retesting Center | `1440×900` (full page) | Honest empty state preserving original non-retested Juice Shop baseline |
| `06-reports-dashboard.png` | Reports Dashboard | `1440×900` (full page) | Right-aligned header actions, single-row filter bar, preserved original `.docx` section |
| `07-report-preview.png` | Sandboxed Report Live Preview modal | `1440×900` | Re-captured after CSP + cover striping fixes; dark gradient cover renders cleanly with zero CSP errors |
| `08-cvss-calculator.png` | Tools → FIRST CVSS v3.1 Calculator | `1440×900` (full page) | Re-captured after toast cleared; clean base metrics grid, score orb, vector box, manual review note |
| `09-dashboard-light.png` | Dashboard (Light theme) | `1440×900` (full page) | Translucent frosted Fluid Glass surfaces, strong contrast; note: activity log shows transient `RPT-84E7DA23` generated/deleted entries captured during QA before DB log cleanup |
| `10-tablet-dashboard.png` | Dashboard (Tablet, Dark) | `768×1024` (full page) | Single-column stacking, no horizontal overflow; Playwright `fullPage` stitches the fixed bottom dock mid-page (expected browser screenshot behavior for `position: fixed`) |
| `11-mobile-dashboard-dark.png` | Dashboard (Mobile, Dark) | `390×844` (full page) | Clean vertical layout, no horizontal overflow, all 8 dock buttons fit; same fixed-dock stitching note |

---

## 5. Limitations & Notes

- **Test data hygiene:** During QA, one temporary PDF report (`RPT-84E7DA23`) was generated, verified, previewed, and deleted through the UI. Its audit rows in `activity_log` are visible in `09-dashboard-light.png`, `10-tablet-dashboard.png`, and `11-mobile-dashboard-dark.png` (captured before post-QA log cleanup). Original evidence (`evidence/*.png.png`), `ASM-JUICE-001`, `F-01`, `T-02`, and preserved `.docx`/`.pdf` reports were never modified.
- **No external Git / CI access:** This container workspace has no `.git` directory (`fatal: not a git repository`), so `git commit` and `git push` cannot be executed here.
- **Unexecuted browser checks:** Automated screen-reader announcement testing (NVDA/VoiceOver), real PDF viewer rendering of embedded pages inside Chromium's built-in PDF plugin (`07-report-preview.png` shows the HTML preview mode; raw PDF binary endpoint headers and `%PDF-` signature were verified directly via `fetch`), and multi-file upload drag-and-drop simulation were not performed in this pass.
- **Fixed-position dock in full-page screenshots:** Chromium `fullPage: true` captures render `position: fixed` navigation docks at the initial viewport height rather than pinned to the bottom of the full stitched document.

---

## 6. Addendum — Accessibility & Final Hardening Verification (2026-12-23)

Following the initial 2026-12-22 browser QA pass and P1 hardening, a focused **Accessibility & Final Hardening** verification pass was executed against the live local server using real headless Chromium, `axe-core` `4.14.1` (injected via `context.addInitScript` so strict CSP remained intact), pixel-sampled contrast checks, and Node.js integration tests.

### Automated Results
- **`npm run lint`:** PASS (`Checked 60 JS files`)
- **`npm run build`:** PASS (`SentinelX build check passed: 18 required files verified`)
- **`npm test`:** PASS (`67` tests, `20` suites, `67` pass, `0` fail — includes `6` new regression tests in `tests/final-hardening.test.js`)
- **`npm audit`:** PASS (`found 0 vulnerabilities`)
- **`npm run a11y` (`scripts/a11y-check.mjs`):** PASS across **`17`** view/theme/dialog/viewport states:
  - `axe-core` violations: **`23` state hits (3 rules: `label-content-name-mismatch`, `page-has-heading-one`, `heading-order`) → `0`**
  - Pixel-sampled contrast failures (`< 4.5:1`): **`13` → `0`** (minimum post-fix ratio: `4.52:1` on `lightTopToggled nav-tab-active`)
  - Console errors: **`0`** | Failed requests: **`0`** | External requests: **`0`** | Horizontal overflow issues: **`0`**

### Key Measured Contrast Improvements (Before → After)
- **Dark Top:** `hero-meta-line` `3.36:1 → 8.91:1`, `ring-caption` `2.77:1 → 4.87:1`, `btn-luminous` `4.25:1 → 6.71:1`, `nav-tab-active` `7.7:1 → 8.3:1`
- **Dark Bottom:** `table-th` `2.95:1 → 6.58:1`, `cell-sub` `3.3:1 → 6.93:1`, `activity-meta` `3.34:1 → 4.9:1`
- **Light Top (Toggled):** `ring-legend-label` `1.31:1 → 8.04:1`, `ring-caption` `1.46:1 → 5.82:1`, `stat-sub` `3.7:1 → 7.2:1`, `nav-tab-active` `15.99:1 → 4.52:1`
- **Light Bottom (Toggled):** `cell-sub` `4.48:1 → 6.87:1`, `activity-meta` `4.23:1 → 6.01:1`
- **Mobile Dock (`390×844`):** Light inactive `1.69:1 → 10.11:1`, Light active `1.62:1 → 13.35:1`, Dark inactive `5.53:1 → 13.1:1`

### Keyboard, Dialog, Form & Motion Checks
- **Skip link:** `#workspace-main` (`tabindex="-1"`).
- **ARIA tablist / tabpanel:** ArrowRight switches Tools tab (`#tools-tab-sql`, `aria-selected="true"`, panel labelled by `#tools-tab-sql`).
- **View navigation & live announcer:** Navigating sets `aria-current="page"`, moves focus to the view `<h1>` (`"Vulnerability Intelligence"`), and updates `#view-announcer` (live Chromium probe confirmed `"Vulnerability Findings view"` after the `requestAnimationFrame` update).
- **Dialogs & validation:** Opening `+ New Finding` links `aria-describedby="modal-subtitle"`, places initial focus on `#fnd-assessment`, traps Tab focus inside the modal, reports invalid submission with `aria-invalid="true"`, `aria-describedby="fnd-form-error"`, `role="alert"`, `"Error: "` prefix, and focus moved to `#fnd-title`, then closes on `Escape` and restores focus to `+ New Finding`.
- **Reduced motion:** `prefers-reduced-motion: reduce` resolves active animation to `none`.

### Remaining Limitations
- **Manual screen-reader testing (NVDA / VoiceOver):** **PENDING** (not yet executed manually).
- **No formal WCAG certification:** Automated `axe-core` and pixel-sampling results reduce defects but do not constitute formal WCAG 2.1/2.2 AA certification.
- **Screenshot refresh:** 14 of 15 portfolio screenshots in `docs/portfolio-assets/screenshots/` were recaptured post-hardening and visually inspected; `11-security-architecture.png` remains unchanged. See [`docs/portfolio-assets/README.md`](portfolio-assets/README.md).
- **Git access:** This container has no `.git` repository (`fatal: not a git repository`), so no commit or push was performed.

