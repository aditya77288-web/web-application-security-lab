# Portfolio Assets & Verified Screenshot Inventory

All **11 application UI screenshots** below were captured from a live local SentinelX instance (`http://127.0.0.1:3000/`) using real headless Chromium (`playwright-cli` v0.1.22) and visually inspected. Original lab evidence screenshots remain separately preserved in `evidence/`.

See [`docs/BROWSER_QA_REPORT.md`](../BROWSER_QA_REPORT.md) for the full executed QA test matrix, CSP/accessibility checks, defects fixed, and known limitations.

---

## Verified Screenshot Inventory (`docs/portfolio-assets/screenshots/`)

| # | Filename | View / State | Theme | Viewport | Status |
| - | -------- | ------------ | ----- | -------- | ------ |
| 1 | `screenshots/01-dashboard-dark.png` | Main Dashboard (`#overview`) showing live KPI metrics, SVG severity ring, remediation bars, aligned Recent Activity button, and no hidden error bar | Dark | `1440×900` (full page) | Verified & inspected |
| 2 | `screenshots/02-assessment-details.png` | Assessments view with `ASM-JUICE-001` detail modal open (scope, authorization status, linked findings) | Dark | `1440×900` | Verified & inspected |
| 3 | `screenshots/03-findings-dashboard.png` | Findings view showing `F-01` (`Provisional`), `T-02` (`Not Demonstrated`), and single-row search/filter toolbar | Dark | `1440×900` (full page) | Verified & inspected |
| 4 | `screenshots/04-evidence-vault.png` | Evidence Vault grid displaying all 5 immutable originals (`EV-ORIG-01..05`), MIME tags, SHA-256 digests, and Inspect/Download actions | Dark | `1440×900` (full page) | Verified & inspected |
| 5 | `screenshots/05-retesting-center.png` | Retesting Center showing summary metrics and honest empty baseline state | Dark | `1440×900` (full page) | Verified & inspected |
| 6 | `screenshots/06-reports-dashboard.png` | Reports Dashboard with right-aligned action buttons, single-row filter bar, and preserved original `.docx` card | Dark | `1440×900` (full page) | Verified & inspected |
| 7 | `screenshots/07-report-preview.png` | Sandboxed HTML Report Live Preview modal (`iframe[sandbox=""]` loaded via CSP-scoped `GET /api/v1/reports/preview`) showing dark executive cover page after striping/CSP fixes | Dark shell / Print report | `1440×900` | Verified & inspected |
| 8 | `screenshots/08-cvss-calculator.png` | Tools → FIRST CVSS v3.1 Base Score Calculator with live vector, score orb, weights, and manual review note | Dark | `1440×900` (full page) | Verified & inspected |
| 9 | `screenshots/09-dashboard-light.png` | Main Dashboard toggled to **Light theme** demonstrating translucent frosted Fluid Glass surfaces | Light | `1440×900` (full page) | Verified & inspected |
| 10 | `screenshots/10-tablet-dashboard.png` | Responsive **Dark theme** tablet layout with zero horizontal overflow | Dark | `768×1024` (full page) | Verified & inspected |
| 11 | `screenshots/11-mobile-dashboard-dark.png` | Responsive **Dark theme** mobile layout with zero horizontal overflow and all 8 bottom dock buttons fitting cleanly | Dark | `390×844` (full page) | Verified & inspected |

---

## Capture & Hygiene Notes

- No screenshots were fabricated or mocked; every capture comes directly from the running Express + SQLite SentinelX workspace.
- In full-page captures (`10-tablet-dashboard.png`, `11-mobile-dashboard-dark.png`), Chromium stitches the `position: fixed` bottom dock at the initial viewport height rather than the document footer.
- `09-dashboard-light.png`, `10-tablet-dashboard.png`, and `11-mobile-dashboard-dark.png` show two transient `RPT-84E7DA23` audit log entries from the live generate/verify/delete QA test run (removed from `data/sentinelx.db` afterward so the runtime database remains at the clean seeded baseline).
- Temporary `.playwright-cli/` artifacts are removed after QA so only genuine documentation and PNG screenshots remain in `docs/portfolio-assets/`.
