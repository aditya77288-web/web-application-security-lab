# Portfolio Assets & Verified Screenshot Inventory

All **15 portfolio screenshots** below are stored in `docs/portfolio-assets/screenshots/`. Fourteen are genuine captures of the live local SentinelX application (bound to loopback `http://127.0.0.1:<port>/` with an isolated temp DB/vault/reports dir) taken post-P1 security hardening with real headless Chromium (`playwright-core`); `11-security-architecture.png` is rendered directly in Chromium from the repository's authentic vector diagram [`docs/architecture-diagram.svg`](../architecture-diagram.svg) because SentinelX does not have a separate in-app Architecture view.

- **Visual Gallery:** See **[`SCREENSHOT_GALLERY.md`](SCREENSHOT_GALLERY.md)** for full embedded previews, technical descriptions, and cybersecurity capabilities demonstrated.
- **Historical QA Record:** See [`docs/BROWSER_QA_REPORT.md`](../BROWSER_QA_REPORT.md) for the earlier browser QA test matrix, CSP/accessibility checks, and fixed UI defects.
- **Original Lab Evidence:** Preserved separately and unchanged inside [`evidence/`](../../evidence/).

---

## Verified Screenshot Inventory (`docs/portfolio-assets/screenshots/`)

| # | Filename | Section | View / State | Theme | Dimensions | Capture Mode |
| - | -------- | ------- | ------------ | ----- | ---------- | ------------ |
| 01 | `screenshots/01-dashboard.png` | Application Overview | Executive Security Dashboard (`#overview`) at clean seeded baseline | Dark | `1440×1843` | Full page |
| 02 | `screenshots/02-assessment-overview.png` | Security Assessment | Assessments view with `ASM-JUICE-001` detail dialog open | Dark | `1440×900` | Viewport |
| 03 | `screenshots/03-findings-dashboard.png` | Security Assessment | Findings list showing `F-01` (`Provisional`) and `T-02` (`Not Demonstrated`) | Dark | `1440×900` | Viewport |
| 04 | `screenshots/04-finding-details.png` | Security Assessment | `F-01` detail modal (`A05:2021`, `CWE-209`, unscored CVSS, evidence/lab links) | Dark | `1440×900` | Viewport |
| 05 | `screenshots/05-evidence-vault.png` | Evidence & Retesting | Evidence Vault grid displaying `EV-ORIG-01..05` with SHA-256 digests | Dark | `1440×1400` | Full page |
| 06 | `screenshots/06-retesting-center.png` | Evidence & Retesting | Retesting Center summary metrics and honest empty baseline state | Dark | `1440×1094` | Full page |
| 07 | `screenshots/07-reports-dashboard.png` | Reporting | Reports Dashboard, filters, empty history, and protected original `.docx` card | Dark | `1440×975` | Full page |
| 08 | `screenshots/08-report-preview.png` | Reporting | Archived PDF live HTML re-render preview (`RPT-7BAA16AF v1.0`) with warning banners & verified SHA-256 state | Dark shell / Print report | `1440×900` | Viewport |
| 09 | `screenshots/09-cvss-calculator.png` | Security Testing | FIRST CVSS v3.1 Calculator showing built-in `9.8` reference preset (unassigned) | Dark | `1440×1391` | Full page |
| 10 | `screenshots/10-sql-injection-comparison.png` | Security Testing | SQL Lab JS regex/array simulation (`bob` + baseline `alice` / `' OR '1'='1' --`) | Dark | `1440×1891` | Full page |
| 11 | `screenshots/11-security-architecture.png` | Application Overview | Authentic `docs/architecture-diagram.svg` rendered on matching dark canvas | Dark | `1280×790` | SVG render |
| 12 | `screenshots/12-dark-theme.png` | Application Overview | Above-the-fold Dashboard in **Dark theme** (paired for theme comparison) | Dark | `1440×900` | Viewport |
| 13 | `screenshots/13-light-theme.png` | Application Overview | Above-the-fold Dashboard in **Light theme** (paired for theme comparison) | Light | `1440×900` | Viewport |
| 14 | `screenshots/14-tablet-responsive.png` | Responsive Interface | Responsive tablet layout with pinned bottom dock & zero overflow | Dark | `768×1024` | Viewport |
| 15 | `screenshots/15-mobile-responsive.png` | Responsive Interface | Responsive mobile layout with all 8 dock icons visible & zero overflow | Dark | `390×844` | Viewport |

---

## Capture & Hygiene Notes

- Self-hosted Apache-2.0 `JetBrains Mono` (`400`/`500`) loaded cleanly with system sans-serif fallback stack; **zero external network requests**, zero console errors, zero failed requests, zero broken visible images, and zero horizontal overflow (`1440px`, `768px`, `390px`) were verified during capture.
- Mouse cursor was parked at `(0, 0)`, focus was blurred, reduced motion was enabled, and toast regions were cleared before capturing so frames show clean neutral states.
- `08-report-preview.png` captures an ephemeral archived PDF (`RPT-7BAA16AF · v1.0`, `1.33 MB`) generated in the isolated temp database to verify both the outer modal + inner `<iframe sandbox="">` live HTML re-render warning banners and the green SHA-256 **Verify Integrity** state.
- `14-tablet-responsive.png` and `15-mobile-responsive.png` use viewport captures (`fullPage: false`) so the `position: fixed` bottom dock renders cleanly pinned to the viewport bottom.
- `09-cvss-calculator.png` demonstrates the calculator using its built-in `SQLi / RCE example (9.8)` reference preset; neither `F-01` nor `T-02` has an assigned CVSS score.
- `10-sql-injection-comparison.png` captures SentinelX's **safe JavaScript regex/array simulation** (`src/services/sqlDemoService.js`) across demo users (`alice`, `bob`, `charlie`) — it executes **no** SQLite or shell queries in the web app. Real in-memory SQLite (`sqlite3 :memory:`) execution is confined strictly to the standalone preserved Python script `scripts/secure_sql_demo.py`.
- No screenshots were fabricated or AI-generated. Previous 11-shot filenames have been replaced cleanly, and temporary capture scripts/directories are removed after verification.
