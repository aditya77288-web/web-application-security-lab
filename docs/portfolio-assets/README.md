# Portfolio Assets & Verified Screenshot Inventory

All **15 portfolio screenshots** below are stored in `docs/portfolio-assets/screenshots/`. Fourteen (`01`–`10`, `12`–`15`) were freshly recaptured from the live local SentinelX application (bound to loopback `http://127.0.0.1:<port>/` with an isolated temp DB/vault/reports dir) post-**Accessibility & Final Hardening** using real headless Chromium (`playwright-core`) and visually inspected; `11-security-architecture.png` remains unchanged (`docs/architecture-diagram.svg` rendered directly in Chromium because SentinelX does not have a separate in-app Architecture view).

- **Visual Gallery:** See **[`SCREENSHOT_GALLERY.md`](SCREENSHOT_GALLERY.md)** for full embedded previews, technical descriptions, and cybersecurity capabilities demonstrated.
- **QA & Accessibility Record:** See [`docs/BROWSER_QA_REPORT.md`](../BROWSER_QA_REPORT.md) for the 2026-12-22 Chromium QA matrix and the 2026-12-23 Accessibility & Final Hardening Addendum (`axe-core` `0` violations, `0` contrast failures `< 4.5:1` across 17 states).
- **Original Lab Evidence:** Preserved separately and unchanged inside [`evidence/`](../../evidence/).

---

## Verified Screenshot Inventory (`docs/portfolio-assets/screenshots/`)

| # | Filename | Section | View / State | Theme | Dimensions | Capture Mode |
| - | -------- | ------- | ------------ | ----- | ---------- | ------------ |
| 01 | `screenshots/01-dashboard.png` | Application Overview | Executive Security Dashboard (`#overview`) at clean seeded baseline | Dark | `1440×1843` | Full page |
| 02 | `screenshots/02-assessment-overview.png` | Security Assessment | Assessment Management list view showing `ASM-JUICE-001` (`In Progress`, `2` findings) | Dark | `1440×900` | Viewport |
| 03 | `screenshots/03-findings-dashboard.png` | Security Assessment | Findings list showing `F-01` (`Provisional`) and `T-02` (`Not Demonstrated`) | Dark | `1440×900` | Viewport |
| 04 | `screenshots/04-finding-details.png` | Security Assessment | `F-01` detail modal scrolled to Remediation, Verification Notes & 4 Linked Evidence Vault Items | Dark | `1440×900` | Viewport |
| 05 | `screenshots/05-evidence-vault.png` | Evidence & Retesting | Evidence Vault grid displaying `EV-ORIG-01..05` with SHA-256 digests | Dark | `1440×1400` | Full page |
| 06 | `screenshots/06-retesting-center.png` | Evidence & Retesting | Retesting Center summary metrics and honest empty baseline state | Dark | `1440×1094` | Full page |
| 07 | `screenshots/07-reports-dashboard.png` | Reporting | Reports Dashboard, filters, empty history, and protected original `.docx` card | Dark | `1440×1041` | Full page |
| 08 | `screenshots/08-report-preview.png` | Reporting | Archived PDF live HTML re-render preview (`RPT-731E9C84 v1.0`) with warning banners & verified SHA-256 state | Dark shell / Print report | `1440×900` | Viewport |
| 09 | `screenshots/09-cvss-calculator.png` | Security Testing | FIRST CVSS v3.1 Calculator default unscored `0.0 Informational` baseline state | Dark | `1440×1391` | Full page |
| 10 | `screenshots/10-sql-injection-comparison.png` | Security Testing | SQL Lab JS regex/array simulation (`' OR '1'='1' --` + baseline `alice` / `' OR '1'='1' --`) | Dark | `1440×1921` | Full page |
| 11 | `screenshots/11-security-architecture.png` | Application Overview | Authentic `docs/architecture-diagram.svg` rendered on matching dark canvas *(unchanged)* | Dark | `1280×790` | SVG render |
| 12 | `screenshots/12-dark-theme.png` | Application Overview | Above-the-fold Dashboard in **Dark theme** (updated high-contrast palette) | Dark | `1440×900` | Viewport |
| 13 | `screenshots/13-light-theme.png` | Application Overview | Above-the-fold Dashboard in **Light theme** (fixed `>= 4.5:1` legend & dock contrast) | Light | `1440×900` | Viewport |
| 14 | `screenshots/14-tablet-responsive.png` | Responsive Interface | Responsive tablet layout with pinned bottom dock & zero overflow | Dark | `768×1024` | Viewport |
| 15 | `screenshots/15-mobile-responsive.png` | Responsive Interface | Responsive mobile layout with all 8 dock icons visible & zero overflow | Dark | `390×844` | Viewport |

---

## Capture & Hygiene Notes

- Self-hosted Apache-2.0 `JetBrains Mono` (`400`/`500`) loaded cleanly with system sans-serif fallback stack; **zero external network requests**, zero console errors, zero failed requests, zero broken visible images, and zero horizontal overflow (`1440px`, `768px`, `390px`) were verified during capture.
- Post-hardening contrast fixes raised dark and light text legibility (notably light-theme donut legend labels `1.31:1 → 8.04:1` and mobile light dock icons `1.69:1 → 10.11:1`), and `13-light-theme.png` was recaptured with settled theme transitions.
- `02-assessment-overview.png`, `09-cvss-calculator.png`, and `13-light-theme.png` were cleanly re-captured to remove transient toast/fade frames and verified visually.
- `08-report-preview.png` captures an ephemeral archived PDF (`RPT-731E9C84 · v1.0`, `1.33 MB`, SHA-256 `d23c7d4cc8a2d9182e5bb2f1b444e1655b6beaf832037d6cf096cc13d52ea155`) generated in the isolated temp database to verify both the outer modal + inner `<iframe sandbox="">` live HTML re-render warning banners and the green SHA-256 **Verify Integrity** state.
- `14-tablet-responsive.png` and `15-mobile-responsive.png` use viewport captures (`fullPage: false`) so the `position: fixed` bottom dock renders cleanly pinned to the viewport bottom.
- `09-cvss-calculator.png` shows the calculator's default unscored `0.0 Informational` baseline (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N`); neither `F-01` nor `T-02` has an assigned CVSS score.
- `10-sql-injection-comparison.png` captures SentinelX's **safe JavaScript regex/array simulation** (`src/services/sqlDemoService.js`) across demo users (`alice`, `bob`, `charlie`) — it executes **no** SQLite or shell queries in the web app. Real in-memory SQLite (`sqlite3 :memory:`) execution is confined strictly to the standalone preserved Python script `scripts/secure_sql_demo.py`.
- No screenshots were fabricated or AI-generated. Temporary capture scripts/directories are removed after verification.
