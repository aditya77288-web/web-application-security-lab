# Portfolio Assets & Screenshot Plan

> **Honest Status Notice:** Browser automation (Playwright) is intentionally postponed in this environment, so **no application UI screenshots have been captured yet** and **none have been fabricated**. Only the original five preserved OWASP Juice Shop / SQL demonstration lab screenshots exist in `evidence/`.

This directory (`docs/portfolio-assets/`) is reserved for manual, verified UI screenshots captured from a live local instance (`http://localhost:3000`) before submitting postgraduate applications or sharing the repository publicly.

---

## Required Screenshot Checklist

| # | Filename | View / State | Theme | Recommended Viewport | Status |
| --- | --- | --- | --- | --- | --- |
| 1 | `01-main-dashboard-dark.png` | Main Dashboard (`#overview`) showing live KPI metrics, SVG severity ring, remediation bars, and activity log | Dark | `1440×900` | Pending manual capture |
| 2 | `02-assessment-details.png` | Assessments view with `ASM-JUICE-001` detail modal open (scope, authorization status, linked findings) | Dark | `1440×900` | Pending manual capture |
| 3 | `03-findings-dashboard.png` | Findings view showing `F-01` (`Provisional`), `T-02` (`Not Demonstrated`), search/filter toolbar, and status badges | Dark | `1440×900` | Pending manual capture |
| 4 | `04-cvss-calculator.png` | Tools → FIRST CVSS v3.1 Base Score Calculator with a sample vector parsed and score/severity ring displayed | Dark | `1440×900` | Pending manual capture |
| 5 | `05-evidence-vault.png` | Evidence Vault grid displaying `EV-ORIG-01..05`, MIME tags, SHA-256 digests, and Verify Integrity button | Dark | `1440×900` | Pending manual capture |
| 6 | `06-retesting-center.png` | Retesting Center showing summary metrics and before/after comparison layout (use a clearly labeled sample/test record if demonstrating a completed retest) | Dark | `1440×900` | Pending manual capture |
| 7 | `07-reports-dashboard.png` | Reports dashboard showing generated PDF/HTML report history, version labels, SHA-256 status, and preserved `.docx` card | Dark | `1440×900` | Pending manual capture |
| 8 | `08-pdf-report-preview.png` | Saved PDF report open in a PDF viewer (cover page or detailed finding + evidence appendix page) alongside/or the sandboxed HTML preview modal | Light / Print | `1440×900` | Pending manual capture |
| 9 | `09-light-theme-dashboard.png` | Main Dashboard toggled to **Light theme** demonstrating translucent frosted Fluid Glass surfaces | Light | `1440×900` | Pending manual capture |
| 10 | `10-dark-theme-mobile.png` | Responsive **Dark theme** mobile layout (`390×844`) showing floating bottom dock and stacked cards | Dark | `390×844` | Pending manual capture |

---

## Manual Capture Guidelines

1. Start SentinelX locally (`npm ci && npm start`) and open `http://localhost:3000` in a Chromium/Firefox browser.
2. Hide browser bookmarks/personal extensions so captures stay clean and focused.
3. For screenshots containing synthetic demo findings or retests (e.g., `06-retesting-center.png`, `07-reports-dashboard.png`), clearly label them as *"Demo"* records and **do not** mix them with `ASM-JUICE-001` original findings (`F-01`, `T-02`).
4. Ensure no private hostnames, personal tokens, or sensitive paths appear in captured screenshots.
5. Save captures as optimized PNG files directly into `docs/portfolio-assets/` using the filenames listed above, then update the **Screenshots** section in root `README.md`.
6. Optional: export a sample rendered PDF from the Reports tab of `ASM-JUICE-001` into `docs/portfolio-assets/sample-ASM-JUICE-001-report.pdf` for quick reviewer access without committing runtime `data/`.
