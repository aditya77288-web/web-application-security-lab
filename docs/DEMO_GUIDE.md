# SentinelX — Final Demonstration & Reproducibility Guide

## 1. Demonstration Profile

**Project:** SentinelX — Web Application Security Assessment & Hardening Lab  
**Purpose:** Personal educational and testing project  
**Operating model:** Local, single-user application  
**Default address:** `http://127.0.0.1:3000`  
**Audience:** MSc Cyber Security admissions reviewers, academic assessors, and technical demonstrators

This guide provides a repeatable demonstration of the implemented application. It does not claim that SentinelX is a commercial product, a public service, a complete penetration-testing scanner, or an independently certified security product.

## 2. Prerequisites

- Node.js `>=22.13.0` and npm.
- Git.
- A modern Chromium-based browser for the full browser checks.
- A local machine account with permission to create the project runtime directory.

No external database, cloud account, API key, or business email account is required.

## 3. Clean Installation and Verification

Run the following commands in a terminal:

```bash
git clone https://github.com/aditya77288-web/web-application-security-lab.git
cd web-application-security-lab

node --version
npm --version
npm ci

npm run lint
npm run build
npm test
npm audit --audit-level=high

npx playwright install chromium
npm run a11y
```

Expected outcomes:

- Dependency installation completes from the committed lockfile.
- Lint and build commands exit successfully.
- Automated tests complete with no failures.
- The dependency audit reports no high-severity (or higher) vulnerabilities at the time of execution.
- The browser accessibility/responsive command completes without reported violations in its configured checks.

Record the actual command output and date when demonstrating. Dependency advisories and test results can change over time; do not rely on an old screenshot as proof of a new run.

## 4. Start the Application

```bash
npm start
```

Open:

```text
http://127.0.0.1:3000
```

The server defaults to loopback. Keep it on loopback for the demonstration. Do not set `HOST=0.0.0.0`, forward the port, or expose the application to a public or shared network.

Check the health endpoint in a second terminal or browser:

```bash
curl -i http://127.0.0.1:3000/api/health
```

A healthy response should be HTTP 200 and report the database check as `ok`.

## 5. Suggested 8–10 Minute Demonstration

### Part A — Application and scope (1 minute)

- Introduce SentinelX as a local, single-user educational security assessment workspace.
- Show the dashboard and its persisted assessment/finding metrics.
- Explain that the project manages assessment evidence and remediation workflow; it is not an automated vulnerability scanner.

### Part B — Assessment and finding integrity (2 minutes)

- Open the preserved OWASP Juice Shop assessment.
- Show the two historical findings.
- Explain why the database error observation remains **Provisional** and unscored.
- Explain why the basic XSS checks are recorded as **Not Demonstrated**, rather than claiming the application is free of XSS.

### Part C — Evidence Vault (1–2 minutes)

- Open the Evidence Vault.
- Show original evidence records, their SHA-256 digests, and integrity verification.
- Explain that evidence is stored outside the public static directory and uses server-generated identifiers and restrictive file permissions.

### Part D — Retesting lifecycle (1 minute)

- Show the retesting workflow and its empty baseline.
- Explain that a finding cannot become `Verified Fixed` without a successful retest, distinct after-test evidence, and verification notes.
- Do not create a false remediation result just to make the dashboard look populated.

### Part E — Security engineering tools (1–2 minutes)

- Show the CVSS v3.1 calculator and explain that scoring is recalculated server-side.
- Show the SQL injection education lab.
- Explain accurately that the web demonstration is a safe JavaScript simulation; the preserved standalone Python script demonstrates parameterized SQLite queries.

### Part F — Reporting (1–2 minutes)

- Show the report-generation workflow and available report history.
- Explain that PDF reports are generated from persisted records.
- Show the integrity verification and explain the difference between an archived PDF and a live HTML re-render preview.

### Part G — Security boundary and limitations (1 minute)

- Show the architecture diagram and the local threat model.
- Explain loopback binding, same-origin mutation checks, API rate limiting, CSP, upload validation, SHA-256 verification, and safe report rendering.
- State the limitations: no authentication/RBAC, no malware scanning, no independent penetration test, no formal WCAG certification, and no public deployment support.

## 6. Portfolio Evidence Checklist

Before recording or presenting, confirm:

- [ ] The application starts on loopback and `/api/health` reports healthy.
- [ ] Dashboard, Assessments, Findings, Evidence Vault, Retesting, Reports, CVSS, and SQL Lab views load.
- [ ] Original findings retain their truthful provisional/not-demonstrated labels.
- [ ] At least one original evidence record passes integrity verification.
- [ ] No artificial finding or false verified-fix result has been added.
- [ ] Report generation and preview behave correctly.
- [ ] The 15-screenshot gallery matches the current application.
- [ ] The latest test, lint, build, audit, and browser-check outputs are saved with their execution date.
- [ ] The README, architecture, threat model, academic overview, and portfolio summary links are accessible.

## 7. Resetting Demo Data

Runtime application data is stored under the git-ignored `data/` directory. To return to the clean seeded baseline:

1. Stop the application.
2. Confirm that any runtime reports or evidence you want to retain have been exported or copied safely.
3. Remove only the runtime `data/` directory.
4. Restart the application; the database and baseline records are recreated.

Example (run from the repository root):

```bash
rm -rf data/
npm start
```

This command permanently deletes runtime database records, uploaded vault files, and generated reports under `data/`. It does not remove the preserved original `evidence/`, `reports/`, or `scripts/` directories. Do not run it if you need to retain runtime-created work.

## 8. Claims That Are Appropriate for an Academic Portfolio

You can accurately state that you:

- Built a local assessment workflow for managing findings, evidence, retesting, and reports.
- Implemented server-authoritative CVSS v3.1 scoring.
- Designed SHA-256-based evidence integrity verification.
- Implemented upload validation, restrictive local file storage, request protections, CSP, safe DOM rendering, and report escaping.
- Added automated tests and GitHub Actions checks for code quality, dependency auditing, and browser accessibility/responsive behavior.

Do not claim that SentinelX:

- Automatically discovers vulnerabilities across arbitrary websites.
- Is independently penetration-tested or formally certified.
- Is production-ready for public or multi-user deployment.
- Provides malware scanning, antivirus verdicts, or cryptographic digital signatures.
- Has completed manual screen-reader testing or formal WCAG certification.

## 9. Final Project Status

The implemented local single-user application, core security controls, automated checks, architecture documentation, local threat model, and portfolio screenshot gallery are in place. The remaining activities that require a human environment or independent reviewer—such as a live oral demonstration, manual NVDA/VoiceOver testing, and an independent penetration test—must be described as not performed until actually completed. They are not reasons to add unrelated enterprise features to this project.
