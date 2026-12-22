export const ASSESSMENT_STATUSES = Object.freeze([
  'Draft',
  'Planned',
  'In Progress',
  'Completed',
  'Archived',
]);

export const FINDING_STATUSES = Object.freeze([
  'Open',
  'In Remediation',
  'Retest Pending',
  'Verified Fixed',
  'Accepted Risk',
  'False Positive',
]);

export const ALLOWED_FINDING_TRANSITIONS = Object.freeze({
  Open: Object.freeze(['In Remediation', 'Retest Pending', 'Accepted Risk', 'False Positive']),
  'In Remediation': Object.freeze(['Open', 'Retest Pending', 'Accepted Risk', 'False Positive']),
  'Retest Pending': Object.freeze(['In Remediation', 'Verified Fixed', 'Open', 'Accepted Risk', 'False Positive']),
  'Verified Fixed': Object.freeze(['Open', 'Retest Pending']),
  'Accepted Risk': Object.freeze(['Open', 'In Remediation', 'Retest Pending']),
  'False Positive': Object.freeze(['Open', 'In Remediation']),
});

export const EVIDENCE_CATEGORIES = Object.freeze([
  'Screenshot',
  'HTTP Request / Response',
  'Error Disclosure',
  'Retest Evidence',
  'Source Code / Demo',
  'Log / JSON Output',
  'Other',
]);

export const RETEST_RESULTS = Object.freeze([
  'Vulnerability Still Present',
  'Successfully Remediated',
  'Partially Remediated',
  'Inconclusive',
]);

export const REPORT_FORMATS = Object.freeze(['pdf', 'html']);

export const REPORT_CLASSIFICATIONS = Object.freeze([
  'Confidential — Internal Assessment',
  'Restricted — Authorized Testing Lab',
  'Internal — Draft Review',
  'Educational — Local Lab Archive',
]);

export const SEVERITIES = Object.freeze([
  'Critical',
  'High',
  'Medium',
  'Low',
  'Informational',
]);

export const CONFIDENCE_LEVELS = Object.freeze([
  'Confirmed',
  'High',
  'Medium',
  'Low',
  'Provisional',
]);

export const CONFIRMATION_STATES = Object.freeze([
  'Confirmed',
  'Provisional',
  'Suspected',
  'Not Demonstrated',
]);

export const VULNERABILITY_CATEGORIES = Object.freeze([
  'Information Disclosure',
  'Injection',
  'Cross-Site Scripting (XSS)',
  'Broken Access Control',
  'Authentication & Session',
  'Security Misconfiguration',
  'API Security',
  'Cryptographic Failure',
  'Server-Side Request Forgery',
  'Input Validation',
  'Other / Unclassified',
]);

export const OWASP_TOP_10 = Object.freeze([
  { code: 'A01:2021', label: 'A01:2021 — Broken Access Control' },
  { code: 'A02:2021', label: 'A02:2021 — Cryptographic Failures' },
  { code: 'A03:2021', label: 'A03:2021 — Injection' },
  { code: 'A04:2021', label: 'A04:2021 — Insecure Design' },
  { code: 'A05:2021', label: 'A05:2021 — Security Misconfiguration' },
  { code: 'A06:2021', label: 'A06:2021 — Vulnerable and Outdated Components' },
  { code: 'A07:2021', label: 'A07:2021 — Identification and Authentication Failures' },
  { code: 'A08:2021', label: 'A08:2021 — Software and Data Integrity Failures' },
  { code: 'A09:2021', label: 'A09:2021 — Security Logging and Monitoring Failures' },
  { code: 'A10:2021', label: 'A10:2021 — Server-Side Request Forgery (SSRF)' },
  { code: 'UNCLASSIFIED', label: 'Not Classified — Insufficient Evidence' },
]);

export const CWE_REFERENCES = Object.freeze([
  { id: 'CWE-209', label: 'CWE-209 — Generation of Error Message Containing Sensitive Information' },
  { id: 'CWE-89', label: 'CWE-89 — Improper Neutralization of Special Elements used in an SQL Command' },
  { id: 'CWE-79', label: 'CWE-79 — Improper Neutralization of Input During Web Page Generation (XSS)' },
  { id: 'CWE-22', label: 'CWE-22 — Improper Limitation of a Pathname to a Restricted Directory' },
  { id: 'CWE-200', label: 'CWE-200 — Exposure of Sensitive Information to an Unauthorized Actor' },
  { id: 'CWE-284', label: 'CWE-284 — Improper Access Control' },
  { id: 'CWE-287', label: 'CWE-287 — Improper Authentication' },
  { id: 'CWE-352', label: 'CWE-352 — Cross-Site Request Forgery (CSRF)' },
  { id: 'CWE-434', label: 'CWE-434 — Unrestricted Upload of File with Dangerous Type' },
  { id: 'CWE-639', label: 'CWE-639 — Authorization Bypass Through User-Controlled Key (IDOR)' },
  { id: 'CWE-798', label: 'CWE-798 — Use of Hard-coded Credentials' },
  { id: 'CWE-918', label: 'CWE-918 — Server-Side Request Forgery (SSRF)' },
  { id: 'CWE-16', label: 'CWE-16 — Configuration' },
  { id: 'UNCLASSIFIED', label: 'Not Assigned — Pending Validation' },
]);

export function getReferenceCatalog() {
  return {
    assessmentStatuses: ASSESSMENT_STATUSES,
    findingStatuses: FINDING_STATUSES,
    allowedFindingTransitions: ALLOWED_FINDING_TRANSITIONS,
    evidenceCategories: EVIDENCE_CATEGORIES,
    retestResults: RETEST_RESULTS,
    reportFormats: REPORT_FORMATS,
    reportClassifications: REPORT_CLASSIFICATIONS,
    severities: SEVERITIES,
    confidenceLevels: CONFIDENCE_LEVELS,
    confirmationStates: CONFIRMATION_STATES,
    categories: VULNERABILITY_CATEGORIES,
    owaspTop10: OWASP_TOP_10,
    cweReferences: CWE_REFERENCES,
    maxEvidenceFileBytes: 5 * 1024 * 1024,
  };
}
