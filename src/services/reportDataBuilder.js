import fs from 'node:fs/promises';
import { MAX_REPORT_IMAGE_BYTES } from '../config/paths.js';
import {
  CONFIRMATION_STATES,
  CWE_REFERENCES,
  FINDING_STATUSES,
  OWASP_TOP_10,
  RETEST_RESULTS,
  SEVERITIES,
} from '../data/classifications.js';
import { ASSESSMENT_OVERVIEW } from '../data/seed.js';
import { AppError } from '../middleware/validate.js';
import { resolveSafeStoragePath } from './fileVault.js';

const NOT_RECORDED = 'Not recorded';
const MAX_TEXT_EXCERPT_CHARS = 2000;

const OWASP_MAP = new Map(OWASP_TOP_10.map((item) => [item.code, item.label]));
const CWE_MAP = new Map(CWE_REFERENCES.map((item) => [item.id, item.label]));

const SEVERITY_ORDER = Object.freeze({
  Critical: 1,
  High: 2,
  Medium: 3,
  Low: 4,
  Informational: 5,
});

export function displayOrNotRecorded(value) {
  if (value === null || value === undefined) return NOT_RECORDED;
  const text = String(value).trim();
  return text ? text : NOT_RECORDED;
}

export function formatClassification(code, map) {
  if (!code || code === 'UNCLASSIFIED') return NOT_RECORDED;
  return map.get(code) || String(code);
}

function getAccuracyNotice(finding, qualifyingRetest) {
  const notices = [];
  if (finding.confirmationState === 'Provisional') {
    notices.push('Provisional — risk rating and exploitability require further validation.');
  } else if (finding.confirmationState === 'Suspected') {
    notices.push('Suspected — unconfirmed observation pending reproducible proof.');
  } else if (finding.confirmationState === 'Not Demonstrated') {
    notices.push('Not Demonstrated — tested cases did not reproduce this issue.');
  }

  if (finding.status === 'Verified Fixed') {
    if (qualifyingRetest) {
      notices.push(
        `Verified Fixed — supported by retest ${qualifyingRetest.id} (${qualifyingRetest.retestDate}) with after-test evidence ${qualifyingRetest.afterEvidenceId}.`
      );
    } else {
      notices.push(
        'Unverified status warning — no qualifying Successfully Remediated retest with after-test evidence is recorded in the database.'
      );
    }
  }

  return notices;
}

function getRemediationPriority(finding) {
  if (finding.status === 'Verified Fixed' || finding.status === 'False Positive') {
    return 'Closed / Monitoring';
  }
  if (finding.confirmationState === 'Not Demonstrated') {
    return 'Preventive / Defense in Depth';
  }
  if (finding.severity === 'Critical') return 'P1 — Immediate';
  if (finding.severity === 'High') return 'P2 — High';
  if (finding.severity === 'Medium') return 'P3 — Medium';
  if (finding.severity === 'Low') return 'P4 — Low';
  return 'P5 — Informational';
}

function isPngBuffer(buf) {
  return (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  );
}

function isJpegBuffer(buf) {
  return buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
}

async function loadEvidenceAsset(item, vaultDir, includeMedia) {
  if (!includeMedia) {
    return {
      embeddedType: 'none',
      note: 'Inline media embedding disabled in report generation options.',
    };
  }

  const resolvedPath = resolveSafeStoragePath(item, vaultDir);
  if (!resolvedPath) {
    return {
      embeddedType: 'unavailable',
      note: 'Evidence file path could not be safely resolved.',
    };
  }

  try {
    const stats = await fs.lstat(resolvedPath);
    if (stats.isSymbolicLink() || !stats.isFile()) {
      return {
        embeddedType: 'unavailable',
        note: 'Skipped symbolic link or non-regular file.',
      };
    }

    if (item.mimeType === 'image/png' || item.mimeType === 'image/jpeg') {
      if (stats.size > MAX_REPORT_IMAGE_BYTES) {
        return {
          embeddedType: 'oversized',
          note: `Image exceeds inline report embedding limit (${MAX_REPORT_IMAGE_BYTES} bytes); metadata and SHA-256 preserved.`,
        };
      }
      const bytes = await fs.readFile(resolvedPath);
      const valid =
        (item.mimeType === 'image/png' && isPngBuffer(bytes)) ||
        (item.mimeType === 'image/jpeg' && isJpegBuffer(bytes));
      if (!valid) {
        return {
          embeddedType: 'unavailable',
          note: 'File signature did not match declared image format.',
        };
      }
      return {
        embeddedType: 'image',
        mimeType: item.mimeType,
        bytes,
        dataUri: `data:${item.mimeType};base64,${bytes.toString('base64')}`,
        note: '',
      };
    }

    if (item.mimeType === 'image/webp') {
      return {
        embeddedType: 'metadata_only',
        note: 'WebP asset recorded by metadata and SHA-256 checksum (download from Evidence Vault to view full-resolution copy).',
      };
    }

    if (item.mimeType === 'text/plain' || item.mimeType === 'application/json') {
      const readLimit = 64 * 1024;
      const bytes = await fs.readFile(resolvedPath);
      const slice = bytes.length > readLimit ? bytes.subarray(0, readLimit) : bytes;
      const text = slice.toString('utf8');
      const truncated = text.length > MAX_TEXT_EXCERPT_CHARS || bytes.length > readLimit;
      return {
        embeddedType: 'text',
        textExcerpt: text.slice(0, MAX_TEXT_EXCERPT_CHARS),
        truncated,
        note: truncated ? `Showing first ${MAX_TEXT_EXCERPT_CHARS} characters.` : '',
      };
    }

    return {
      embeddedType: 'metadata_only',
      note: 'Binary evidence recorded by metadata and SHA-256 checksum.',
    };
  } catch (err) {
    if (err.code === 'ENOENT') {
      return {
        embeddedType: 'missing',
        note: 'Evidence file was not found on disk at report generation time.',
      };
    }
    return {
      embeddedType: 'unavailable',
      note: 'Evidence file could not be read safely.',
    };
  }
}

export async function buildReportData(store, vaultDir, options) {
  const assessment = store.getAssessmentById(options.assessmentId);
  if (!assessment) {
    throw new AppError(404, 'ASSESSMENT_NOT_FOUND', 'Referenced assessment does not exist');
  }

  const findingsRaw = store.listFindings({ assessmentId: assessment.id, sort: 'severity' });
  findingsRaw.sort((a, b) => {
    const rankDiff = (SEVERITY_ORDER[a.severity] || 9) - (SEVERITY_ORDER[b.severity] || 9);
    if (rankDiff !== 0) return rankDiff;
    return String(a.id).localeCompare(String(b.id));
  });

  const retestsRaw = store.listRetests({ assessmentId: assessment.id, sort: 'oldest' });
  const findingIds = new Set(findingsRaw.map((f) => f.id));
  const retestIds = new Set(retestsRaw.map((r) => r.id));

  // Deduplicate evidence linked via assessment, any of its findings, or any of its retests
  const allEvidence = store.listEvidence({ sort: 'oldest' });
  const evidenceMap = new Map();
  for (const ev of allEvidence) {
    const linked =
      ev.assessmentId === assessment.id ||
      (ev.findingId && findingIds.has(ev.findingId)) ||
      (ev.retestId && retestIds.has(ev.retestId));
    if (linked && !evidenceMap.has(ev.id)) {
      evidenceMap.set(ev.id, ev);
    }
  }
  // Ensure any before/after evidence referenced directly by retests is also included
  for (const rt of retestsRaw) {
    for (const refId of [rt.beforeEvidenceId, rt.afterEvidenceId]) {
      if (refId && !evidenceMap.has(refId)) {
        const ev = store.getEvidenceById(refId);
        if (ev) evidenceMap.set(ev.id, ev);
      }
    }
  }

  const evidenceRaw = Array.from(evidenceMap.values()).sort((a, b) =>
    String(a.id).localeCompare(String(b.id))
  );

  // Build severity, status, and confirmation counts directly from findingsRaw
  const severityCounts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  const statusCounts = Object.fromEntries(FINDING_STATUSES.map((s) => [s, 0]));
  const confirmationCounts = Object.fromEntries(CONFIRMATION_STATES.map((s) => [s, 0]));

  const findings = findingsRaw.map((finding) => {
    severityCounts[finding.severity] = (severityCounts[finding.severity] || 0) + 1;
    statusCounts[finding.status] = (statusCounts[finding.status] || 0) + 1;
    confirmationCounts[finding.confirmationState] =
      (confirmationCounts[finding.confirmationState] || 0) + 1;

    const linkedRetests = retestsRaw.filter((rt) => rt.findingId === finding.id);
    const qualifyingRetest =
      linkedRetests.find(
        (rt) => rt.retestResult === 'Successfully Remediated' && Boolean(rt.afterEvidenceId)
      ) || null;
    const linkedEvidence = evidenceRaw.filter((ev) => ev.findingId === finding.id);
    const statusHistory = store.getFindingHistory(finding.id) || [];

    const hasEffectiveFixVerification =
      finding.status === 'Verified Fixed' && Boolean(qualifyingRetest);

    return {
      ...finding,
      displayOwasp: formatClassification(finding.owaspClassification, OWASP_MAP),
      displayCwe: formatClassification(finding.cweReference, CWE_MAP),
      displayCvssScore:
        finding.cvssScore !== null && finding.cvssScore !== undefined
          ? Number(finding.cvssScore).toFixed(1)
          : NOT_RECORDED,
      displayCvssVector: displayOrNotRecorded(finding.cvssVector),
      displayCvssVersion: displayOrNotRecorded(finding.cvssVersion),
      displayEndpoint: displayOrNotRecorded(finding.affectedEndpoint),
      displayDescription: displayOrNotRecorded(finding.description),
      displayReproduction: displayOrNotRecorded(finding.reproductionSteps),
      displayImpact: displayOrNotRecorded(finding.technicalImpact),
      displayRemediation: displayOrNotRecorded(finding.remediation),
      displayEvidenceRef: displayOrNotRecorded(finding.evidenceReference),
      displayDiscoveryDate: displayOrNotRecorded(finding.discoveryDate),
      displayVerificationNotes: displayOrNotRecorded(finding.verificationNotes),
      effectiveStatusLabel:
        finding.status === 'Verified Fixed' && !qualifyingRetest
          ? 'Verified Fixed (Unverified — missing retest evidence)'
          : finding.status,
      hasEffectiveFixVerification,
      qualifyingRetestId: qualifyingRetest ? qualifyingRetest.id : null,
      accuracyNotices: getAccuracyNotice(finding, qualifyingRetest),
      remediationPriority: getRemediationPriority(finding),
      linkedEvidenceIds: linkedEvidence.map((e) => e.id),
      linkedRetestIds: linkedRetests.map((r) => r.id),
      statusHistory,
    };
  });

  const retestResultCounts = Object.fromEntries(RETEST_RESULTS.map((r) => [r, 0]));
  const retests = retestsRaw.map((rt) => {
    retestResultCounts[rt.retestResult] = (retestResultCounts[rt.retestResult] || 0) + 1;
    return {
      ...rt,
      displayTesterNotes: displayOrNotRecorded(rt.testerNotes),
      displayOriginalRequest: displayOrNotRecorded(rt.originalRequest),
      displayOriginalResponse: displayOrNotRecorded(rt.originalResponse),
      displayRemediationPerformed: displayOrNotRecorded(rt.remediationPerformed),
      displayRetestRequest: displayOrNotRecorded(rt.retestRequest),
      displayRetestResponse: displayOrNotRecorded(rt.retestResponse),
      displayVerificationDetails: displayOrNotRecorded(rt.verificationDetails),
      displayFinalOutcome: displayOrNotRecorded(rt.finalOutcome),
      beforeEvidence: rt.beforeEvidenceId ? evidenceMap.get(rt.beforeEvidenceId) || null : null,
      afterEvidence: rt.afterEvidenceId ? evidenceMap.get(rt.afterEvidenceId) || null : null,
    };
  });

  const evidence = await Promise.all(
    evidenceRaw.map(async (ev) => ({
      ...ev,
      displayDescription: displayOrNotRecorded(ev.description),
      displayCaption: displayOrNotRecorded(ev.caption),
      asset: await loadEvidenceAsset(ev, vaultDir, options.includeEvidenceImages),
    }))
  );

  // Methodology strictly preserves original lab methodology for ASM-JUICE-001
  const isOriginal = assessment.isOriginalSeed && assessment.id === 'ASM-JUICE-001';
  const methodology = isOriginal
    ? {
        source: 'Preserved original OWASP Juice Shop assessment methodology',
        objectives: [...ASSESSMENT_OVERVIEW.objectives],
        toolsTable: ASSESSMENT_OVERVIEW.toolsTable.map((t) => ({ ...t })),
        testMatrix: ASSESSMENT_OVERVIEW.testMatrix.map((m) => ({ ...m })),
        retestPlan: [...ASSESSMENT_OVERVIEW.retestPlan],
      }
    : {
        source: 'Structured manual web application assessment workflow (no unrecorded tool runs claimed)',
        objectives: [
          'Document authorized target scope, exclusions, and engagement dates accurately.',
          'Record observed security findings with exact affected endpoints and supporting evidence.',
          'Assign CVSS v3.1, OWASP Top 10 (2021), and CWE references only where supported by recorded analysis.',
          'Require documented retest records with after-test evidence before marking findings Verified Fixed.',
        ],
        toolsTable: [],
        testMatrix: [],
        retestPlan: [
          'Preserve original pre-fix request, response, and screenshot/log evidence in the Evidence Vault.',
          'Apply remediation directly to the target application and document changes performed.',
          'Replay the original verification test and link distinct after-test evidence to a new retest record.',
          'Transition the finding to Verified Fixed only when the retest outcome is Successfully Remediated.',
        ],
      };

  const versionInfo = store.getNextReportVersion(assessment.id);
  const generatedAt = new Date().toISOString();
  const reportTitle =
    options.title || `${assessment.name} — Security Assessment Report`;

  const preparedBy =
    options.preparedBy || (isOriginal ? ASSESSMENT_OVERVIEW.metadata.preparedBy : NOT_RECORDED);

  const summary = {
    findings: findings.length,
    critical: severityCounts.Critical,
    high: severityCounts.High,
    medium: severityCounts.Medium,
    low: severityCounts.Low,
    informational: severityCounts.Informational,
    evidence: evidence.length,
    retests: retests.length,
    verifiedFixed: findings.filter((f) => f.hasEffectiveFixVerification).length,
    provisionalOrSuspected: findings.filter(
      (f) => f.confirmationState === 'Provisional' || f.confirmationState === 'Suspected'
    ).length,
    notDemonstrated: confirmationCounts['Not Demonstrated'] || 0,
  };

  // Accurate, evidence-grounded executive summary paragraphs
  const executiveParagraphs = [];
  if (assessment.description && assessment.description.trim()) {
    for (const para of assessment.description.split(/\n{2,}/)) {
      const trimmed = para.trim();
      if (trimmed) executiveParagraphs.push(trimmed);
    }
  } else {
    executiveParagraphs.push(
      `This report documents the recorded security assessment results for ${assessment.targetName} (${assessment.id}). No narrative description was recorded on the assessment record.`
    );
  }
  if (options.executiveNote) {
    executiveParagraphs.push(options.executiveNote);
  }

  const conclusionText = buildConclusionText(assessment, summary, retests);

  return {
    meta: {
      title: reportTitle,
      versionNumber: versionInfo.versionNumber,
      versionLabel: versionInfo.versionLabel,
      classificationLabel: options.classificationLabel,
      preparedBy,
      generatedAt,
      format: options.format,
      includeEvidenceImages: options.includeEvidenceImages,
      includeRetests: options.includeRetests,
      includeMethodology: options.includeMethodology,
      executiveNote: options.executiveNote,
    },
    assessment: {
      ...assessment,
      displayDescription: displayOrNotRecorded(assessment.description),
      displayScope: displayOrNotRecorded(assessment.scope),
      displayOutOfScope: displayOrNotRecorded(assessment.outOfScope),
      displayStartDate: displayOrNotRecorded(assessment.startDate),
      displayCompletionDate: displayOrNotRecorded(assessment.completionDate),
      displayTesterNotes: displayOrNotRecorded(assessment.testerNotes),
      displayLimitations: displayOrNotRecorded(assessment.limitations),
    },
    executiveParagraphs,
    limitations: assessment.limitations
      ? assessment.limitations
          .split('\n')
          .map((line) => line.trim())
          .filter(Boolean)
      : [],
    methodology,
    summary,
    severityCounts,
    statusCounts,
    confirmationCounts,
    retestResultCounts,
    findings,
    evidence,
    retests,
    conclusionText,
    disclaimer:
      'Authorized Testing & Reporting Disclaimer: This security assessment report documents only the recorded testing observations, evidence, and retesting entries stored in SentinelX at the time of generation. Unassessed endpoints, omitted authentication/authorization flows, and third-party services are out of scope unless explicitly recorded. Testing must be performed solely against systems owned by the operator or covered by explicit written authorization. Provisional, suspected, or unverified observations must not be represented as confirmed vulnerabilities or verified fixes without supporting reproducible evidence.',
  };
}

function buildConclusionText(assessment, summary, retests) {
  const parts = [];
  if (summary.findings === 0) {
    parts.push(
      `As of this report snapshot, no vulnerability findings are recorded for ${assessment.id} (${assessment.targetName}). Absence of recorded findings does not imply that the target application is free from security vulnerabilities.`
    );
  } else {
    parts.push(
      `This report records ${summary.findings} finding(s) for ${assessment.id} (${assessment.targetName}): ${summary.critical} Critical, ${summary.high} High, ${summary.medium} Medium, ${summary.low} Low, and ${summary.informational} Informational.`
    );
    if (summary.provisionalOrSuspected > 0) {
      parts.push(
        `${summary.provisionalOrSuspected} finding(s) remain Provisional or Suspected and require further validation before definitive severity classification.`
      );
    }
    if (summary.notDemonstrated > 0) {
      parts.push(
        `${summary.notDemonstrated} recorded check(s) were Not Demonstrated by the tested inputs and should not be interpreted as confirmed vulnerabilities or proof of complete protection.`
      );
    }
  }

  if (retests.length === 0) {
    parts.push(
      'No remediation retest records are currently linked to this assessment; therefore, no finding can be reported as Verified Fixed.'
    );
  } else {
    parts.push(
      `${retests.length} retest record(s) are documented, and ${summary.verifiedFixed} finding(s) meet the evidence requirement for Verified Fixed status.`
    );
  }

  if (summary.evidence === 0) {
    parts.push('No Evidence Vault items are currently linked to this assessment.');
  } else {
    parts.push(
      `${summary.evidence} Evidence Vault item(s) are referenced in Appendix A with SHA-256 integrity hashes recorded from the database.`
    );
  }

  return parts.join(' ');
}
