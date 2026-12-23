import { SEVERITIES } from '../data/classifications.js';

export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeCssString(value) {
  return String(value ?? '')
    .replace(/[\x00-\x1F\x7F]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/</g, '\\3C ')
    .replace(/>/g, '\\3E ');
}

export function safeExternalHref(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || ''));
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
  } catch {
    // Not a valid absolute URL
  }
  return null;
}

function formatBytesLabel(bytes) {
  const num = Number(bytes);
  if (!Number.isFinite(num) || num <= 0) return '0 B';
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  return `${(num / (1024 * 1024)).toFixed(2)} MB`;
}

function formatUtcTimestamp(iso) {
  if (!iso) return 'Not recorded';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return String(iso);
  return `${parsed.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

function renderMultiline(text) {
  return escapeHtml(text).replace(/\r?\n/g, '<br />');
}

function severityBadgeClass(sev) {
  const key = String(sev || '').toLowerCase();
  if (key === 'critical') return 'badge-critical';
  if (key === 'high') return 'badge-high';
  if (key === 'medium') return 'badge-medium';
  if (key === 'low') return 'badge-low';
  return 'badge-info';
}

export function generateReportHtml(data) {
  const { meta, assessment, summary, severityCounts, statusCounts, confirmationCounts } = data;
  const maxSevCount = Math.max(1, ...SEVERITIES.map((s) => Number(severityCounts[s] || 0)));

  const safeTargetUrl = safeExternalHref(assessment.targetUrl);
  const targetUrlMarkup = safeTargetUrl
    ? `<span class="mono">${escapeHtml(safeTargetUrl)}</span>`
    : escapeHtml(assessment.targetUrl || 'Not recorded');

  const docTitle = `${meta.title} (${meta.versionLabel})`;

  const severityRowsHtml = SEVERITIES.map((sev) => {
    const count = Number(severityCounts[sev] || 0);
    const pct = Math.round((count / maxSevCount) * 100);
    return `
      <div class="bar-row">
        <div class="bar-label">${escapeHtml(sev)}</div>
        <div class="bar-track">
          <div class="bar-fill ${severityBadgeClass(sev)}" style="width:${pct}%"></div>
        </div>
        <div class="bar-count">${count}</div>
      </div>`;
  }).join('');

  const summaryTableRows = data.findings.length
    ? data.findings
        .map(
          (f) => `
      <tr>
        <td class="mono nowrap">${escapeHtml(f.id)}</td>
        <td><strong>${escapeHtml(f.title)}</strong><div class="muted small">${escapeHtml(f.displayEndpoint)}</div></td>
        <td><span class="sev-badge ${severityBadgeClass(f.severity)}">${escapeHtml(f.severity)}</span></td>
        <td>${escapeHtml(f.displayCvssScore)}</td>
        <td>${escapeHtml(f.confirmationState)}</td>
        <td>${escapeHtml(f.effectiveStatusLabel)}</td>
      </tr>`
        )
        .join('')
    : `<tr><td colspan="6" class="empty-cell">No vulnerability findings recorded for this assessment.</td></tr>`;

  const detailedFindingsHtml = data.findings.length
    ? data.findings
        .map((f) => {
          const noticesHtml = f.accuracyNotices.length
            ? `<div class="callout-warn">${f.accuracyNotices.map((n) => `<div>${escapeHtml(n)}</div>`).join('')}</div>`
            : '';

          const historyHtml = f.statusHistory.length
            ? `<table class="sub-table">
                <thead><tr><th>Date</th><th>Transition</th><th>Retest Ref</th><th>Notes</th></tr></thead>
                <tbody>
                  ${f.statusHistory
                    .map(
                      (h) => `<tr>
                        <td class="mono nowrap">${escapeHtml(formatUtcTimestamp(h.createdAt))}</td>
                        <td>${escapeHtml(h.previousStatus ? `${h.previousStatus} → ${h.newStatus}` : `Initial: ${h.newStatus}`)}</td>
                        <td class="mono">${escapeHtml(h.retestId || 'Not recorded')}</td>
                        <td>${escapeHtml(h.verificationNotes || 'Not recorded')}</td>
                      </tr>`
                    )
                    .join('')}
                </tbody>
              </table>`
            : `<p class="muted small">Not recorded</p>`;

          return `
      <article class="finding-card">
        <div class="finding-head">
          <div>
            <div class="finding-id mono">${escapeHtml(f.id)} · ${escapeHtml(f.category)}</div>
            <h3 class="finding-title">${escapeHtml(f.title)}</h3>
          </div>
          <div class="finding-badges">
            <span class="sev-badge ${severityBadgeClass(f.severity)}">${escapeHtml(f.severity)}</span>
            <span class="state-chip">${escapeHtml(f.confirmationState)}</span>
          </div>
        </div>
        ${noticesHtml}
        <table class="meta-grid-table">
          <tbody>
            <tr>
              <th>Affected Endpoint</th><td class="mono">${escapeHtml(f.displayEndpoint)}</td>
              <th>Status</th><td>${escapeHtml(f.effectiveStatusLabel)}</td>
            </tr>
            <tr>
              <th>CVSS Base Score</th><td class="mono">${escapeHtml(f.displayCvssScore)}${f.cvssVersion ? ` (v${escapeHtml(f.displayCvssVersion)})` : ''}</td>
              <th>Confidence</th><td>${escapeHtml(f.confidence || 'Not recorded')}</td>
            </tr>
            <tr>
              <th>CVSS Vector</th><td class="mono" colspan="3">${escapeHtml(f.displayCvssVector)}</td>
            </tr>
            <tr>
              <th>OWASP Classification</th><td>${escapeHtml(f.displayOwasp)}</td>
              <th>CWE Reference</th><td>${escapeHtml(f.displayCwe)}</td>
            </tr>
            <tr>
              <th>Discovery Date</th><td class="mono">${escapeHtml(f.displayDiscoveryDate)}</td>
              <th>Linked Evidence / Retests</th>
              <td class="mono">${escapeHtml(f.linkedEvidenceIds.length ? f.linkedEvidenceIds.join(', ') : 'None')} | ${escapeHtml(f.linkedRetestIds.length ? f.linkedRetestIds.join(', ') : 'None')}</td>
            </tr>
          </tbody>
        </table>
        <div class="finding-section">
          <h4>Description</h4>
          <p>${renderMultiline(f.displayDescription)}</p>
        </div>
        <div class="finding-section">
          <h4>Evidence Reference</h4>
          <p>${renderMultiline(f.displayEvidenceRef)}</p>
        </div>
        <div class="finding-section">
          <h4>Reproduction Steps</h4>
          <div class="pre-block">${escapeHtml(f.displayReproduction)}</div>
        </div>
        <div class="finding-section">
          <h4>Technical Impact</h4>
          <p>${renderMultiline(f.displayImpact)}</p>
        </div>
        <div class="finding-section">
          <h4>Remediation Recommendation</h4>
          <p>${renderMultiline(f.displayRemediation)}</p>
        </div>
        <div class="finding-section">
          <h4>Verification Notes</h4>
          <p>${renderMultiline(f.displayVerificationNotes)}</p>
        </div>
        <div class="finding-section">
          <h4>Status History</h4>
          ${historyHtml}
        </div>
      </article>`;
        })
        .join('')
    : `<div class="callout-neutral">No vulnerability findings are recorded for this assessment. Absence of recorded findings does not guarantee the absence of vulnerabilities.</div>`;

  const methodologyHtml = meta.includeMethodology
    ? `
    <section class="page-section page-break">
      <h2>3. Testing Methodology</h2>
      <p class="muted small">Source: ${escapeHtml(data.methodology.source)}</p>
      <h3>Assessment Objectives</h3>
      <ol class="clean-list">
        ${data.methodology.objectives.map((item) => `<li>${escapeHtml(item)}</li>`).join('')}
      </ol>
      ${
        data.methodology.toolsTable.length
          ? `<h3>Tools &amp; Environment</h3>
             <table>
               <thead><tr><th>Tool / Component</th><th>Purpose</th></tr></thead>
               <tbody>
                 ${data.methodology.toolsTable
                   .map(
                     (row) =>
                       `<tr><td><strong>${escapeHtml(row.tool)}</strong></td><td>${escapeHtml(row.purpose)}</td></tr>`
                   )
                   .join('')}
               </tbody>
             </table>`
          : `<p class="muted small">Specific tool inventory: Not recorded for this assessment.</p>`
      }
      ${
        data.methodology.testMatrix.length
          ? `<h3>Recorded Test Cases Matrix</h3>
             <table>
               <thead><tr><th>Test Input</th><th>Observed Response</th><th>Interpretation</th></tr></thead>
               <tbody>
                 ${data.methodology.testMatrix
                   .map(
                     (row) =>
                       `<tr><td class="mono">${escapeHtml(row.test)}</td><td>${escapeHtml(row.observedResponse)}</td><td>${escapeHtml(row.interpretation)}</td></tr>`
                   )
                   .join('')}
               </tbody>
             </table>`
          : ''
      }
      <h3>Remediation &amp; Retest Protocol</h3>
      <ol class="clean-list">
        ${data.methodology.retestPlan.map((item) => `<li>${escapeHtml(item)}</li>`).join('')}
      </ol>
    </section>`
    : '';

  const evidenceHtml = data.evidence.length
    ? data.evidence
        .map((ev) => {
          let mediaMarkup = '';
          if (ev.asset.embeddedType === 'image') {
            mediaMarkup = `<figure class="ev-figure"><img src="${ev.asset.dataUri}" alt="${escapeHtml(ev.title)}" /><figcaption>${escapeHtml(ev.displayCaption)}</figcaption></figure>`;
          } else if (ev.asset.embeddedType === 'text') {
            mediaMarkup = `<div class="pre-block">${escapeHtml(ev.asset.textExcerpt)}</div>${ev.asset.note ? `<p class="muted small">${escapeHtml(ev.asset.note)}</p>` : ''}`;
          } else {
            mediaMarkup = `<p class="muted small">${escapeHtml(ev.asset.note || 'Inline preview not embedded.')}</p>`;
          }

          return `
      <article class="evidence-card">
        <div class="finding-head">
          <div>
            <div class="finding-id mono">${escapeHtml(ev.id)} · ${escapeHtml(ev.category)} · ${escapeHtml(ev.storageSource === 'imported' ? 'Preserved Original' : 'Vault Upload')}</div>
            <h3>${escapeHtml(ev.title)}</h3>
          </div>
          <span class="state-chip mono">${escapeHtml(ev.mimeType)} · ${escapeHtml(formatBytesLabel(ev.fileSize))}</span>
        </div>
        <table class="meta-grid-table">
          <tbody>
            <tr><th>Original Filename</th><td class="mono">${escapeHtml(ev.originalFilename)}</td><th>Uploaded</th><td class="mono">${escapeHtml(formatUtcTimestamp(ev.createdAt))}</td></tr>
            <tr><th>Linked Assessment</th><td class="mono">${escapeHtml(ev.assessmentId || 'Not recorded')}</td><th>Linked Finding / Retest</th><td class="mono">${escapeHtml(ev.findingId || 'None')} / ${escapeHtml(ev.retestId || 'None')}</td></tr>
            <tr><th>SHA-256 Digest</th><td class="mono hash-break" colspan="3">${escapeHtml(ev.sha256Hash)}</td></tr>
          </tbody>
        </table>
        <p>${renderMultiline(ev.displayDescription)}</p>
        ${mediaMarkup}
      </article>`;
        })
        .join('')
    : `<div class="callout-neutral">No Evidence Vault items are linked to this assessment.</div>`;

  const retestsHtml = meta.includeRetests
    ? `
    <section class="page-section page-break">
      <h2>${meta.includeMethodology ? '7' : '6'}. Retesting Results</h2>
      ${
        data.retests.length
          ? `<div class="stat-strip">
               <div><span class="stat-num">${data.retests.length}</span><span class="stat-lbl">Total Retests</span></div>
               <div><span class="stat-num">${data.retestResultCounts['Successfully Remediated'] || 0}</span><span class="stat-lbl">Successfully Remediated</span></div>
               <div><span class="stat-num">${data.retestResultCounts['Partially Remediated'] || 0}</span><span class="stat-lbl">Partially Remediated</span></div>
               <div><span class="stat-num">${data.retestResultCounts['Vulnerability Still Present'] || 0}</span><span class="stat-lbl">Still Present</span></div>
               <div><span class="stat-num">${data.retestResultCounts.Inconclusive || 0}</span><span class="stat-lbl">Inconclusive</span></div>
             </div>
             ${data.retests
               .map(
                 (rt) => `
             <article class="retest-card">
               <div class="finding-head">
                 <div>
                   <div class="finding-id mono">${escapeHtml(rt.id)} · Finding ${escapeHtml(rt.findingId)}</div>
                   <h3>${escapeHtml(rt.findingTitle || rt.findingId)}</h3>
                 </div>
                 <span class="state-chip">${escapeHtml(rt.retestResult)}</span>
               </div>
               <table class="meta-grid-table">
                 <tbody>
                   <tr><th>Retest Date</th><td class="mono">${escapeHtml(rt.retestDate || 'Not recorded')}</td><th>Status Change</th><td>${escapeHtml(rt.originalStatus)} → ${escapeHtml(rt.appliedStatus || 'No change applied')}</td></tr>
                   <tr><th>Before Evidence</th><td class="mono">${escapeHtml(rt.beforeEvidenceId || 'Not recorded')}</td><th>After Evidence</th><td class="mono">${escapeHtml(rt.afterEvidenceId || 'Not recorded')}</td></tr>
                 </tbody>
               </table>
               <div class="finding-section"><h4>Remediation Performed</h4><p>${renderMultiline(rt.displayRemediationPerformed)}</p></div>
               <div class="compare-cols">
                 <div>
                   <h4>Before Fix — Original Request / Response</h4>
                   <div class="pre-block">${escapeHtml(rt.displayOriginalRequest)}</div>
                   <div class="pre-block mt-xs">${escapeHtml(rt.displayOriginalResponse)}</div>
                 </div>
                 <div>
                   <h4>After Fix — Retest Request / Response</h4>
                   <div class="pre-block">${escapeHtml(rt.displayRetestRequest)}</div>
                   <div class="pre-block mt-xs">${escapeHtml(rt.displayRetestResponse)}</div>
                 </div>
               </div>
               <div class="finding-section"><h4>Verification Details</h4><p>${renderMultiline(rt.displayVerificationDetails)}</p></div>
               <div class="finding-section"><h4>Final Outcome &amp; Notes</h4><p>${renderMultiline(rt.displayFinalOutcome)} — ${renderMultiline(rt.displayTesterNotes)}</p></div>
             </article>`
               )
               .join('')}`
          : `<div class="callout-neutral">No remediation retest records are recorded for this assessment. Findings remain open or provisional until verified by documented retest evidence.</div>`
      }
    </section>`
    : '';

  const remediationRows = data.findings.length
    ? data.findings
        .map(
          (f) => `
      <tr>
        <td class="mono nowrap">${escapeHtml(f.id)}</td>
        <td><strong>${escapeHtml(f.title)}</strong></td>
        <td class="nowrap">${escapeHtml(f.remediationPriority)}</td>
        <td>${renderMultiline(f.displayRemediation)}</td>
      </tr>`
        )
        .join('')
    : `<tr><td colspan="4" class="empty-cell">No remediation actions recorded because no findings exist for this assessment.</td></tr>`;

  const secExec = 1;
  const secScope = 2;
  const secSummary = meta.includeMethodology ? 4 : 3;
  const secDetails = meta.includeMethodology ? 5 : 4;
  const secEvidence = meta.includeMethodology ? 6 : 5;
  const secRemediation = (meta.includeMethodology ? 6 : 5) + (meta.includeRetests ? 2 : 1);
  const secConclusion = secRemediation + 1;

  const limitationsHtml = data.limitations.length
    ? `<ul class="clean-list">${data.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>`
    : `<p class="muted">Not recorded</p>`;

  const tocItems = [
    'Executive Summary',
    'Assessment Scope &amp; Limitations',
    ...(meta.includeMethodology ? ['Testing Methodology'] : []),
    'Findings Summary &amp; Severity Counts',
    'Detailed Vulnerability Findings',
    'Evidence Appendix',
    ...(meta.includeRetests ? ['Retesting Results'] : []),
    'Remediation Recommendations',
    'Final Conclusion &amp; Disclaimer',
  ];

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>${escapeHtml(docTitle)}</title>
<style>
  @page {
    size: A4 portrait;
    margin: 20mm 16mm 20mm 16mm;
    @top-left {
      content: "SENTINELX SECURITY ASSESSMENT REPORT";
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 7.5pt;
      letter-spacing: 0.08em;
      color: #64748b;
    }
    @top-right {
      content: "${escapeCssString(assessment.id)} · ${escapeCssString(meta.versionLabel)}";
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 7.5pt;
      color: #64748b;
    }
    @bottom-left {
      content: "${escapeCssString(meta.classificationLabel)}";
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 7.5pt;
      color: #64748b;
    }
    @bottom-right {
      content: "Page " counter(page) " of " counter(pages);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 7.5pt;
      color: #475569;
    }
  }
  @page :first {
    margin: 0;
    @top-left { content: none; }
    @top-right { content: none; }
    @bottom-left { content: none; }
    @bottom-right { content: none; }
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    font-size: 9.8pt;
    line-height: 1.5;
    color: #0f172a;
    background: #eef2ff;
  }
  .report-shell {
    max-width: 210mm;
    margin: 0 auto;
    background: #ffffff;
    box-shadow: 0 24px 60px rgba(15, 23, 42, 0.14);
  }
  .cover-page {
    min-height: 270mm;
    padding: 26mm 20mm 22mm;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    color: #f8fafc;
    background: linear-gradient(145deg, #0b1120 0%, #1e1b4b 48%, #0c4a6e 100%);
    position: relative;
    overflow: hidden;
  }
  .cover-accent {
    position: absolute;
    inset: -20% -15% auto auto;
    width: 140mm;
    height: 140mm;
    border-radius: 50%;
    background: radial-gradient(circle, rgba(56, 189, 248, 0.28), rgba(99, 102, 241, 0.18) 45%, transparent 72%);
    pointer-events: none;
  }
  .cover-brand {
    font-size: 11pt;
    font-weight: 700;
    letter-spacing: 0.18em;
    text-transform: uppercase;
    color: #7dd3fc;
    position: relative;
    z-index: 1;
  }
  .cover-title-block {
    margin: 18mm 0;
    position: relative;
    z-index: 1;
  }
  .cover-kicker {
    display: inline-block;
    padding: 4px 12px;
    border-radius: 999px;
    border: 1px solid rgba(125, 211, 252, 0.45);
    background: rgba(56, 189, 248, 0.12);
    font-size: 8.5pt;
    font-weight: 600;
    color: #bae6fd;
    margin-bottom: 14px;
  }
  .cover-title {
    margin: 0;
    font-size: 27pt;
    font-weight: 800;
    line-height: 1.15;
    letter-spacing: -0.02em;
    color: #ffffff;
  }
  .cover-subtitle {
    margin: 12px 0 0;
    font-size: 12.5pt;
    color: #cbd5e1;
  }
  .cover-meta-card {
    position: relative;
    z-index: 1;
    border: 1px solid rgba(255, 255, 255, 0.22);
    border-radius: 14px;
    background: rgba(15, 23, 42, 0.46);
    padding: 18px 20px;
  }
  .cover-meta-grid {
    width: 100%;
    border-collapse: collapse;
    margin: 0;
  }
  .cover-meta-grid tbody tr:nth-child(even) {
    background: transparent;
  }
  .cover-meta-grid td {
    border: 0;
    border-bottom: 1px solid rgba(255, 255, 255, 0.12);
    padding: 7px 10px 7px 0;
    font-size: 9.2pt;
    color: #f1f5f9;
    vertical-align: top;
  }
  .cover-meta-grid tr:last-child td { border-bottom: 0; }
  .cover-meta-grid td.meta-k {
    width: 34%;
    color: #94a3b8;
    font-weight: 600;
  }
  .cover-footer {
    position: relative;
    z-index: 1;
    margin-top: 14mm;
    padding-top: 10px;
    border-top: 1px solid rgba(255, 255, 255, 0.2);
    display: flex;
    justify-content: space-between;
    font-size: 8.5pt;
    color: #cbd5e1;
  }
  .page-section {
    padding: 14mm 16mm;
  }
  .page-break {
    break-before: page;
    page-break-before: always;
  }
  h2 {
    margin: 0 0 12px;
    font-size: 16pt;
    font-weight: 800;
    color: #1e1b4b;
    padding-bottom: 6px;
    border-bottom: 2px solid #4f46e5;
  }
  h3 {
    margin: 14px 0 8px;
    font-size: 11.5pt;
    font-weight: 700;
    color: #0f172a;
  }
  h4 {
    margin: 10px 0 4px;
    font-size: 9pt;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #475569;
  }
  p { margin: 0 0 9px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace; font-size: 8.4pt; }
  .muted { color: #64748b; }
  .small { font-size: 8.4pt; }
  .nowrap { white-space: nowrap; }
  .hash-break { word-break: break-all; }
  .mt-xs { margin-top: 6px; }
  .toc-list {
    margin: 10px 0 0;
    padding-left: 20px;
    columns: 2;
    column-gap: 24px;
    font-size: 9.4pt;
    color: #334155;
  }
  .toc-list li { margin-bottom: 6px; break-inside: avoid; }
  .stat-strip {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(95px, 1fr));
    gap: 10px;
    margin: 12px 0 16px;
    padding: 12px;
    border-radius: 12px;
    background: linear-gradient(135deg, #f8fafc, #eef2ff);
    border: 1px solid #cbd5e1;
    break-inside: avoid;
  }
  .stat-strip > div {
    text-align: center;
    padding: 4px 6px;
  }
  .stat-num {
    display: block;
    font-size: 18pt;
    font-weight: 800;
    color: #1e1b4b;
    line-height: 1.1;
  }
  .stat-lbl {
    display: block;
    font-size: 7.5pt;
    font-weight: 600;
    color: #475569;
    margin-top: 2px;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    margin: 10px 0 14px;
    font-size: 8.7pt;
  }
  th, td {
    border: 1px solid #cbd5e1;
    padding: 7px 9px;
    text-align: left;
    vertical-align: top;
  }
  thead th {
    background: #1e293b;
    color: #f8fafc;
    font-weight: 600;
    font-size: 8.2pt;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }
  tbody tr:nth-child(even) { background: #f8fafc; }
  .meta-grid-table th {
    width: 18%;
    background: #f1f5f9;
    color: #334155;
    font-weight: 600;
    font-size: 8pt;
  }
  .sub-table { margin-top: 6px; font-size: 8.2pt; }
  .empty-cell { text-align: center; color: #64748b; padding: 14px; font-style: italic; }
  .bar-chart { margin: 12px 0 16px; display: flex; flex-direction: column; gap: 7px; break-inside: avoid; }
  .bar-row { display: grid; grid-template-columns: 95px 1fr 34px; gap: 10px; align-items: center; font-size: 8.8pt; }
  .bar-label { font-weight: 600; color: #334155; }
  .bar-track { height: 11px; border-radius: 999px; background: #e2e8f0; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 999px; }
  .bar-count { text-align: right; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 700; }
  .sev-badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 7.8pt;
    font-weight: 700;
    color: #ffffff;
    white-space: nowrap;
  }
  .badge-critical { background: #e11d48; }
  .badge-high { background: #ea580c; }
  .badge-medium { background: #d97706; }
  .badge-low { background: #0284c7; }
  .badge-info { background: #4f46e5; }
  .state-chip {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 7.8pt;
    font-weight: 600;
    color: #1e293b;
    background: #e2e8f0;
    white-space: nowrap;
  }
  .finding-card, .evidence-card, .retest-card {
    border: 1px solid #cbd5e1;
    border-radius: 10px;
    padding: 14px 16px;
    margin: 0 0 16px;
    background: #ffffff;
    break-inside: avoid;
  }
  .finding-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    margin-bottom: 8px;
  }
  .finding-id { color: #4f46e5; font-weight: 700; font-size: 8.2pt; }
  .finding-title { margin: 2px 0 0; font-size: 12.2pt; }
  .finding-badges { display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
  .finding-section { margin-top: 8px; }
  .pre-block {
    background: #0f172a;
    color: #e2e8f0;
    border-radius: 6px;
    padding: 9px 11px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 7.9pt;
    line-height: 1.45;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .callout-warn {
    padding: 9px 12px;
    margin: 8px 0;
    border-radius: 6px;
    background: #fffbeb;
    border-left: 4px solid #d97706;
    color: #78350f;
    font-size: 8.5pt;
    font-weight: 600;
  }
  .callout-neutral {
    padding: 11px 14px;
    margin: 10px 0;
    border-radius: 8px;
    background: #f1f5f9;
    border-left: 4px solid #4f46e5;
    color: #334155;
    font-size: 9pt;
  }
  .live-rerender-banner {
    padding: 12px 16mm;
    background: #fffbeb;
    border-bottom: 2px solid #d97706;
    color: #78350f;
    font-size: 8.8pt;
    line-height: 1.45;
  }
  .live-rerender-banner strong {
    display: block;
    font-size: 9pt;
    letter-spacing: 0.02em;
    color: #92400e;
    margin-bottom: 2px;
  }
  .compare-cols {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
    margin-top: 8px;
  }
  .ev-figure {
    margin: 10px 0 0;
    padding: 8px;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    background: #f8fafc;
    text-align: center;
  }
  .ev-figure img {
    max-width: 100%;
    max-height: 110mm;
    height: auto;
    border-radius: 4px;
  }
  .ev-figure figcaption {
    margin-top: 6px;
    font-size: 8pt;
    color: #475569;
  }
  .clean-list { margin: 8px 0 12px; padding-left: 20px; }
  .clean-list li { margin-bottom: 5px; }
  .disclaimer-box {
    margin-top: 16px;
    padding: 14px 16px;
    border-radius: 8px;
    background: #f8fafc;
    border: 1px solid #94a3b8;
    font-size: 8.6pt;
    color: #334155;
    break-inside: avoid;
  }
  .screen-only-footer {
    padding: 12px 16mm 18px;
    font-size: 8pt;
    color: #64748b;
    display: flex;
    justify-content: space-between;
    border-top: 1px solid #e2e8f0;
  }
  @media print {
    html, body { background: #ffffff; }
    .report-shell { max-width: none; box-shadow: none; }
    .cover-page { min-height: 296mm; }
    .page-section { padding: 4mm 0; }
    .screen-only-footer { display: none; }
    a { color: inherit; text-decoration: none; }
  }
</style>
</head>
<body>
  <div class="report-shell">
    ${
      meta.isLiveReRender
        ? `<div class="live-rerender-banner" role="alert">
      <strong>LIVE RE-RENDER — NOT AN IMMUTABLE HISTORICAL SNAPSHOT</strong>
      This HTML preview was rebuilt live from the current SQLite database records${meta.reRenderedAt ? ` on ${escapeHtml(formatUtcTimestamp(meta.reRenderedAt))}` : ''} and may differ from the originally generated, SHA-256-verified archived PDF${meta.livePreviewReportId ? ` (${escapeHtml(meta.livePreviewReportId)} · ${escapeHtml(meta.versionLabel)})` : ''}. Download and verify the archived PDF for exact historical integrity.
    </div>`
        : ''
    }
    <!-- COVER PAGE -->
    <section class="cover-page">
      <div class="cover-accent"></div>
      <div class="cover-brand">SentinelX · Web Application Security Lab</div>
      <div class="cover-title-block">
        <div class="cover-kicker">${escapeHtml(meta.classificationLabel)}</div>
        <h1 class="cover-title">${escapeHtml(meta.title)}</h1>
        <p class="cover-subtitle">${escapeHtml(assessment.targetName)} · ${escapeHtml(meta.versionLabel)}</p>
      </div>
      <div class="cover-meta-card">
        <table class="cover-meta-grid">
          <tbody>
            <tr><td class="meta-k">Assessment Reference</td><td class="mono">${escapeHtml(assessment.id)}</td></tr>
            <tr><td class="meta-k">Target URL</td><td>${targetUrlMarkup}</td></tr>
            <tr><td class="meta-k">Assessment Status</td><td>${escapeHtml(assessment.status)}</td></tr>
            <tr><td class="meta-k">Authorization Confirmed</td><td>${assessment.authorizationConfirmed ? 'Yes — explicitly recorded' : 'No'}</td></tr>
            <tr><td class="meta-k">Assessment Period</td><td class="mono">${escapeHtml(assessment.displayStartDate)} to ${escapeHtml(assessment.displayCompletionDate)}</td></tr>
            <tr><td class="meta-k">Prepared By</td><td>${escapeHtml(meta.preparedBy)}</td></tr>
            <tr><td class="meta-k">Report Version</td><td class="mono">${escapeHtml(meta.versionLabel)}</td></tr>
            <tr><td class="meta-k">Generated On</td><td class="mono">${escapeHtml(formatUtcTimestamp(meta.generatedAt))}</td></tr>
          </tbody>
        </table>
      </div>
      <div class="cover-footer">
        <span>Data Source: SentinelX SQLite Assessment Store</span>
        <span>Authorized Local Testing Only</span>
      </div>
    </section>

    <!-- DOCUMENT CONTROL & EXECUTIVE SUMMARY -->
    <section class="page-section page-break">
      <h2>Document Control &amp; Contents</h2>
      <ol class="toc-list">
        ${tocItems.map((item) => `<li>${item}</li>`).join('')}
      </ol>
      <div class="stat-strip">
        <div><span class="stat-num">${summary.findings}</span><span class="stat-lbl">Total Findings</span></div>
        <div><span class="stat-num">${summary.critical}</span><span class="stat-lbl">Critical</span></div>
        <div><span class="stat-num">${summary.high}</span><span class="stat-lbl">High</span></div>
        <div><span class="stat-num">${summary.medium}</span><span class="stat-lbl">Medium</span></div>
        <div><span class="stat-num">${summary.low}</span><span class="stat-lbl">Low</span></div>
        <div><span class="stat-num">${summary.informational}</span><span class="stat-lbl">Info</span></div>
      </div>

      <h2>${secExec}. Executive Summary</h2>
      ${data.executiveParagraphs.map((p) => `<p>${renderMultiline(p)}</p>`).join('')}

      <div class="page-section-inner">
        <h2>${secScope}. Assessment Scope &amp; Limitations</h2>
        <table class="meta-grid-table">
          <tbody>
            <tr><th>In Scope</th><td>${renderMultiline(assessment.displayScope)}</td></tr>
            <tr><th>Out of Scope</th><td>${renderMultiline(assessment.displayOutOfScope)}</td></tr>
            <tr><th>Tester Notes</th><td>${renderMultiline(assessment.displayTesterNotes)}</td></tr>
          </tbody>
        </table>
        <h3>Recorded Limitations</h3>
        ${limitationsHtml}
      </div>
    </section>

    ${methodologyHtml}

    <!-- FINDINGS SUMMARY -->
    <section class="page-section page-break">
      <h2>${secSummary}. Findings Summary &amp; Severity Counts</h2>
      <p>Totals below are computed directly from the SentinelX SQLite database for assessment <strong class="mono">${escapeHtml(assessment.id)}</strong>. No findings, scores, or verification states have been inferred or fabricated.</p>
      <div class="bar-chart">
        ${severityRowsHtml}
      </div>
      <table>
        <thead>
          <tr><th>Status Distribution</th><th>Count</th><th>Confirmation Distribution</th><th>Count</th></tr>
        </thead>
        <tbody>
          <tr><td>Open</td><td class="mono">${statusCounts.Open || 0}</td><td>Confirmed</td><td class="mono">${confirmationCounts.Confirmed || 0}</td></tr>
          <tr><td>In Remediation</td><td class="mono">${statusCounts['In Remediation'] || 0}</td><td>Provisional</td><td class="mono">${confirmationCounts.Provisional || 0}</td></tr>
          <tr><td>Retest Pending</td><td class="mono">${statusCounts['Retest Pending'] || 0}</td><td>Suspected</td><td class="mono">${confirmationCounts.Suspected || 0}</td></tr>
          <tr><td>Verified Fixed (DB status / Verified w/ evidence)</td><td class="mono">${statusCounts['Verified Fixed'] || 0} / ${summary.verifiedFixed}</td><td>Not Demonstrated</td><td class="mono">${confirmationCounts['Not Demonstrated'] || 0}</td></tr>
        </tbody>
      </table>
      <h3>Findings Register</h3>
      <table>
        <thead>
          <tr><th>ID</th><th>Title &amp; Endpoint</th><th>Severity</th><th>CVSS</th><th>Confirmation</th><th>Status</th></tr>
        </thead>
        <tbody>
          ${summaryTableRows}
        </tbody>
      </table>
    </section>

    <!-- DETAILED FINDINGS -->
    <section class="page-section page-break">
      <h2>${secDetails}. Detailed Vulnerability Findings</h2>
      ${detailedFindingsHtml}
    </section>

    <!-- EVIDENCE APPENDIX -->
    <section class="page-section page-break">
      <h2>${secEvidence}. Evidence Appendix</h2>
      <p>All evidence metadata and SHA-256 digests below reflect the actual records stored in the SentinelX Evidence Vault at report generation time (${summary.evidence} linked item(s)).</p>
      ${evidenceHtml}
    </section>

    ${retestsHtml}

    <!-- REMEDIATION & CONCLUSION -->
    <section class="page-section page-break">
      <h2>${secRemediation}. Remediation Recommendations</h2>
      <table>
        <thead>
          <tr><th>ID</th><th>Finding</th><th>Priority</th><th>Recorded Remediation Guidance</th></tr>
        </thead>
        <tbody>
          ${remediationRows}
        </tbody>
      </table>

      <h2>${secConclusion}. Final Conclusion &amp; Disclaimer</h2>
      <p>${renderMultiline(data.conclusionText)}</p>
      <div class="disclaimer-box">
        <strong>${escapeHtml(data.disclaimer)}</strong>
      </div>
    </section>

    <div class="screen-only-footer">
      <span>${escapeHtml(meta.classificationLabel)} · ${escapeHtml(assessment.id)} · ${escapeHtml(meta.versionLabel)}</span>
      <span>Generated ${escapeHtml(formatUtcTimestamp(meta.generatedAt))}</span>
    </div>
  </div>
</body>
</html>`;
}
