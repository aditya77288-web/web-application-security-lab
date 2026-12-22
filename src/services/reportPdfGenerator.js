import zlib from 'node:zlib';
import PDFDocument from 'pdfkit';
import { SEVERITIES } from '../data/classifications.js';

function isValidPngForPdf(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 33) return false;
  if (
    buf[0] !== 0x89 ||
    buf[1] !== 0x50 ||
    buf[2] !== 0x4e ||
    buf[3] !== 0x47 ||
    buf[4] !== 0x0d ||
    buf[5] !== 0x0a ||
    buf[6] !== 0x1a ||
    buf[7] !== 0x0a
  ) {
    return false;
  }
  let offset = 8;
  const idat = [];
  let hasIhdr = false;
  let hasIend = false;
  while (offset + 8 <= buf.length) {
    const len = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const dataStart = offset + 8;
    const dataEnd = dataStart + len;
    if (dataEnd + 4 > buf.length) return false;
    if (type === 'IHDR') hasIhdr = len === 13;
    if (type === 'IDAT') idat.push(buf.subarray(dataStart, dataEnd));
    if (type === 'IEND') {
      hasIend = true;
      break;
    }
    offset = dataEnd + 4;
  }
  if (!hasIhdr || !hasIend || !idat.length) return false;
  try {
    zlib.inflateSync(Buffer.concat(idat));
    return true;
  } catch {
    return false;
  }
}

const PAGE_W = 595.28; // A4 portrait pt
const PAGE_H = 841.89;
const MARGIN_X = 46;
const MARGIN_TOP = 58;
const MARGIN_BOTTOM = 54;
const CONTENT_W = PAGE_W - MARGIN_X * 2;

const COLORS = {
  ink: '#0f172a',
  body: '#334155',
  muted: '#64748b',
  line: '#cbd5e1',
  surface: '#f8fafc',
  tint: '#eef2ff',
  dark: '#0b1120',
  indigo: '#4f46e5',
  blue: '#2563eb',
  cyan: '#0891b2',
  warnBg: '#fffbeb',
  warnBorder: '#d97706',
  warnText: '#78350f',
  sev: {
    Critical: '#e11d48',
    High: '#ea580c',
    Medium: '#d97706',
    Low: '#0284c7',
    Informational: '#4f46e5',
  },
};

function safePdfText(value) {
  return String(value ?? '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/[\u2014]/g, '--')
    .replace(/[\u2013]/g, '-')
    .replace(/[\u2192]/g, '->')
    .replace(/[\u00B7\u2022]/g, '|')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/[^\x0A\x20-\x7E\xA0-\xFF]/g, '?');
}

function formatUtc(iso) {
  if (!iso) return 'Not recorded';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return safePdfText(iso);
  return `${parsed.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

function formatBytesLabel(bytes) {
  const num = Number(bytes);
  if (!Number.isFinite(num) || num <= 0) return '0 B';
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  return `${(num / (1024 * 1024)).toFixed(2)} MB`;
}

function ensureSpace(doc, neededHeight) {
  const bottomLimit = PAGE_H - MARGIN_BOTTOM;
  if (doc.y + neededHeight > bottomLimit) {
    doc.addPage();
  }
}

function drawSectionHeader(doc, text) {
  ensureSpace(doc, 46);
  doc.moveDown(0.3);
  doc
    .fillColor(COLORS.indigo)
    .font('Helvetica-Bold')
    .fontSize(14.5)
    .text(safePdfText(text), MARGIN_X, doc.y, { width: CONTENT_W });
  const lineY = doc.y + 3;
  doc
    .moveTo(MARGIN_X, lineY)
    .lineTo(MARGIN_X + CONTENT_W, lineY)
    .strokeColor(COLORS.indigo)
    .lineWidth(1.5)
    .stroke();
  doc.y = lineY + 12;
  doc.fillColor(COLORS.body).font('Helvetica').fontSize(9.5);
}

function drawSubHeading(doc, text) {
  ensureSpace(doc, 26);
  doc.moveDown(0.4);
  doc
    .fillColor(COLORS.ink)
    .font('Helvetica-Bold')
    .fontSize(10.5)
    .text(safePdfText(text), MARGIN_X, doc.y, { width: CONTENT_W });
  doc.moveDown(0.25);
  doc.fillColor(COLORS.body).font('Helvetica').fontSize(9.2);
}

function drawKeyValueRow(doc, label, value, labelWidth = 135) {
  const valWidth = CONTENT_W - labelWidth - 16;
  const labelText = safePdfText(label);
  const valueText = safePdfText(value);
  doc.font('Helvetica').fontSize(8.8);
  const h = Math.max(18, doc.heightOfString(valueText, { width: valWidth }) + 10);
  ensureSpace(doc, h + 2);
  const y = doc.y;

  doc.rect(MARGIN_X, y, labelWidth, h).fillColor(COLORS.surface).fill();
  doc.rect(MARGIN_X, y, labelWidth, h).strokeColor(COLORS.line).lineWidth(0.5).stroke();
  doc.rect(MARGIN_X + labelWidth, y, CONTENT_W - labelWidth, h).fillColor('#ffffff').fill();
  doc
    .rect(MARGIN_X + labelWidth, y, CONTENT_W - labelWidth, h)
    .strokeColor(COLORS.line)
    .lineWidth(0.5)
    .stroke();

  doc
    .fillColor(COLORS.body)
    .font('Helvetica-Bold')
    .fontSize(8.2)
    .text(labelText, MARGIN_X + 7, y + 5, { width: labelWidth - 14 });
  doc
    .fillColor(COLORS.ink)
    .font('Helvetica')
    .fontSize(8.6)
    .text(valueText, MARGIN_X + labelWidth + 8, y + 5, { width: valWidth });

  doc.y = y + h;
}

function drawCodeBlock(doc, text) {
  const content = safePdfText(text);
  doc.font('Courier').fontSize(7.6);
  const textH = Math.min(260, doc.heightOfString(content, { width: CONTENT_W - 18 }) + 14);
  ensureSpace(doc, textH + 8);
  const y = doc.y;
  doc.roundedRect(MARGIN_X, y, CONTENT_W, textH, 4).fillColor('#0f172a').fill();
  doc
    .fillColor('#e2e8f0')
    .font('Courier')
    .fontSize(7.6)
    .text(content, MARGIN_X + 9, y + 7, { width: CONTENT_W - 18, height: textH - 12 });
  doc.y = y + textH + 8;
}

function drawCallout(doc, text, kind = 'neutral') {
  const content = safePdfText(text);
  doc.font('Helvetica-Bold').fontSize(8.5);
  const h = doc.heightOfString(content, { width: CONTENT_W - 24 }) + 16;
  ensureSpace(doc, h + 8);
  const y = doc.y;
  const bg = kind === 'warn' ? COLORS.warnBg : COLORS.tint;
  const border = kind === 'warn' ? COLORS.warnBorder : COLORS.indigo;
  const fg = kind === 'warn' ? COLORS.warnText : COLORS.ink;

  doc.rect(MARGIN_X, y, CONTENT_W, h).fillColor(bg).fill();
  doc.rect(MARGIN_X, y, 4, h).fillColor(border).fill();
  doc
    .fillColor(fg)
    .font('Helvetica-Bold')
    .fontSize(8.5)
    .text(content, MARGIN_X + 12, y + 8, { width: CONTENT_W - 22 });
  doc.y = y + h + 8;
}

function drawTable(doc, headers, rows, colWidths) {
  const drawHeaderRow = () => {
    const headerH = 22;
    ensureSpace(doc, headerH + 18);
    const y = doc.y;
    let x = MARGIN_X;
    headers.forEach((h, i) => {
      doc.rect(x, y, colWidths[i], headerH).fillColor('#1e293b').fill();
      doc
        .fillColor('#f8fafc')
        .font('Helvetica-Bold')
        .fontSize(7.8)
        .text(safePdfText(h), x + 5, y + 7, { width: colWidths[i] - 10 });
      x += colWidths[i];
    });
    doc.y = y + headerH;
  };

  drawHeaderRow();

  rows.forEach((cells, rowIdx) => {
    doc.font('Helvetica').fontSize(8.0);
    let maxH = 18;
    cells.forEach((cell, i) => {
      const ch = doc.heightOfString(safePdfText(cell), { width: colWidths[i] - 10 }) + 10;
      if (ch > maxH) maxH = ch;
    });
    if (doc.y + maxH > PAGE_H - MARGIN_BOTTOM) {
      doc.addPage();
      drawHeaderRow();
    }
    const y = doc.y;
    let x = MARGIN_X;
    const bg = rowIdx % 2 === 1 ? COLORS.surface : '#ffffff';
    cells.forEach((cell, i) => {
      doc.rect(x, y, colWidths[i], maxH).fillColor(bg).fill();
      doc.rect(x, y, colWidths[i], maxH).strokeColor(COLORS.line).lineWidth(0.4).stroke();
      doc
        .fillColor(COLORS.ink)
        .font('Helvetica')
        .fontSize(8.0)
        .text(safePdfText(cell), x + 5, y + 5, { width: colWidths[i] - 10 });
      x += colWidths[i];
    });
    doc.y = y + maxH;
  });
  doc.moveDown(0.5);
}

export function generateReportPdf(data) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      size: 'A4',
      margin: MARGIN_TOP,
      bufferPages: true,
      autoFirstPage: true,
      info: {
        Title: safePdfText(`${data.meta.title} (${data.meta.versionLabel})`),
        Author: safePdfText(data.meta.preparedBy),
        Subject: safePdfText(`Security Assessment Report — ${data.assessment.id}`),
        Creator: 'SentinelX Web Application Security Lab',
      },
    });

    const chunks = [];
    doc.on('data', (chunk) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const { meta, assessment, summary, severityCounts, statusCounts, confirmationCounts } = data;

    // --- COVER PAGE ---
    doc.rect(0, 0, PAGE_W, PAGE_H).fillColor(COLORS.dark).fill();
    doc.rect(0, 0, PAGE_W, 12).fillColor(COLORS.indigo).fill();
    doc.rect(PAGE_W * 0.35, 0, PAGE_W * 0.35, 12).fillColor(COLORS.blue).fill();
    doc.rect(PAGE_W * 0.7, 0, PAGE_W * 0.3, 12).fillColor(COLORS.cyan).fill();

    // Subtle geometric accent band
    doc.circle(PAGE_W - 60, 140, 170).fillColor('#1e1b4b').fill();
    doc.circle(PAGE_W - 20, 190, 90).fillColor('#0c4a6e').fill();

    doc
      .fillColor('#7dd3fc')
      .font('Helvetica-Bold')
      .fontSize(10.5)
      .text('SENTINELX | WEB APPLICATION SECURITY LAB', MARGIN_X, 68, {
        characterSpacing: 1.4,
      });

    doc
      .roundedRect(MARGIN_X, 170, 260, 24, 12)
      .fillColor('#1e293b')
      .fill();
    doc
      .fillColor('#bae6fd')
      .font('Helvetica-Bold')
      .fontSize(8.2)
      .text(safePdfText(meta.classificationLabel), MARGIN_X + 12, 177, { width: 240 });

    doc
      .fillColor('#ffffff')
      .font('Helvetica-Bold')
      .fontSize(26)
      .text(safePdfText(meta.title), MARGIN_X, 212, { width: CONTENT_W, lineGap: 4 });

    doc
      .fillColor('#cbd5e1')
      .font('Helvetica')
      .fontSize(12)
      .text(
        safePdfText(`${assessment.targetName} | ${meta.versionLabel}`),
        MARGIN_X,
        doc.y + 12,
        { width: CONTENT_W }
      );

    // Cover metadata card
    const cardY = 470;
    const cardH = 250;
    doc.roundedRect(MARGIN_X, cardY, CONTENT_W, cardH, 10).fillColor('#111827').fill();
    doc
      .roundedRect(MARGIN_X, cardY, CONTENT_W, cardH, 10)
      .strokeColor('#334155')
      .lineWidth(1)
      .stroke();

    const coverRows = [
      ['Assessment Reference', assessment.id],
      ['Target URL', assessment.targetUrl || 'Not recorded'],
      ['Assessment Status', assessment.status],
      ['Authorization Confirmed', assessment.authorizationConfirmed ? 'Yes -- explicitly recorded' : 'No'],
      ['Assessment Period', `${assessment.displayStartDate} to ${assessment.displayCompletionDate}`],
      ['Prepared By', meta.preparedBy],
      ['Report Version', meta.versionLabel],
      ['Generated On', formatUtc(meta.generatedAt)],
    ];
    let cy = cardY + 20;
    for (const [k, v] of coverRows) {
      doc
        .fillColor('#94a3b8')
        .font('Helvetica-Bold')
        .fontSize(8.5)
        .text(safePdfText(k), MARGIN_X + 20, cy, { width: 155 });
      doc
        .fillColor('#f8fafc')
        .font('Helvetica')
        .fontSize(9.0)
        .text(safePdfText(v), MARGIN_X + 180, cy, { width: CONTENT_W - 200 });
      cy += 26;
      if (k !== 'Generated On') {
        doc
          .moveTo(MARGIN_X + 20, cy - 6)
          .lineTo(MARGIN_X + CONTENT_W - 20, cy - 6)
          .strokeColor('#1e293b')
          .lineWidth(0.6)
          .stroke();
      }
    }

    doc
      .fillColor('#94a3b8')
      .font('Helvetica')
      .fontSize(8.2)
      .text(
        'Data Source: SentinelX SQLite Assessment Store  |  Authorized Local Testing Only',
        MARGIN_X,
        PAGE_H - 48,
        { width: CONTENT_W, align: 'center' }
      );

    // --- PAGE 2: EXECUTIVE SUMMARY, SCOPE & LIMITATIONS ---
    doc.addPage();
    doc.y = MARGIN_TOP;

    drawSectionHeader(doc, 'Document Summary');
    const kpiBoxes = [
      ['TOTAL FINDINGS', String(summary.findings), COLORS.indigo],
      ['CRITICAL', String(summary.critical), COLORS.sev.Critical],
      ['HIGH', String(summary.high), COLORS.sev.High],
      ['MEDIUM', String(summary.medium), COLORS.sev.Medium],
      ['LOW / INFO', `${summary.low} / ${summary.informational}`, COLORS.sev.Low],
    ];
    const boxGap = 8;
    const boxW = (CONTENT_W - boxGap * (kpiBoxes.length - 1)) / kpiBoxes.length;
    const kpiY = doc.y;
    kpiBoxes.forEach(([lbl, val, accent], idx) => {
      const bx = MARGIN_X + idx * (boxW + boxGap);
      doc.roundedRect(bx, kpiY, boxW, 50, 6).fillColor(COLORS.surface).fill();
      doc.roundedRect(bx, kpiY, boxW, 4, 2).fillColor(accent).fill();
      doc.roundedRect(bx, kpiY, boxW, 50, 6).strokeColor(COLORS.line).lineWidth(0.5).stroke();
      doc
        .fillColor(COLORS.ink)
        .font('Helvetica-Bold')
        .fontSize(15)
        .text(val, bx, kpiY + 13, { width: boxW, align: 'center' });
      doc
        .fillColor(COLORS.muted)
        .font('Helvetica-Bold')
        .fontSize(6.6)
        .text(lbl, bx, kpiY + 34, { width: boxW, align: 'center' });
    });
    doc.y = kpiY + 66;

    const secExec = 1;
    const secScope = 2;
    const secSummary = meta.includeMethodology ? 4 : 3;
    const secDetails = meta.includeMethodology ? 5 : 4;
    const secEvidence = meta.includeMethodology ? 6 : 5;
    const secRemediation = (meta.includeMethodology ? 6 : 5) + (meta.includeRetests ? 2 : 1);
    const secConclusion = secRemediation + 1;

    drawSectionHeader(doc, `${secExec}. Executive Summary`);
    for (const para of data.executiveParagraphs) {
      ensureSpace(doc, 28);
      doc
        .fillColor(COLORS.body)
        .font('Helvetica')
        .fontSize(9.4)
        .text(safePdfText(para), MARGIN_X, doc.y, { width: CONTENT_W, lineGap: 2 });
      doc.moveDown(0.5);
    }

    drawSectionHeader(doc, `${secScope}. Assessment Scope & Limitations`);
    drawKeyValueRow(doc, 'In Scope', assessment.displayScope);
    drawKeyValueRow(doc, 'Out of Scope', assessment.displayOutOfScope);
    drawKeyValueRow(doc, 'Tester Notes', assessment.displayTesterNotes);

    drawSubHeading(doc, 'Recorded Limitations');
    if (data.limitations.length) {
      for (const item of data.limitations) {
        ensureSpace(doc, 18);
        doc
          .fillColor(COLORS.body)
          .font('Helvetica')
          .fontSize(9.0)
          .text(`- ${safePdfText(item)}`, MARGIN_X + 6, doc.y, { width: CONTENT_W - 10 });
        doc.moveDown(0.18);
      }
    } else {
      doc.fillColor(COLORS.muted).font('Helvetica').fontSize(9.0).text('Not recorded', MARGIN_X, doc.y);
    }

    // --- METHODOLOGY ---
    if (meta.includeMethodology) {
      doc.addPage();
      doc.y = MARGIN_TOP;
      drawSectionHeader(doc, '3. Testing Methodology');
      doc
        .fillColor(COLORS.muted)
        .font('Helvetica-Oblique')
        .fontSize(8.5)
        .text(safePdfText(`Source: ${data.methodology.source}`), MARGIN_X, doc.y, {
          width: CONTENT_W,
        });
      doc.moveDown(0.4);

      drawSubHeading(doc, 'Assessment Objectives');
      data.methodology.objectives.forEach((obj, i) => {
        ensureSpace(doc, 18);
        doc
          .fillColor(COLORS.body)
          .font('Helvetica')
          .fontSize(9.0)
          .text(`${i + 1}. ${safePdfText(obj)}`, MARGIN_X + 6, doc.y, { width: CONTENT_W - 10 });
        doc.moveDown(0.18);
      });

      if (data.methodology.toolsTable.length) {
        drawSubHeading(doc, 'Tools & Environment');
        drawTable(
          doc,
          ['Tool / Component', 'Purpose'],
          data.methodology.toolsTable.map((t) => [t.tool, t.purpose]),
          [165, CONTENT_W - 165]
        );
      } else {
        doc.moveDown(0.3);
        doc
          .fillColor(COLORS.muted)
          .font('Helvetica')
          .fontSize(8.8)
          .text('Specific tool inventory: Not recorded for this assessment.', MARGIN_X, doc.y);
      }

      if (data.methodology.testMatrix.length) {
        drawSubHeading(doc, 'Recorded Test Cases Matrix');
        drawTable(
          doc,
          ['Test Input', 'Observed Response', 'Interpretation'],
          data.methodology.testMatrix.map((m) => [m.test, m.observedResponse, m.interpretation]),
          [155, 195, CONTENT_W - 350]
        );
      }

      drawSubHeading(doc, 'Remediation & Retest Protocol');
      data.methodology.retestPlan.forEach((step, i) => {
        ensureSpace(doc, 18);
        doc
          .fillColor(COLORS.body)
          .font('Helvetica')
          .fontSize(9.0)
          .text(`${i + 1}. ${safePdfText(step)}`, MARGIN_X + 6, doc.y, { width: CONTENT_W - 10 });
        doc.moveDown(0.18);
      });
    }

    // --- FINDINGS SUMMARY ---
    doc.addPage();
    doc.y = MARGIN_TOP;
    drawSectionHeader(doc, `${secSummary}. Findings Summary & Severity Counts`);
    doc
      .fillColor(COLORS.body)
      .font('Helvetica')
      .fontSize(9.2)
      .text(
        safePdfText(
          `Totals below are calculated directly from the SentinelX SQLite database for assessment ${assessment.id}. Missing fields are labeled "Not recorded".`
        ),
        MARGIN_X,
        doc.y,
        { width: CONTENT_W }
      );
    doc.moveDown(0.6);

    // Vector severity distribution bar chart
    const maxSev = Math.max(1, ...SEVERITIES.map((s) => Number(severityCounts[s] || 0)));
    const trackX = MARGIN_X + 95;
    const trackW = CONTENT_W - 135;
    for (const sev of SEVERITIES) {
      const cnt = Number(severityCounts[sev] || 0);
      const fillW = Math.round((cnt / maxSev) * trackW);
      ensureSpace(doc, 22);
      const y = doc.y;
      doc
        .fillColor(COLORS.ink)
        .font('Helvetica-Bold')
        .fontSize(8.8)
        .text(sev, MARGIN_X, y + 2, { width: 88 });
      doc.roundedRect(trackX, y + 2, trackW, 11, 5).fillColor('#e2e8f0').fill();
      if (fillW > 0) {
        doc.roundedRect(trackX, y + 2, Math.max(6, fillW), 11, 5).fillColor(COLORS.sev[sev]).fill();
      }
      doc
        .fillColor(COLORS.ink)
        .font('Helvetica-Bold')
        .fontSize(8.8)
        .text(String(cnt), trackX + trackW + 10, y + 2, { width: 30, align: 'right' });
      doc.y = y + 20;
    }

    doc.moveDown(0.5);
    drawTable(
      doc,
      ['Status Distribution', 'Count', 'Confirmation State', 'Count'],
      [
        ['Open', String(statusCounts.Open || 0), 'Confirmed', String(confirmationCounts.Confirmed || 0)],
        ['In Remediation', String(statusCounts['In Remediation'] || 0), 'Provisional', String(confirmationCounts.Provisional || 0)],
        ['Retest Pending', String(statusCounts['Retest Pending'] || 0), 'Suspected', String(confirmationCounts.Suspected || 0)],
        [
          'Verified Fixed (DB / w/ evidence)',
          `${statusCounts['Verified Fixed'] || 0} / ${summary.verifiedFixed}`,
          'Not Demonstrated',
          String(confirmationCounts['Not Demonstrated'] || 0),
        ],
      ],
      [185, 65, 185, CONTENT_W - 435]
    );

    drawSubHeading(doc, 'Findings Register');
    if (data.findings.length) {
      drawTable(
        doc,
        ['ID', 'Title & Endpoint', 'Severity', 'CVSS', 'Confirmation', 'Status'],
        data.findings.map((f) => [
          f.id,
          `${f.title}\n(${f.displayEndpoint})`,
          f.severity,
          f.displayCvssScore,
          f.confirmationState,
          f.effectiveStatusLabel,
        ]),
        [60, 175, 68, 42, 72, CONTENT_W - 417]
      );
    } else {
      drawCallout(
        doc,
        'No vulnerability findings are recorded for this assessment. Absence of recorded findings does not imply the target is free from vulnerabilities.'
      );
    }

    // --- DETAILED FINDINGS ---
    doc.addPage();
    doc.y = MARGIN_TOP;
    drawSectionHeader(doc, `${secDetails}. Detailed Vulnerability Findings`);
    if (!data.findings.length) {
      drawCallout(doc, 'No detailed vulnerability findings recorded for this assessment.');
    } else {
      data.findings.forEach((f, idx) => {
        if (idx > 0) doc.addPage();
        ensureSpace(doc, 100);
        const barColor = COLORS.sev[f.severity] || COLORS.indigo;
        const headY = doc.y;
        doc.rect(MARGIN_X, headY, 5, 38).fillColor(barColor).fill();
        doc
          .fillColor(COLORS.indigo)
          .font('Helvetica-Bold')
          .fontSize(8.2)
          .text(safePdfText(`${f.id} | ${f.category} | ${f.severity} | ${f.confirmationState}`), MARGIN_X + 12, headY + 2, {
            width: CONTENT_W - 14,
          });
        doc
          .fillColor(COLORS.ink)
          .font('Helvetica-Bold')
          .fontSize(12.5)
          .text(safePdfText(f.title), MARGIN_X + 12, headY + 15, { width: CONTENT_W - 14 });
        doc.y = Math.max(headY + 46, doc.y + 8);

        if (f.accuracyNotices.length) {
          drawCallout(doc, f.accuracyNotices.join(' '), 'warn');
        }

        drawKeyValueRow(doc, 'Affected Endpoint', f.displayEndpoint);
        drawKeyValueRow(doc, 'Finding Status', f.effectiveStatusLabel);
        drawKeyValueRow(doc, 'Confidence Level', f.confidence || 'Not recorded');
        drawKeyValueRow(
          doc,
          'CVSS Base Score',
          `${f.displayCvssScore}${f.cvssVersion ? ` (v${f.displayCvssVersion})` : ''}`
        );
        drawKeyValueRow(doc, 'CVSS Vector', f.displayCvssVector);
        drawKeyValueRow(doc, 'OWASP Classification', f.displayOwasp);
        drawKeyValueRow(doc, 'CWE Reference', f.displayCwe);
        drawKeyValueRow(doc, 'Discovery Date', f.displayDiscoveryDate);
        drawKeyValueRow(
          doc,
          'Linked Evidence',
          f.linkedEvidenceIds.length ? f.linkedEvidenceIds.join(', ') : 'None'
        );
        drawKeyValueRow(
          doc,
          'Linked Retests',
          f.linkedRetestIds.length ? f.linkedRetestIds.join(', ') : 'None'
        );

        drawSubHeading(doc, 'Description');
        doc.text(safePdfText(f.displayDescription), MARGIN_X, doc.y, { width: CONTENT_W });

        drawSubHeading(doc, 'Evidence Reference');
        doc.text(safePdfText(f.displayEvidenceRef), MARGIN_X, doc.y, { width: CONTENT_W });

        drawSubHeading(doc, 'Reproduction Steps');
        drawCodeBlock(doc, f.displayReproduction);

        drawSubHeading(doc, 'Technical Impact');
        doc.text(safePdfText(f.displayImpact), MARGIN_X, doc.y, { width: CONTENT_W });

        drawSubHeading(doc, 'Remediation Recommendation');
        doc.text(safePdfText(f.displayRemediation), MARGIN_X, doc.y, { width: CONTENT_W });

        drawSubHeading(doc, 'Verification Notes');
        doc.text(safePdfText(f.displayVerificationNotes), MARGIN_X, doc.y, { width: CONTENT_W });

        if (f.statusHistory.length) {
          drawSubHeading(doc, 'Status History');
          drawTable(
            doc,
            ['Timestamp', 'Transition', 'Retest Ref', 'Notes'],
            f.statusHistory.map((h) => [
              formatUtc(h.createdAt),
              h.previousStatus ? `${h.previousStatus} -> ${h.newStatus}` : `Initial: ${h.newStatus}`,
              h.retestId || 'Not recorded',
              h.verificationNotes || 'Not recorded',
            ]),
            [115, 115, 78, CONTENT_W - 308]
          );
        }
      });
    }

    // --- EVIDENCE APPENDIX ---
    doc.addPage();
    doc.y = MARGIN_TOP;
    drawSectionHeader(doc, `${secEvidence}. Evidence Appendix`);
    doc
      .fillColor(COLORS.body)
      .font('Helvetica')
      .fontSize(9.2)
      .text(
        safePdfText(
          `Evidence records and SHA-256 digests below reflect actual records stored in the SentinelX Evidence Vault (${summary.evidence} linked item(s)).`
        ),
        MARGIN_X,
        doc.y,
        { width: CONTENT_W }
      );
    doc.moveDown(0.5);

    if (!data.evidence.length) {
      drawCallout(doc, 'No Evidence Vault items are linked to this assessment.');
    } else {
      data.evidence.forEach((ev, idx) => {
        if (idx > 0) ensureSpace(doc, 220);
        drawSubHeading(doc, `${ev.id} -- ${ev.title}`);
        drawKeyValueRow(doc, 'Category / Source', `${ev.category} (${ev.storageSource === 'imported' ? 'Preserved Original' : 'Vault Upload'})`);
        drawKeyValueRow(doc, 'Filename / Type', `${ev.originalFilename} (${ev.mimeType}, ${formatBytesLabel(ev.fileSize)})`);
        drawKeyValueRow(doc, 'Uploaded Timestamp', formatUtc(ev.createdAt));
        drawKeyValueRow(doc, 'Linked Refs', `Assessment: ${ev.assessmentId || 'None'} | Finding: ${ev.findingId || 'None'} | Retest: ${ev.retestId || 'None'}`);
        drawKeyValueRow(doc, 'SHA-256 Hash', ev.sha256Hash);
        drawKeyValueRow(doc, 'Description', ev.displayDescription);

        doc.moveDown(0.3);
        if (ev.asset.embeddedType === 'image' && ev.asset.bytes) {
          if (ev.asset.mimeType === 'image/png' && !isValidPngForPdf(ev.asset.bytes)) {
            drawCallout(
              doc,
              'PNG image data could not be decoded safely for inline PDF embedding; metadata and SHA-256 hash are preserved.'
            );
          } else {
            ensureSpace(doc, 210);
            try {
              const imgY = doc.y;
              doc.image(ev.asset.bytes, MARGIN_X, imgY, {
                fit: [CONTENT_W, 200],
                align: 'center',
              });
              doc.y = imgY + 206;
              doc
                .fillColor(COLORS.muted)
                .font('Helvetica-Oblique')
                .fontSize(8.0)
                .text(safePdfText(ev.displayCaption), MARGIN_X, doc.y, {
                  width: CONTENT_W,
                  align: 'center',
                });
              doc.moveDown(0.6);
            } catch {
              drawCallout(doc, 'Image could not be decoded for inline PDF rendering; SHA-256 metadata preserved.');
            }
          }
        } else if (ev.asset.embeddedType === 'text') {
          drawCodeBlock(doc, ev.asset.textExcerpt);
          if (ev.asset.note) {
            doc.fillColor(COLORS.muted).font('Helvetica-Oblique').fontSize(7.8).text(safePdfText(ev.asset.note), MARGIN_X, doc.y);
            doc.moveDown(0.4);
          }
        } else if (ev.asset.note) {
          doc.fillColor(COLORS.muted).font('Helvetica-Oblique').fontSize(8.2).text(safePdfText(ev.asset.note), MARGIN_X, doc.y, { width: CONTENT_W });
          doc.moveDown(0.5);
        }
      });
    }

    // --- RETESTING RESULTS ---
    if (meta.includeRetests) {
      doc.addPage();
      doc.y = MARGIN_TOP;
      drawSectionHeader(doc, `${meta.includeMethodology ? 7 : 6}. Retesting Results`);
      if (!data.retests.length) {
        drawCallout(
          doc,
          'No remediation retest records are recorded for this assessment. Findings cannot be represented as Verified Fixed without documented retesting and after-test evidence.'
        );
      } else {
        drawTable(
          doc,
          ['Retest Result', 'Count'],
          Object.entries(data.retestResultCounts).map(([k, v]) => [k, String(v)]),
          [310, CONTENT_W - 310]
        );
        for (const rt of data.retests) {
          ensureSpace(doc, 160);
          drawSubHeading(doc, `${rt.id} -- Finding ${rt.findingId}: ${rt.retestResult}`);
          drawKeyValueRow(doc, 'Retest Date', rt.retestDate || 'Not recorded');
          drawKeyValueRow(doc, 'Status Transition', `${rt.originalStatus} -> ${rt.appliedStatus || 'No status change applied'}`);
          drawKeyValueRow(doc, 'Evidence Links', `Before: ${rt.beforeEvidenceId || 'Not recorded'} | After: ${rt.afterEvidenceId || 'Not recorded'}`);
          drawKeyValueRow(doc, 'Remediation Performed', rt.displayRemediationPerformed);
          drawKeyValueRow(doc, 'Verification Details', rt.displayVerificationDetails);
          drawKeyValueRow(doc, 'Outcome & Notes', `${rt.displayFinalOutcome} | ${rt.displayTesterNotes}`);
          if (rt.originalRequest || rt.retestRequest) {
            drawSubHeading(doc, 'Before vs After Request Comparison');
            drawCodeBlock(
              doc,
              `[BEFORE]\n${rt.displayOriginalRequest}\n\n[AFTER]\n${rt.displayRetestRequest}`
            );
          }
        }
      }
    }

    // --- REMEDIATION RECOMMENDATIONS & CONCLUSION ---
    doc.addPage();
    doc.y = MARGIN_TOP;
    drawSectionHeader(doc, `${secRemediation}. Remediation Recommendations`);
    if (data.findings.length) {
      drawTable(
        doc,
        ['ID', 'Finding', 'Priority', 'Recorded Remediation Guidance'],
        data.findings.map((f) => [f.id, f.title, f.remediationPriority, f.displayRemediation]),
        [58, 130, 92, CONTENT_W - 280]
      );
    } else {
      drawCallout(doc, 'No remediation actions recorded because no findings exist for this assessment.');
    }

    drawSectionHeader(doc, `${secConclusion}. Final Conclusion & Disclaimer`);
    doc
      .fillColor(COLORS.body)
      .font('Helvetica')
      .fontSize(9.4)
      .text(safePdfText(data.conclusionText), MARGIN_X, doc.y, {
        width: CONTENT_W,
        lineGap: 2,
      });
    doc.moveDown(0.8);
    drawCallout(doc, data.disclaimer, 'neutral');

    // --- STAMP HEADERS & FOOTERS ON PAGES 2..N ---
    const range = doc.bufferedPageRange();
    const totalPages = range.count;
    for (let i = 1; i < totalPages; i += 1) {
      doc.switchToPage(range.start + i);
      const savedBottomMargin = doc.page.margins.bottom;
      doc.page.margins.bottom = 0;

      // Top header bar
      doc
        .fillColor(COLORS.muted)
        .font('Helvetica-Bold')
        .fontSize(7.2)
        .text('SENTINELX SECURITY ASSESSMENT REPORT', MARGIN_X, 24, { width: 260, lineBreak: false });
      doc
        .fillColor(COLORS.muted)
        .font('Courier')
        .fontSize(7.2)
        .text(
          safePdfText(`${assessment.id} | ${meta.versionLabel}`),
          PAGE_W - MARGIN_X - 180,
          24,
          { width: 180, align: 'right', lineBreak: false }
        );
      doc
        .moveTo(MARGIN_X, 37)
        .lineTo(MARGIN_X + CONTENT_W, 37)
        .strokeColor('#e2e8f0')
        .lineWidth(0.5)
        .stroke();

      // Bottom footer bar
      const footerLineY = PAGE_H - 36;
      doc
        .moveTo(MARGIN_X, footerLineY)
        .lineTo(MARGIN_X + CONTENT_W, footerLineY)
        .strokeColor('#e2e8f0')
        .lineWidth(0.5)
        .stroke();
      doc
        .fillColor(COLORS.muted)
        .font('Helvetica')
        .fontSize(7.4)
        .text(safePdfText(meta.classificationLabel), MARGIN_X, footerLineY + 7, {
          width: 300,
          lineBreak: false,
        });
      doc
        .fillColor(COLORS.body)
        .font('Helvetica-Bold')
        .fontSize(7.4)
        .text(`Page ${i + 1} of ${totalPages}`, PAGE_W - MARGIN_X - 120, footerLineY + 7, {
          width: 120,
          align: 'right',
          lineBreak: false,
        });

      doc.page.margins.bottom = savedBottomMargin;
    }

    doc.end();
  });
}
