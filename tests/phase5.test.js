import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/app.js';
import { resolveSafeReportPath, sanitizeReportDownloadFilename } from '../src/services/reportStorage.js';

let tempDir;
let dbFile;
let vaultDir;
let reportsDir;
let server;
let app;
let baseUrl;

const PNG_BYTES = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
  'hex'
);

const PNG_BYTES_2 = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c63504d7efd1f000497027356ddaf7c0000000049454e44ae426082',
  'hex'
);

const CORRUPT_PNG_BYTES = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000b49444154789c63f8cf000000040001e221bc330000000049454e44ae426082',
  'hex'
);

async function jsonReq(url, method = 'GET', body) {
  const opts = { method, headers: { Accept: 'application/json' } };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(url, opts);
  const data = await res.json();
  return { status: res.status, data, headers: res.headers };
}

async function uploadEvidenceBytes({ filename, mimeType, bytes, fields = {} }) {
  const form = new FormData();
  for (const [k, v] of Object.entries(fields)) {
    if (v !== undefined && v !== null) form.append(k, String(v));
  }
  form.append('file', new Blob([bytes], { type: mimeType }), filename);
  const res = await fetch(`${baseUrl}/api/v1/evidence/upload`, {
    method: 'POST',
    body: form,
  });
  const data = await res.json();
  return { status: res.status, data };
}

before(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-phase5-'));
  dbFile = path.join(tempDir, 'phase5.db');
  vaultDir = path.join(tempDir, 'vault');
  reportsDir = path.join(tempDir, 'generated-reports');
  app = createApp({ dbPath: dbFile, vaultDir, reportsDir });
  server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server) {
    await new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
  app?.locals?.store?.close();
  if (tempDir && fs.existsSync(tempDir)) {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

describe('Phase 5 — Professional Security Assessment Reporting', () => {
  it('generates an accurate HTML report from preserved ASM-JUICE-001 SQLite data', async () => {
    const gen = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      format: 'html',
      title: 'OWASP Juice Shop Baseline Assessment',
      classificationLabel: 'Educational — Local Lab Archive',
    });

    assert.equal(gen.status, 201);
    assert.match(gen.data.id, /^RPT-/);
    assert.equal(gen.data.assessmentRef, 'ASM-JUICE-001');
    assert.equal(gen.data.versionNumber, 1);
    assert.equal(gen.data.versionLabel, 'v1.0');
    assert.equal(gen.data.format, 'html');
    assert.equal(gen.data.summary.findings, 2);
    assert.equal(gen.data.summary.critical, 0);
    assert.equal(gen.data.summary.high, 0);
    assert.equal(gen.data.summary.medium, 1);
    assert.equal(gen.data.summary.low, 0);
    assert.equal(gen.data.summary.informational, 1);
    assert.equal(gen.data.summary.evidence, 5);
    assert.equal(gen.data.summary.retests, 0);

    // Ensure generated file is stored outside public/ with UUID filename
    assert.match(gen.data.storageFilename, /^[0-9a-f-]{36}\.html$/i);
    assert.ok(fs.existsSync(path.join(reportsDir, gen.data.storageFilename)));

    // Fetch preview HTML and verify security headers + data accuracy
    const prevRes = await fetch(`${baseUrl}${gen.data.previewUrl}`);
    assert.equal(prevRes.status, 200);
    assert.match(prevRes.headers.get('content-type') || '', /text\/html/i);
    assert.equal(prevRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(prevRes.headers.get('cache-control'), 'no-store');
    assert.match(prevRes.headers.get('content-security-policy') || '', /script-src 'none'/);
    assert.match(prevRes.headers.get('content-security-policy') || '', /sandbox/);

    const html = await prevRes.text();
    assert.ok(html.includes('ASM-JUICE-001'));
    assert.ok(html.includes('F-01'));
    assert.ok(html.includes('T-02'));
    assert.ok(html.includes('EV-ORIG-01'));
    assert.ok(html.includes('EV-ORIG-04'));
    assert.ok(html.includes('EV-ORIG-05'));
    assert.ok(html.includes('Provisional'));
    assert.ok(html.includes('Not Demonstrated'));
    assert.ok(html.includes('Not recorded')); // unscored CVSS fields
    assert.ok(html.includes('No remediation retest records are recorded'));
    assert.ok(html.includes('counter(page)'));
    assert.ok(html.includes('Authorized Testing &amp; Reporting Disclaimer'));
    assert.ok(!/<script\b/i.test(html), 'Generated HTML report must not contain script tags');
    // Embedded PNG evidence data URI should be present
    assert.ok(html.includes('data:image/png;base64,'));
  });

  it('generates a valid downloadable PDF report with auto-incremented version v2.0', async () => {
    const gen = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      format: 'pdf',
      title: 'OWASP Juice Shop Executive PDF',
      preparedBy: 'Aditya Ola',
      includeEvidenceImages: true,
      includeRetests: true,
      includeMethodology: true,
    });

    assert.equal(gen.status, 201);
    assert.equal(gen.data.format, 'pdf');
    assert.equal(gen.data.versionNumber, 2);
    assert.equal(gen.data.versionLabel, 'v2.0');
    assert.match(gen.data.storageFilename, /^[0-9a-f-]{36}\.pdf$/i);

    // Download binary PDF
    const dlRes = await fetch(`${baseUrl}${gen.data.downloadUrl}`);
    assert.equal(dlRes.status, 200);
    assert.equal(dlRes.headers.get('content-type'), 'application/pdf');
    assert.equal(dlRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(dlRes.headers.get('cache-control'), 'no-store');
    assert.match(dlRes.headers.get('content-disposition') || '', /^attachment; filename=".*\.pdf"$/);
    assert.match(dlRes.headers.get('content-security-policy') || '', /sandbox/);

    const buf = Buffer.from(await dlRes.arrayBuffer());
    assert.ok(buf.length > 5000, 'PDF should contain substantive generated content');
    assert.equal(buf.subarray(0, 5).toString('ascii'), '%PDF-');
    assert.ok(buf.subarray(buf.length - 64).toString('ascii').includes('%%EOF'));

    // Verify integrity checksum matches exact downloaded bytes
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    const verifyRes = await jsonReq(`${baseUrl}${gen.data.verifyUrl}`);
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.data.verified, true);
    assert.equal(verifyRes.data.computedSha256, sha256);
    assert.equal(verifyRes.data.storedSha256, sha256);

    // PDF live HTML preview mode should also work safely
    const htmlPrev = await fetch(`${baseUrl}${gen.data.previewUrl}?mode=html`);
    assert.equal(htmlPrev.status, 200);
    assert.match(htmlPrev.headers.get('content-type') || '', /text\/html/i);
    const htmlBody = await htmlPrev.text();
    assert.ok(htmlBody.includes('OWASP Juice Shop Executive PDF'));
    assert.ok(htmlBody.includes('v2.0'));
  });

  it('escapes malicious HTML/XSS payloads, handles missing fields as "Not recorded", and verifies retest accuracy', async () => {
    const xssPayload = `<script>alert('xss')</script><img src=x onerror="alert(2)">`;
    const asm = await jsonReq(`${baseUrl}/api/v1/assessments`, 'POST', {
      name: `XSS Lab ${xssPayload}`,
      targetName: `Target "${xssPayload}"`,
      targetUrl: 'https://example.local/app',
      description: '',
      scope: '',
      outOfScope: '',
      authorizationConfirmed: true,
      status: 'In Progress',
      testerNotes: '',
      limitations: '',
    });
    assert.equal(asm.status, 201);

    const finding = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: asm.data.id,
      title: `Reflected Vector ${xssPayload}`,
      category: 'Cross-Site Scripting (XSS)',
      owaspClassification: 'UNCLASSIFIED',
      cweReference: 'UNCLASSIFIED',
      severity: 'High',
      confidence: 'Low',
      confirmationState: 'Suspected',
      description: `Input ${xssPayload} echoed raw.`,
      reproductionSteps: `1. Send ${xssPayload}`,
      remediation: 'Encode output contextually.',
      status: 'Open',
    });
    assert.equal(finding.status, 201);

    // Upload distinct before & after evidence
    const evBefore = await uploadEvidenceBytes({
      filename: 'before.png',
      mimeType: 'image/png',
      bytes: PNG_BYTES,
      fields: {
        title: `Before ${xssPayload}`,
        category: 'Screenshot',
        assessmentId: asm.data.id,
        findingId: finding.data.id,
      },
    });
    assert.equal(evBefore.status, 201);

    const evAfter = await uploadEvidenceBytes({
      filename: 'after.txt',
      mimeType: 'text/plain',
      bytes: Buffer.from('HTTP/1.1 200 OK\nOutput safely encoded: &lt;test&gt;'),
      fields: {
        title: 'After fix verification log',
        category: 'Retest Evidence',
        assessmentId: asm.data.id,
        findingId: finding.data.id,
      },
    });
    assert.equal(evAfter.status, 201);

    // Transition finding Open -> Retest Pending -> Verified Fixed via retest
    const trans1 = await jsonReq(
      `${baseUrl}/api/v1/findings/${finding.data.id}/transition`,
      'POST',
      { status: 'Retest Pending', verificationNotes: 'Patch deployed for retesting.' }
    );
    assert.equal(trans1.status, 200);

    const retest = await jsonReq(`${baseUrl}/api/v1/retests`, 'POST', {
      findingId: finding.data.id,
      retestResult: 'Successfully Remediated',
      beforeEvidenceId: evBefore.data.id,
      afterEvidenceId: evAfter.data.id,
      originalRequest: `GET /search?q=${xssPayload}`,
      retestRequest: `GET /search?q=${xssPayload}`,
      remediationPerformed: 'Replaced raw HTML insertion with textContent binding.',
      verificationDetails: 'Verified payload is rendered strictly as inert text after remediation.',
      targetStatus: 'Verified Fixed',
    });
    assert.equal(retest.status, 201);

    // Also add an unverified Low finding with no CVSS/CWE/OWASP
    const lowFinding = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: asm.data.id,
      title: 'Missing Banner Hardening Note',
      category: 'Security Misconfiguration',
      severity: 'Low',
      confirmationState: 'Provisional',
      status: 'Open',
    });
    assert.equal(lowFinding.status, 201);

    // Generate live preview HTML with XSS in executiveNote too
    const liveRes = await fetch(`${baseUrl}/api/v1/reports/preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'text/html' },
      body: JSON.stringify({
        assessmentId: asm.data.id,
        executiveNote: `Note with ${xssPayload}`,
        preparedBy: `Tester ${xssPayload}`,
        includeEvidenceImages: true,
        includeRetests: true,
        includeMethodology: false,
      }),
    });
    assert.equal(liveRes.status, 200);
    const html = await liveRes.text();

    // Must never contain raw unescaped XSS markup
    assert.ok(!html.includes("<script>alert('xss')</script>"));
    assert.ok(!html.includes('<img src=x onerror="alert(2)">'));
    assert.ok(html.includes('&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;'));
    assert.ok(html.includes('Not recorded'));
    assert.ok(html.includes(retest.data.id));
    assert.ok(html.includes(evBefore.data.id));
    assert.ok(html.includes(evAfter.data.id));
    assert.ok(html.includes('Successfully Remediated'));
    assert.ok(html.includes('Verified Fixed — supported by retest'));
    assert.ok(!html.includes('Testing Methodology'), 'includeMethodology: false must omit section');

    // Generate persisted report with includeRetests: false and includeEvidenceImages: false
    const saved = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      assessmentId: asm.data.id,
      format: 'html',
      includeEvidenceImages: false,
      includeRetests: false,
      includeMethodology: false,
    });
    assert.equal(saved.status, 201);
    assert.equal(saved.data.summary.findings, 2);
    assert.equal(saved.data.summary.high, 1);
    assert.equal(saved.data.summary.low, 1);
    assert.equal(saved.data.summary.evidence, 2);
    assert.equal(saved.data.summary.retests, 1);

    const savedHtml = await (await fetch(`${baseUrl}${saved.data.previewUrl}`)).text();
    assert.ok(!savedHtml.includes('data:image/png;base64,'), 'includeEvidenceImages: false must omit base64 images');
    assert.ok(!savedHtml.includes('Retesting Results'), 'includeRetests: false must omit retesting section');

    // Also generate a PDF for the assessment with embedded evidence and retests
    const pdfSaved = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      assessmentId: asm.data.id,
      format: 'pdf',
      includeEvidenceImages: true,
      includeRetests: true,
      includeMethodology: true,
    });
    assert.equal(pdfSaved.status, 201);
    const pdfBuf = Buffer.from(await (await fetch(`${baseUrl}${pdfSaved.data.downloadUrl}`)).arrayBuffer());
    assert.equal(pdfBuf.subarray(0, 5).toString('ascii'), '%PDF-');
  });

  it('validates invalid report inputs, supports history/filtering, tamper detection, and safe deletion', async () => {
    // Missing assessmentId
    const missingAsm = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      format: 'pdf',
    });
    assert.equal(missingAsm.status, 400);
    assert.equal(missingAsm.data.code, 'MISSING_FIELD');

    // Unknown assessmentId
    const unknownAsm = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      assessmentId: 'ASM-DOES-NOT-EXIST',
      format: 'pdf',
    });
    assert.equal(unknownAsm.status, 404);
    assert.equal(unknownAsm.data.code, 'ASSESSMENT_NOT_FOUND');

    // Invalid format enum and non-string format
    const badFmt = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      format: 'exe',
    });
    assert.equal(badFmt.status, 400);
    assert.equal(badFmt.data.code, 'INVALID_ENUM');

    const objFmt = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      format: ['pdf'],
    });
    assert.equal(objFmt.status, 400);
    assert.equal(objFmt.data.code, 'INVALID_FIELD_TYPE');

    // Invalid classification and non-boolean flag
    const badClass = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      format: 'html',
      classificationLabel: 'Top Secret Fake Label',
    });
    assert.equal(badClass.status, 400);

    const badBool = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      format: 'html',
      includeRetests: 'yes',
    });
    assert.equal(badBool.status, 400);
    assert.equal(badBool.data.code, 'INVALID_FIELD_TYPE');

    // Path traversal helpers & download filename sanitization
    assert.equal(resolveSafeReportPath(reportsDir, '../secret.pdf'), null);
    assert.equal(resolveSafeReportPath(reportsDir, 'report.exe'), null);
    assert.equal(
      sanitizeReportDownloadFilename('../../evil\r\nname\u202E', 'v1.0', 'pdf'),
      'evilname-v1.0.pdf'
    );

    // Nonexistent report IDs
    const notFound = await jsonReq(`${baseUrl}/api/v1/reports/RPT-NONEXISTENT`);
    assert.equal(notFound.status, 404);
    assert.equal((await fetch(`${baseUrl}/api/v1/reports/RPT-NONEXISTENT/download`)).status, 404);

    // List & filter history
    const listAll = await jsonReq(`${baseUrl}/api/v1/reports`);
    assert.equal(listAll.status, 200);
    assert.equal(listAll.data.total, 4);
    assert.equal(listAll.data.stats.pdfReports, 2);
    assert.equal(listAll.data.stats.htmlReports, 2);
    assert.equal(listAll.data.stats.assessmentsCovered, 2);

    const onlyPdf = await jsonReq(`${baseUrl}/api/v1/reports?format=pdf&assessmentId=ASM-JUICE-001`);
    assert.equal(onlyPdf.status, 200);
    assert.equal(onlyPdf.data.total, 1);

    // Tamper detection
    const target = onlyPdf.data.items[0];
    const targetDiskPath = path.join(reportsDir, target.storageFilename);
    const originalBytes = fs.readFileSync(targetDiskPath);
    fs.writeFileSync(targetDiskPath, Buffer.concat([originalBytes, Buffer.from('tamper')]));
    const tamperedVerify = await jsonReq(`${baseUrl}${target.verifyUrl}`);
    assert.equal(tamperedVerify.status, 200);
    assert.equal(tamperedVerify.data.verified, false);
    fs.writeFileSync(targetDiskPath, originalBytes);

    // Safe deletion removes DB record and file while preserving original assessment and DOCX report
    const delRes = await jsonReq(`${baseUrl}/api/v1/reports/${target.id}`, 'DELETE');
    assert.equal(delRes.status, 200);
    assert.equal(delRes.data.deletedId, target.id);
    assert.equal(fs.existsSync(targetDiskPath), false);

    // Original assessment, findings, and DOCX report must remain intact
    const origAsm = await jsonReq(`${baseUrl}/api/v1/assessments/ASM-JUICE-001`);
    assert.equal(origAsm.status, 200);
    assert.equal(origAsm.data.findingCount, 2);
    const docxRes = await fetch(`${baseUrl}/api/report`);
    assert.equal(docxRes.status, 200);

    // Verify persistence across server restart (new store/app on same SQLite DB)
    const app2 = createApp({ dbPath: dbFile, vaultDir, reportsDir });
    const listAfterRestart = app2.locals.store.listReports();
    assert.equal(listAfterRestart.length, 3);
    app2.locals.store.close();
  });

  it('rejects empty/zero-finding assessments gracefully with honest wording and PNG_BYTES_2', async () => {
    const emptyAsm = await jsonReq(`${baseUrl}/api/v1/assessments`, 'POST', {
      name: 'Empty Scope Assessment',
      targetName: 'Local API Sandbox',
      targetUrl: 'http://127.0.0.1:9000',
      authorizationConfirmed: true,
      status: 'Planned',
    });
    assert.equal(emptyAsm.status, 201);

    const htmlRes = await fetch(`${baseUrl}/api/v1/reports/preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'text/html' },
      body: JSON.stringify({ assessmentId: emptyAsm.data.id }),
    });
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes('No vulnerability findings recorded'));
    assert.ok(html.includes('Not recorded'));
    assert.ok(html.includes('No Evidence Vault items are linked'));
    assert.ok(html.includes('No remediation retest records are recorded'));

    // Also verify second PNG fixture can be uploaded and embedded cleanly
    const ev = await uploadEvidenceBytes({
      filename: 'second.png',
      mimeType: 'image/png',
      bytes: PNG_BYTES_2,
      fields: { assessmentId: emptyAsm.data.id, category: 'Screenshot', title: 'Second PNG' },
    });
    assert.equal(ev.status, 201);
    const pdfRes = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      assessmentId: emptyAsm.data.id,
      format: 'pdf',
    });
    assert.equal(pdfRes.status, 201);
    assert.equal(pdfRes.data.summary.findings, 0);
    assert.equal(pdfRes.data.summary.evidence, 1);

    // Ensure a corrupt PNG (bad zlib CRC) does not hang or crash PDF generation
    const badEv = await uploadEvidenceBytes({
      filename: 'corrupt.png',
      mimeType: 'image/png',
      bytes: CORRUPT_PNG_BYTES,
      fields: { assessmentId: emptyAsm.data.id, category: 'Screenshot', title: 'Corrupt PNG' },
    });
    assert.equal(badEv.status, 201);
    const badPdfRes = await jsonReq(`${baseUrl}/api/v1/reports/generate`, 'POST', {
      assessmentId: emptyAsm.data.id,
      format: 'pdf',
    });
    assert.equal(badPdfRes.status, 201);
    const badPdfBuf = Buffer.from(await (await fetch(`${baseUrl}${badPdfRes.data.downloadUrl}`)).arrayBuffer());
    assert.equal(badPdfBuf.subarray(0, 5).toString('ascii'), '%PDF-');
  });
});
