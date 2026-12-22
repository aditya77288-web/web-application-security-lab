import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/app.js';
import { EVIDENCE_DIR, MAX_EVIDENCE_FILE_BYTES, PUBLIC_DIR } from '../src/config/paths.js';
import { resolveSafeStoragePath } from '../src/services/fileVault.js';

let tempDir;
let dbFile;
let vaultDir;
let server;
let app;
let baseUrl;

// Minimal valid magic-byte payloads for supported formats
const PNG_BYTES = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
  'hex'
);
const JPEG_BYTES = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0xff, 0xd9]);
const WEBP_BYTES = Buffer.concat([
  Buffer.from('RIFF', 'ascii'),
  Buffer.from([0x14, 0x00, 0x00, 0x00]),
  Buffer.from('WEBP', 'ascii'),
  Buffer.from('VP8 ', 'ascii'),
  Buffer.from([0x08, 0x00, 0x00, 0x00, 0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x01, 0x00]),
]);
const TXT_BYTES = Buffer.from('HTTP/1.1 200 OK\nContent-Type: application/json\n\nVerified clean response.\n', 'utf8');
const JSON_BYTES = Buffer.from(JSON.stringify({ status: 'remediated', checkedAt: '2026-12-21T00:00:00Z' }, null, 2), 'utf8');

async function startServer(targetDbPath, targetVaultDir) {
  const nextApp = createApp({ dbPath: targetDbPath, vaultDir: targetVaultDir });
  const nextServer = await new Promise((resolve) => {
    const s = nextApp.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = nextServer.address();
  return { app: nextApp, server: nextServer, url: `http://127.0.0.1:${addr.port}` };
}

async function stopServer(targetServer, targetApp) {
  if (targetServer) {
    await new Promise((resolve, reject) => {
      targetServer.close((err) => (err ? reject(err) : resolve()));
    });
  }
  if (targetApp?.locals?.store) {
    targetApp.locals.store.close();
  }
}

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

async function uploadReq({ filename, mimeType, bytes, fields = {} }) {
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
  return { status: res.status, data, headers: res.headers };
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

before(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-phase3-'));
  dbFile = path.join(tempDir, 'phase3.db');
  vaultDir = path.join(tempDir, 'vault');
  const started = await startServer(dbFile, vaultDir);
  app = started.app;
  server = started.server;
  baseUrl = started.url;
});

after(async () => {
  await stopServer(server, app);
  if (tempDir && fs.existsSync(tempDir)) {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

describe('Original evidence seeding and protection', () => {
  it('seeds all 5 original PNG screenshots with accurate on-disk SHA-256 hashes and keeps EV-ORIG-05 unlinked from F-01', async () => {
    const res = await jsonReq(`${baseUrl}/api/v1/evidence`);
    assert.equal(res.status, 200);
    assert.equal(res.data.total, 5);

    const orig = res.data.items.filter((e) => e.isOriginalSeed);
    assert.equal(orig.length, 5);

    const ev05 = orig.find((e) => e.id === 'EV-ORIG-05');
    assert.ok(ev05);
    assert.equal(ev05.assessmentId, 'ASM-JUICE-001');
    assert.equal(ev05.findingId, null);

    for (const item of orig) {
      const diskPath = path.join(EVIDENCE_DIR, item.storageFilename);
      const diskBytes = fs.readFileSync(diskPath);
      assert.equal(item.fileSize, diskBytes.length);
      assert.equal(item.sha256Hash, sha256Hex(diskBytes));
      assert.equal(item.mimeType, 'image/png');

      const verifyRes = await jsonReq(`${baseUrl}/api/v1/evidence/${item.id}/verify`);
      assert.equal(verifyRes.status, 200);
      assert.equal(verifyRes.data.verified, true);
      assert.equal(verifyRes.data.computedSha256, verifyRes.data.storedSha256);
    }
  });

  it('refuses deletion of protected original evidence records', async () => {
    const res = await jsonReq(`${baseUrl}/api/v1/evidence/EV-ORIG-01`, 'DELETE');
    assert.equal(res.status, 409);
    assert.equal(res.data.code, 'PROTECTED_RECORD');
  });

  it('serves original evidence inline with strict sandbox CSP and nosniff, and downloads with attachment header', async () => {
    const inlineRes = await fetch(`${baseUrl}/api/v1/evidence/EV-ORIG-04/file`);
    assert.equal(inlineRes.status, 200);
    assert.equal(inlineRes.headers.get('content-type'), 'image/png');
    assert.equal(inlineRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(inlineRes.headers.get('content-security-policy'), "default-src 'none'; sandbox");
    assert.match(inlineRes.headers.get('content-disposition') || '', /^inline;/);

    const dlRes = await fetch(`${baseUrl}/api/v1/evidence/EV-ORIG-04/download`);
    assert.equal(dlRes.status, 200);
    assert.match(dlRes.headers.get('content-disposition') || '', /^attachment;/);
  });
});

describe('Secure Evidence Vault uploads and validation', () => {
  const uploadedIds = [];

  it('accepts valid PNG, JPEG, WebP, TXT, and JSON uploads into isolated UUID vault storage', async () => {
    const cases = [
      { filename: 'valid-proof.png', mimeType: 'image/png', bytes: PNG_BYTES, category: 'Screenshot' },
      { filename: 'valid-photo.jpg', mimeType: 'image/jpeg', bytes: JPEG_BYTES, category: 'Screenshot' },
      { filename: 'valid-frame.webp', mimeType: 'image/webp', bytes: WEBP_BYTES, category: 'Retest Evidence' },
      { filename: 'response-log.txt', mimeType: 'text/plain', bytes: TXT_BYTES, category: 'HTTP Request / Response' },
      { filename: 'scan-output.json', mimeType: 'application/json', bytes: JSON_BYTES, category: 'Log / JSON Output' },
    ];

    for (const c of cases) {
      const res = await uploadReq({
        filename: c.filename,
        mimeType: c.mimeType,
        bytes: c.bytes,
        fields: {
          title: `Upload ${c.filename}`,
          description: `Automated upload check for ${c.filename}`,
          caption: 'Phase 3 test evidence',
          category: c.category,
          assessmentId: 'ASM-JUICE-001',
        },
      });
      assert.equal(res.status, 201, `Failed for ${c.filename}: ${JSON.stringify(res.data)}`);
      assert.equal(res.data.mimeType, c.mimeType);
      assert.equal(res.data.fileSize, c.bytes.length);
      assert.equal(res.data.sha256Hash, sha256Hex(c.bytes));
      assert.equal(res.data.isOriginalSeed, false);
      assert.equal(res.data.storageSource, 'vault');
      assert.match(res.data.storageFilename, /^[0-9a-f-]{36}\.(png|jpg|webp|txt|json)$/);

      // Must exist inside isolated vaultDir, never inside public/
      const vaultFilePath = path.join(vaultDir, res.data.storageFilename);
      assert.equal(fs.existsSync(vaultFilePath), true);
      assert.equal(vaultFilePath.startsWith(PUBLIC_DIR), false);

      uploadedIds.push(res.data.id);
    }
  });

  it('rejects duplicate files by SHA-256 hash with 409 DUPLICATE_EVIDENCE', async () => {
    const dup = await uploadReq({
      filename: 'renamed-copy.png',
      mimeType: 'image/png',
      bytes: PNG_BYTES,
      fields: { title: 'Duplicate PNG Copy' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.data.code, 'DUPLICATE_EVIDENCE');
    assert.ok(dup.data.existingEvidenceId);
  });

  it('rejects HTML, SVG, executable, script, PDF, archive, and invalid JSON uploads', async () => {
    const rejected = [
      { filename: 'xss.html', mimeType: 'text/html', bytes: Buffer.from('<!doctype html><script>alert(1)</script>'), code: 'UNSUPPORTED_FILE_TYPE' },
      { filename: 'vector.svg', mimeType: 'image/svg+xml', bytes: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>'), code: 'UNSUPPORTED_FILE_TYPE' },
      { filename: 'payload.exe', mimeType: 'application/octet-stream', bytes: Buffer.from([0x4d, 0x5a, 0x90, 0x00]), code: 'UNSUPPORTED_FILE_TYPE' },
      { filename: 'stealth-mz.txt', mimeType: 'text/plain', bytes: Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03]), code: 'BLOCKED_BINARY_SIGNATURE' },
      { filename: 'script.sh', mimeType: 'text/plain', bytes: Buffer.from('#!/bin/sh\necho hi\n'), code: 'UNSUPPORTED_FILE_TYPE' },
      { filename: 'stealth-sh.txt', mimeType: 'text/plain', bytes: Buffer.from('#!/bin/bash\nid\n'), code: 'BLOCKED_BINARY_SIGNATURE' },
      { filename: 'doc.pdf', mimeType: 'application/pdf', bytes: Buffer.from('%PDF-1.7\n'), code: 'UNSUPPORTED_FILE_TYPE' },
      { filename: 'hidden-html.txt', mimeType: 'text/plain', bytes: Buffer.from('<html><body><script>alert(1)</script></body></html>'), code: 'ACTIVE_CONTENT_REJECTED' },
      { filename: 'hidden-svg.txt', mimeType: 'text/plain', bytes: Buffer.from('<svg onload=alert(1)></svg>'), code: 'ACTIVE_CONTENT_REJECTED' },
      { filename: 'broken.json', mimeType: 'application/json', bytes: Buffer.from('{bad json'), code: 'INVALID_JSON_FILE' },
    ];

    for (const r of rejected) {
      const res = await uploadReq({ filename: r.filename, mimeType: r.mimeType, bytes: r.bytes });
      assert.ok(res.status >= 400 && res.status < 500, `Expected 4xx for ${r.filename}, got ${res.status}`);
      assert.equal(res.data.code, r.code, `Unexpected code for ${r.filename}: ${JSON.stringify(res.data)}`);
    }
  });

  it('detects MIME and extension spoofing', async () => {
    const pngAsTxt = await uploadReq({
      filename: 'disguised.txt',
      mimeType: 'text/plain',
      bytes: Buffer.concat([PNG_BYTES, Buffer.from([0x01])]),
    });
    assert.equal(pngAsTxt.status, 400);
    assert.equal(pngAsTxt.data.code, 'MIME_SPOOF_DETECTED');

    const pngClaimedJpeg = await uploadReq({
      filename: 'wrong-mime.png',
      mimeType: 'image/jpeg',
      bytes: Buffer.concat([PNG_BYTES, Buffer.from([0x02])]),
    });
    assert.equal(pngClaimedJpeg.status, 400);
    assert.equal(pngClaimedJpeg.data.code, 'MIME_SPOOF_DETECTED');

    const txtClaimedPng = await uploadReq({
      filename: 'fake-image.png',
      mimeType: 'image/png',
      bytes: Buffer.from('not really a png image at all'),
    });
    assert.equal(txtClaimedPng.status, 400);
    assert.equal(txtClaimedPng.data.code, 'MIME_SPOOF_DETECTED');
  });

  it('rejects oversized uploads exceeding 5 MB with 413 FILE_TOO_LARGE', async () => {
    const big = Buffer.alloc(MAX_EVIDENCE_FILE_BYTES + 2048, 0x41);
    const res = await uploadReq({
      filename: 'too-large.txt',
      mimeType: 'text/plain',
      bytes: big,
    });
    assert.equal(res.status, 413);
    assert.equal(res.data.code, 'FILE_TOO_LARGE');
  });

  it('blocks path traversal attempts in both HTTP routes and storage path resolver', async () => {
    const trav1 = await fetch(`${baseUrl}/api/v1/evidence/..%2Fserver.js`);
    assert.equal(trav1.status, 404);

    const trav2 = await fetch(`${baseUrl}/api/v1/evidence/..%2F..%2Fetc%2Fpasswd/file`);
    assert.equal(trav2.status, 404);

    assert.equal(resolveSafeStoragePath({ storageSource: 'vault', storageFilename: '../secret.txt' }, vaultDir), null);
    assert.equal(resolveSafeStoragePath({ storageSource: 'vault', storageFilename: 'not-a-uuid.png' }, vaultDir), null);
    assert.equal(resolveSafeStoragePath({ storageSource: 'imported', storageFilename: '../../package.json' }, vaultDir), null);
    assert.equal(resolveSafeStoragePath({ storageSource: 'imported', storageFilename: 'random.png' }, vaultDir), null);
    assert.equal(resolveSafeStoragePath({ storageSource: 'other', storageFilename: 'foo.png' }, vaultDir), null);
  });

  it('supports metadata update, FK validation, search/filter, and safe deletion removing vault file', async () => {
    const id = uploadedIds[0];
    const badFk = await jsonReq(`${baseUrl}/api/v1/evidence/${id}`, 'PUT', {
      findingId: 'FND-NONEXISTENT',
    });
    assert.equal(badFk.status, 404);
    assert.equal(badFk.data.code, 'FINDING_NOT_FOUND');

    const updated = await jsonReq(`${baseUrl}/api/v1/evidence/${id}`, 'PUT', {
      title: 'Renamed Proof PNG',
      description: 'Updated description for audit trail.',
      category: 'Retest Evidence',
    });
    assert.equal(updated.status, 200);
    assert.equal(updated.data.title, 'Renamed Proof PNG');
    assert.equal(updated.data.category, 'Retest Evidence');

    const filtered = await jsonReq(`${baseUrl}/api/v1/evidence?search=Renamed%20Proof&category=Retest%20Evidence`);
    assert.equal(filtered.status, 200);
    assert.equal(filtered.data.items.length, 1);

    const storageFile = path.join(vaultDir, updated.data.storageFilename);
    assert.equal(fs.existsSync(storageFile), true);

    const delRes = await jsonReq(`${baseUrl}/api/v1/evidence/${id}`, 'DELETE');
    assert.equal(delRes.status, 200);
    assert.equal(fs.existsSync(storageFile), false);
  });
});

describe('Retesting workflow, controlled lifecycle, and restart persistence', () => {
  let findingId;
  let beforeEvId;
  let afterEvId;
  let retestId;

  it('enforces evidence-required rules, blocks illegal transitions, tracks immutable status history, and updates dashboard metrics', async () => {
    // Create a dedicated finding to walk through the complete remediation lifecycle
    const finding = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      title: 'SQL Parameterization Lifecycle Test',
      category: 'Injection',
      owaspClassification: 'A03:2021',
      cweReference: 'CWE-89',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',
      confirmationState: 'Confirmed',
      status: 'Open',
    });
    assert.equal(finding.status, 201);
    findingId = finding.data.id;

    // Upload unique before and after evidence
    const beforeEv = await uploadReq({
      filename: 'before-sqli.txt',
      mimeType: 'text/plain',
      bytes: Buffer.from('GET /rest/products/search?q=test%27 HTTP/1.1 -> 500 SQLITE_ERROR'),
      fields: { title: 'Before-Test SQLi Response', category: 'Error Disclosure', assessmentId: 'ASM-JUICE-001', findingId },
    });
    assert.equal(beforeEv.status, 201);
    beforeEvId = beforeEv.data.id;

    const afterEv = await uploadReq({
      filename: 'after-sqli.txt',
      mimeType: 'text/plain',
      bytes: Buffer.from('GET /rest/products/search?q=test%27 HTTP/1.1 -> 200 [] parameterized safely'),
      fields: { title: 'After-Test Parameterized Response', category: 'Retest Evidence', assessmentId: 'ASM-JUICE-001', findingId },
    });
    assert.equal(afterEv.status, 201);
    afterEvId = afterEv.data.id;

    // Illegal lifecycle skip: Open -> Verified Fixed must fail
    const skip = await jsonReq(`${baseUrl}/api/v1/findings/${findingId}/transition`, 'POST', {
      status: 'Verified Fixed',
      verificationNotes: 'Attempted to skip lifecycle stages directly.',
    });
    assert.equal(skip.status, 400);
    assert.equal(skip.data.code, 'INVALID_STATUS_TRANSITION');

    // Retest claiming Successfully Remediated WITHOUT after-test evidence must fail
    const noAfterEv = await jsonReq(`${baseUrl}/api/v1/retests`, 'POST', {
      findingId,
      retestResult: 'Successfully Remediated',
      beforeEvidenceId: beforeEvId,
      verificationDetails: 'Claiming fixed without uploading after-test evidence.',
    });
    assert.equal(noAfterEv.status, 400);
    assert.equal(noAfterEv.data.code, 'EVIDENCE_REQUIRED');

    // Retest claiming Successfully Remediated WITH short verification details must fail
    const shortVerify = await jsonReq(`${baseUrl}/api/v1/retests`, 'POST', {
      findingId,
      retestResult: 'Successfully Remediated',
      beforeEvidenceId: beforeEvId,
      afterEvidenceId: afterEvId,
      verificationDetails: 'fixed',
    });
    assert.equal(shortVerify.status, 400);
    assert.equal(shortVerify.data.code, 'VERIFICATION_REQUIRED');

    // Valid step 1: Open -> In Remediation
    const step1 = await jsonReq(`${baseUrl}/api/v1/findings/${findingId}/transition`, 'POST', {
      status: 'In Remediation',
      verificationNotes: 'Assigned to engineering for parameterized query fix.',
    });
    assert.equal(step1.status, 200);
    assert.equal(step1.data.finding.status, 'In Remediation');

    // Valid step 2: In Remediation -> Retest Pending
    const step2 = await jsonReq(`${baseUrl}/api/v1/findings/${findingId}/transition`, 'POST', {
      status: 'Retest Pending',
      verificationNotes: 'Patch deployed to local lab container for verification.',
    });
    assert.equal(step2.status, 200);
    assert.equal(step2.data.finding.status, 'Retest Pending');

    // PUT /api/v1/findings/:id must not bypass retest/evidence requirement for Verified Fixed
    const putBypass = await jsonReq(`${baseUrl}/api/v1/findings/${findingId}`, 'PUT', {
      status: 'Verified Fixed',
      verificationNotes: 'Attempting direct PUT bypass without retest link.',
    });
    assert.equal(putBypass.status, 400);
    assert.equal(putBypass.data.code, 'EVIDENCE_REQUIRED');

    // Create inconclusive retest first; transitioning to Verified Fixed via it must fail
    const incRetest = await jsonReq(`${baseUrl}/api/v1/retests`, 'POST', {
      findingId,
      retestResult: 'Inconclusive',
      beforeEvidenceId: beforeEvId,
      testerNotes: 'Lab instance restarted mid-test.',
      verificationDetails: 'Partial run interrupted before payload check completed.',
    });
    assert.equal(incRetest.status, 201);

    const badTransition = await jsonReq(`${baseUrl}/api/v1/retests/${incRetest.data.id}/transition`, 'POST', {
      status: 'Verified Fixed',
      verificationNotes: 'Trying to close using an inconclusive retest.',
    });
    assert.equal(badTransition.status, 400);
    assert.equal(badTransition.data.code, 'OUTCOME_MISMATCH');

    const directBadTransition = await jsonReq(`${baseUrl}/api/v1/findings/${findingId}/transition`, 'POST', {
      status: 'Verified Fixed',
      retestId: incRetest.data.id,
      verificationNotes: 'Trying to close via finding endpoint with inconclusive retest.',
    });
    assert.equal(directBadTransition.status, 400);
    assert.equal(directBadTransition.data.code, 'OUTCOME_MISMATCH');

    // Valid Verified Fixed retest with full before/after comparison data
    const verifiedRetest = await jsonReq(`${baseUrl}/api/v1/retests`, 'POST', {
      findingId,
      retestResult: 'Successfully Remediated',
      beforeEvidenceId: beforeEvId,
      afterEvidenceId: afterEvId,
      originalRequest: "GET /rest/products/search?q=test' HTTP/1.1",
      originalResponse: '500 SQLITE_ERROR syntax error',
      remediationPerformed: 'Replaced string concatenation with bound parameters.',
      retestRequest: "GET /rest/products/search?q=test' HTTP/1.1",
      retestResponse: '200 OK {"status":"success","data":[]}',
      verificationDetails: 'Verified single-quote and UNION payloads return sanitized empty results.',
      testerNotes: 'Regression test suite also passed.',
      targetStatus: 'Verified Fixed',
    });
    assert.equal(verifiedRetest.status, 201);
    assert.equal(verifiedRetest.data.appliedStatus, 'Verified Fixed');
    retestId = verifiedRetest.data.id;

    // Finding with linked retests cannot be deleted (audit preservation)
    const delFinding = await jsonReq(`${baseUrl}/api/v1/findings/${findingId}`, 'DELETE');
    assert.equal(delFinding.status, 409);
    assert.equal(delFinding.data.code, 'FINDING_HAS_RETESTS');

    // Finding history must preserve all immutable lifecycle entries
    const histRes = await jsonReq(`${baseUrl}/api/v1/findings/${findingId}/history`);
    assert.equal(histRes.status, 200);
    assert.equal(histRes.data.history.length, 4);
    assert.equal(histRes.data.history[0].newStatus, 'Verified Fixed');
    assert.equal(histRes.data.history[0].retestId, retestId);
    assert.equal(histRes.data.retests.length, 2);

    // Retest dashboard reflects live SQLite totals
    const dash = await jsonReq(`${baseUrl}/api/v1/retests/dashboard`);
    assert.equal(dash.status, 200);
    assert.equal(dash.data.totals.totalRetests, 2);
    assert.equal(dash.data.totals.successfullyRemediated, 1);
    assert.equal(dash.data.totals.inconclusive, 1);
    assert.equal(dash.data.totals.stillPresent, 0);
  });

  it('persists vault files, SHA-256 verification, retest comparison data, and status history after server restart', async () => {
    await stopServer(server, app);
    const restarted = await startServer(dbFile, vaultDir);
    app = restarted.app;
    server = restarted.server;
    baseUrl = restarted.url;

    const verifyAfter = await jsonReq(`${baseUrl}/api/v1/evidence/${afterEvId}/verify`);
    assert.equal(verifyAfter.status, 200);
    assert.equal(verifyAfter.data.verified, true);

    const detail = await jsonReq(`${baseUrl}/api/v1/retests/${retestId}`);
    assert.equal(detail.status, 200);
    assert.equal(detail.data.retestResult, 'Successfully Remediated');
    assert.equal(detail.data.beforeEvidence.id, beforeEvId);
    assert.equal(detail.data.afterEvidence.id, afterEvId);
    assert.equal(detail.data.finding.status, 'Verified Fixed');
    assert.equal(detail.data.statusHistory.length, 4);
  });
});
