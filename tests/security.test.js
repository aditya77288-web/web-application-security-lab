import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/app.js';
import { calculateCvss31 } from '../src/services/cvss.js';
import { sanitizeOriginalFilename } from '../src/services/fileVault.js';

let tempDir;
let dbFile;
let vaultDir;
let server;
let app;
let baseUrl;

const PNG_BYTES = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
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

async function rawMultipart(contentType, rawBody) {
  const res = await fetch(`${baseUrl}/api/v1/evidence/upload`, {
    method: 'POST',
    headers: { 'Content-Type': contentType },
    body: rawBody,
  });
  const data = await res.json();
  return { status: res.status, data };
}

before(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-security-'));
  dbFile = path.join(tempDir, 'security.db');
  vaultDir = path.join(tempDir, 'vault');
  app = createApp({ dbPath: dbFile, vaultDir });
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

describe('Security regression tests — multipart uploads and vault integrity', () => {
  it('rejects empty 0-byte uploads', async () => {
    const res = await uploadReq({
      filename: 'empty.txt',
      mimeType: 'text/plain',
      bytes: Buffer.alloc(0),
    });
    assert.equal(res.status, 400);
    assert.equal(res.data.code, 'EMPTY_FILE');
  });

  it('rejects malformed multipart bodies, invalid boundaries, prototype keys, and multiple files', async () => {
    const noBoundary = await rawMultipart('multipart/form-data', '--abc\r\n');
    assert.equal(noBoundary.status, 400);
    assert.equal(noBoundary.data.code, 'INVALID_MULTIPART');

    const badBoundary = await rawMultipart('multipart/form-data; boundary="bad$bound!"', 'x');
    assert.equal(badBoundary.status, 400);
    assert.equal(badBoundary.data.code, 'INVALID_MULTIPART');

    const unterminated = await rawMultipart(
      'multipart/form-data; boundary=testbound',
      '--testbound\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\nhello'
    );
    assert.equal(unterminated.status, 400);
    assert.equal(unterminated.data.code, 'INVALID_MULTIPART');

    const protoPollution = await rawMultipart(
      'multipart/form-data; boundary=testbound',
      [
        '--testbound\r\nContent-Disposition: form-data; name="__proto__"\r\n\r\npolluted\r\n',
        '--testbound\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\nhello\r\n',
        '--testbound--\r\n',
      ].join('')
    );
    assert.equal(protoPollution.status, 400);
    assert.equal(protoPollution.data.code, 'INVALID_FIELD_NAME');

    const multiFile = await rawMultipart(
      'multipart/form-data; boundary=testbound',
      [
        '--testbound\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\nhello\r\n',
        '--testbound\r\nContent-Disposition: form-data; name="file"; filename="b.txt"\r\nContent-Type: text/plain\r\n\r\nworld\r\n',
        '--testbound--\r\n',
      ].join('')
    );
    assert.equal(multiFile.status, 400);
    assert.equal(multiFile.data.code, 'MULTIPLE_FILES');

    const badDelimiter = await rawMultipart(
      'multipart/form-data; boundary=testbound',
      '--testboundINVALID\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n\r\nhello\r\n--testbound--\r\n'
    );
    assert.equal(badDelimiter.status, 400);
    assert.equal(badDelimiter.data.code, 'INVALID_MULTIPART');
  });

  it('rejects too many multipart form parts cleanly', async () => {
    const parts = [];
    for (let i = 0; i < 30; i += 1) {
      parts.push(`--manyb\r\nContent-Disposition: form-data; name="f${i}"\r\n\r\nv${i}\r\n`);
    }
    parts.push('--manyb--\r\n');
    const res = await rawMultipart('multipart/form-data; boundary=manyb', parts.join(''));
    assert.equal(res.status, 400);
    assert.equal(res.data.code, 'TOO_MANY_PARTS');
  });

  it('detects corrupted and missing vault files during SHA-256 verification and refuses symlinks', async () => {
    const uploaded = await uploadReq({
      filename: 'integrity-check.txt',
      mimeType: 'text/plain',
      bytes: Buffer.from('Original uncorrupted evidence payload.'),
      fields: { title: 'Integrity Regression File', category: 'Log / JSON Output' },
    });
    assert.equal(uploaded.status, 201);
    const ev = uploaded.data;
    const storedPath = path.join(vaultDir, ev.storageFilename);

    // 1. Corrupt stored bytes on disk
    fs.writeFileSync(storedPath, 'Tampered payload!');
    const corruptCheck = await jsonReq(`${baseUrl}/api/v1/evidence/${ev.id}/verify`);
    assert.equal(corruptCheck.status, 200);
    assert.equal(corruptCheck.data.verified, false);
    assert.notEqual(corruptCheck.data.computedSha256, corruptCheck.data.storedSha256);

    // 2. Replace stored file with a symlink pointing outside vaultDir
    const outsideSecret = path.join(tempDir, 'outside.txt');
    fs.writeFileSync(outsideSecret, 'sensitive outside data');
    fs.unlinkSync(storedPath);
    fs.symlinkSync(outsideSecret, storedPath);

    const symlinkVerify = await jsonReq(`${baseUrl}/api/v1/evidence/${ev.id}/verify`);
    assert.equal(symlinkVerify.status, 403);
    assert.equal(symlinkVerify.data.code, 'INVALID_STORAGE_PATH');

    const symlinkFile = await jsonReq(`${baseUrl}/api/v1/evidence/${ev.id}/file`);
    assert.equal(symlinkFile.status, 403);
    assert.equal(symlinkFile.data.code, 'INVALID_STORAGE_PATH');

    // 3. Remove stored file completely
    fs.unlinkSync(storedPath);
    const missingVerify = await jsonReq(`${baseUrl}/api/v1/evidence/${ev.id}/verify`);
    assert.equal(missingVerify.status, 404);
    assert.equal(missingVerify.data.code, 'EVIDENCE_FILE_MISSING');

    const missingFile = await jsonReq(`${baseUrl}/api/v1/evidence/${ev.id}/file`);
    assert.equal(missingFile.status, 404);
    assert.equal(missingFile.data.code, 'EVIDENCE_FILE_MISSING');

    // Cleanup DB row
    const del = await jsonReq(`${baseUrl}/api/v1/evidence/${ev.id}`, 'DELETE');
    assert.equal(del.status, 200);
  });

  it('sets sandbox CSP header on legacy raw evidence image route', async () => {
    const res = await fetch(`${baseUrl}/evidence/Evidence-01-Sql-Error.png.png`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-security-policy'), "default-src 'none'; sandbox");
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  });
});

describe('Security regression tests — assessment, retest, and SQL/XSS invariants', () => {
  it('blocks partial assessment updates that revoke authorization or invert date ranges', async () => {
    const created = await jsonReq(`${baseUrl}/api/v1/assessments`, 'POST', {
      name: 'Auth & Date Guard Test',
      targetName: 'Lab API',
      targetUrl: 'https://lab.example.internal',
      authorizationConfirmed: true,
      status: 'In Progress',
      startDate: '2026-12-10',
      completionDate: '2026-12-20',
    });
    assert.equal(created.status, 201);
    const id = created.data.id;

    // Revoking authorization on an active assessment without sending status
    const revoke = await jsonReq(`${baseUrl}/api/v1/assessments/${id}`, 'PUT', {
      authorizationConfirmed: false,
    });
    assert.equal(revoke.status, 400);
    assert.equal(revoke.data.code, 'AUTHORIZATION_REQUIRED');

    // Setting completionDate earlier than existing startDate
    const invertDate = await jsonReq(`${baseUrl}/api/v1/assessments/${id}`, 'PUT', {
      completionDate: '2026-12-01',
    });
    assert.equal(invertDate.status, 400);
    assert.equal(invertDate.data.code, 'INVALID_DATE_RANGE');

    // Cleanup
    const del = await jsonReq(`${baseUrl}/api/v1/assessments/${id}`, 'DELETE');
    assert.equal(del.status, 200);
  });

  it('prevents identical before/after evidence, deleting in-use evidence, and tampering with Verified Fixed retests', async () => {
    const finding = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      title: 'Retest Integrity Regression Test',
      category: 'Input Validation',
      status: 'Open',
    });
    assert.equal(finding.status, 201);
    const findingId = finding.data.id;

    const beforeEv = await uploadReq({
      filename: 'reg-before.png',
      mimeType: 'image/png',
      bytes: PNG_BYTES,
      fields: { title: 'Regression Before PNG', category: 'Screenshot', findingId },
    });
    assert.equal(beforeEv.status, 201);

    const afterEv = await uploadReq({
      filename: 'reg-after.txt',
      mimeType: 'text/plain',
      bytes: Buffer.from('Verified fix output 200 OK without error details.'),
      fields: { title: 'Regression After TXT', category: 'Retest Evidence', findingId },
    });
    assert.equal(afterEv.status, 201);

    // Same evidence for both before and after must fail for Successfully Remediated
    const sameEv = await jsonReq(`${baseUrl}/api/v1/retests`, 'POST', {
      findingId,
      retestResult: 'Successfully Remediated',
      beforeEvidenceId: beforeEv.data.id,
      afterEvidenceId: beforeEv.data.id,
      verificationDetails: 'Attempting to reuse identical evidence for before and after.',
    });
    assert.equal(sameEv.status, 400);
    assert.equal(sameEv.data.code, 'DUPLICATE_EVIDENCE_COMPARISON');

    // Move through valid lifecycle to Retest Pending
    assert.equal(
      (
        await jsonReq(`${baseUrl}/api/v1/findings/${findingId}/transition`, 'POST', {
          status: 'In Remediation',
          verificationNotes: 'Engineering fix started.',
        })
      ).status,
      200
    );
    assert.equal(
      (
        await jsonReq(`${baseUrl}/api/v1/findings/${findingId}/transition`, 'POST', {
          status: 'Retest Pending',
          verificationNotes: 'Fix deployed for verification.',
        })
      ).status,
      200
    );

    // Create verified retest transitioning to Verified Fixed
    const retest = await jsonReq(`${baseUrl}/api/v1/retests`, 'POST', {
      findingId,
      retestResult: 'Successfully Remediated',
      beforeEvidenceId: beforeEv.data.id,
      afterEvidenceId: afterEv.data.id,
      verificationDetails: 'Repeated original payload and confirmed sanitized response.',
      targetStatus: 'Verified Fixed',
    });
    assert.equal(retest.status, 201);

    // Deleting before or after evidence referenced by a retest must be blocked (409)
    const delBefore = await jsonReq(`${baseUrl}/api/v1/evidence/${beforeEv.data.id}`, 'DELETE');
    assert.equal(delBefore.status, 409);
    assert.equal(delBefore.data.code, 'EVIDENCE_IN_USE');

    const delAfter = await jsonReq(`${baseUrl}/api/v1/evidence/${afterEv.data.id}`, 'DELETE');
    assert.equal(delAfter.status, 409);
    assert.equal(delAfter.data.code, 'EVIDENCE_IN_USE');

    // Downgrading a retest that already closed a finding as Verified Fixed must be blocked (409)
    const downgrade = await jsonReq(`${baseUrl}/api/v1/retests/${retest.data.id}`, 'PUT', {
      retestResult: 'Vulnerability Still Present',
    });
    assert.equal(downgrade.status, 409);
    assert.equal(downgrade.data.code, 'LOCKED_VERIFIED_RETEST');

    // Stripping afterEvidenceId from a locked Verified Fixed retest must be blocked
    const strip = await jsonReq(`${baseUrl}/api/v1/retests/${retest.data.id}`, 'PUT', {
      afterEvidenceId: null,
    });
    assert.equal(strip.status, 409);
    assert.equal(strip.data.code, 'LOCKED_VERIFIED_RETEST');
  });

  it('handles SQL injection strings and XSS payloads safely across search and storage', async () => {
    const sqliPayload = encodeURIComponent("' OR '1'='1'; DROP TABLE findings; --");
    for (const ep of ['assessments', 'findings', 'evidence', 'retests']) {
      const res = await jsonReq(`${baseUrl}/api/v1/${ep}?search=${sqliPayload}`);
      assert.equal(res.status, 200);
      assert.equal(Array.isArray(res.data.items), true);
    }

    // Confirm findings table is completely intact
    const fRes = await jsonReq(`${baseUrl}/api/v1/findings`);
    assert.equal(fRes.status, 200);
    assert.ok(fRes.data.total >= 2);

    // Store XSS payload safely as literal JSON data with nosniff + strict CSP headers
    const xssTitle = '<img src=x onerror=alert(1)><script>alert(2)</script>';
    const created = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      title: xssTitle,
      category: 'Cross-Site Scripting (XSS)',
      status: 'Open',
    });
    assert.equal(created.status, 201);
    assert.equal(created.data.title, xssTitle);
    assert.equal(created.headers.get('x-content-type-options'), 'nosniff');
    assert.match(created.headers.get('content-security-policy') || '', /script-src 'self'/);

    const del = await jsonReq(`${baseUrl}/api/v1/findings/${created.data.id}`, 'DELETE');
    assert.equal(del.status, 200);
  });

  it('blocks creating findings directly as Verified Fixed without retest evidence', async () => {
    const res = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      title: 'Bypass Verification Check',
      category: 'Input Validation',
      status: 'Verified Fixed',
      verificationNotes: 'Attempted to skip retest workflow on create.',
    });
    assert.equal(res.status, 400);
    assert.equal(res.data.code, 'EVIDENCE_REQUIRED');
  });

  it('rejects non-allowlisted extensions claimed as text/plain or application/json and strips bidi overrides', async () => {
    for (const [filename, mimeType, body] of [
      ['shell.jsp', 'text/plain', 'plain text'],
      ['page.aspx', 'text/plain', 'plain text'],
      ['runner.hta', 'text/plain', 'plain text'],
      ['data.csv', 'application/json', '{"ok":true}'],
    ]) {
      const res = await uploadReq({
        filename,
        mimeType,
        bytes: Buffer.from(body),
      });
      assert.equal(res.status, 400, filename);
      assert.equal(res.data.code, 'MIME_SPOOF_DETECTED', filename);
    }

    const spoofed = sanitizeOriginalFilename('report\u202Egnp.txt\x07\x7F');
    assert.ok(!spoofed.includes('\u202E'));
    assert.ok(!spoofed.includes('\x07'));
    assert.ok(!spoofed.includes('\x7F'));
    assert.equal(spoofed, 'reportgnp.txt');
  });

  it('returns 405 for unsupported HTTP methods on non-API paths and sets strict cross-domain/cache headers', async () => {
    for (const method of ['POST', 'PUT', 'DELETE', 'PATCH']) {
      const res = await fetch(`${baseUrl}/unknown-route`, { method });
      assert.equal(res.status, 405, method);
      assert.equal(res.headers.get('allow'), 'GET, HEAD');
      const body = await res.json();
      assert.equal(body.code, 'METHOD_NOT_ALLOWED');
    }

    const apiRoot = await fetch(`${baseUrl}/api`);
    assert.equal(apiRoot.status, 404);
    assert.equal(apiRoot.headers.get('cache-control'), 'no-store');
    assert.equal(apiRoot.headers.get('x-permitted-cross-domain-policies'), 'none');
  });

  it('rejects CVSS vectors with extra colons or prototype keys', () => {
    assert.throws(() =>
      calculateCvss31('CVSS:3.1/AV:N:extra/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')
    );
    assert.throws(() =>
      calculateCvss31('CVSS:3.1/__proto__:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')
    );
  });

  it('escapes SQL LIKE wildcards (% and _) in search filters', async () => {
    const pct = await jsonReq(`${baseUrl}/api/v1/assessments?search=${encodeURIComponent('%')}`);
    assert.equal(pct.status, 200);
    assert.equal(pct.data.total, 0);

    const under = await jsonReq(`${baseUrl}/api/v1/findings?search=${encodeURIComponent('___')}`);
    assert.equal(under.status, 200);
    assert.equal(under.data.total, 0);
  });

  it('preserves foreign-key and deletion invariants when findings have linked retests', async () => {
    const finding = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      title: 'Protected Retest History Finding',
      category: 'API Security',
      status: 'Open',
    });
    assert.equal(finding.status, 201);

    const retest = await jsonReq(`${baseUrl}/api/v1/retests`, 'POST', {
      findingId: finding.data.id,
      retestResult: 'Inconclusive',
      testerNotes: 'Initial retest logged.',
    });
    assert.equal(retest.status, 201);

    const delBlocked = await jsonReq(`${baseUrl}/api/v1/findings/${finding.data.id}`, 'DELETE');
    assert.equal(delBlocked.status, 409);
    assert.equal(delBlocked.data.code, 'FINDING_HAS_RETESTS');
  });
});

