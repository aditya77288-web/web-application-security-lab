import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/app.js';
import { calculateCvss31 } from '../src/services/cvss.js';

let tempDir;
let dbFile;
let vaultDir;
let server;
let app;
let baseUrl;

async function startServer(targetDbPath, targetVaultDir = vaultDir) {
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
  return { status: res.status, data };
}

before(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-phase2-'));
  dbFile = path.join(tempDir, 'test.db');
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

describe('Database initialization and original lab seeding', () => {
  it('seeds ASM-JUICE-001, F-01, and T-02 accurately without fabricated CVSS scores', async () => {
    const asmRes = await jsonReq(`${baseUrl}/api/v1/assessments/ASM-JUICE-001`);
    assert.equal(asmRes.status, 200);
    assert.equal(asmRes.data.isOriginalSeed, true);
    assert.equal(asmRes.data.authorizationConfirmed, true);
    assert.equal(asmRes.data.findings.length, 2);

    const f01 = asmRes.data.findings.find((f) => f.id === 'F-01');
    const t02 = asmRes.data.findings.find((f) => f.id === 'T-02');
    assert.ok(f01 && t02);

    assert.equal(f01.severity, 'Medium');
    assert.equal(f01.confirmationState, 'Provisional');
    assert.equal(f01.cvssScore, null);
    assert.equal(f01.cvssVector, null);
    assert.equal(f01.owaspClassification, 'A05:2021');
    assert.equal(f01.cweReference, 'CWE-209');

    assert.equal(t02.severity, 'Informational');
    assert.equal(t02.confidence, 'Low');
    assert.equal(t02.confirmationState, 'Not Demonstrated');
    assert.equal(t02.cvssScore, null);
    assert.equal(t02.cvssVector, null);
    assert.equal(t02.owaspClassification, 'A03:2021');
    assert.equal(t02.cweReference, 'CWE-79');
  });

  it('prevents deleting protected original seeded records', async () => {
    const delAsm = await jsonReq(`${baseUrl}/api/v1/assessments/ASM-JUICE-001`, 'DELETE');
    assert.equal(delAsm.status, 409);
    assert.equal(delAsm.data.code, 'PROTECTED_RECORD');

    const delF01 = await jsonReq(`${baseUrl}/api/v1/findings/F-01`, 'DELETE');
    assert.equal(delF01.status, 409);
    assert.equal(delF01.data.code, 'PROTECTED_RECORD');

    const delT02 = await jsonReq(`${baseUrl}/api/v1/findings/T-02`, 'DELETE');
    assert.equal(delT02.status, 409);
    assert.equal(delT02.data.code, 'PROTECTED_RECORD');
  });

  it('serves OWASP Top 10, CWE, and status reference catalog', async () => {
    const res = await jsonReq(`${baseUrl}/api/v1/reference`);
    assert.equal(res.status, 200);
    assert.ok(res.data.assessmentStatuses.includes('In Progress'));
    assert.ok(res.data.findingStatuses.includes('Verified Fixed'));
    assert.ok(res.data.owaspTop10.length >= 10);
    assert.ok(res.data.cweReferences.some((c) => c.id === 'CWE-89'));
  });
});

describe('Assessment Management CRUD and validation', () => {
  it('enforces explicit authorization confirmation, safe HTTP URLs, and valid dates', async () => {
    const noAuth = await jsonReq(`${baseUrl}/api/v1/assessments`, 'POST', {
      name: 'Unauthorized Target',
      targetName: 'Example',
      targetUrl: 'https://example.internal',
      authorizationConfirmed: false,
    });
    assert.equal(noAuth.status, 400);
    assert.equal(noAuth.data.code, 'AUTHORIZATION_REQUIRED');

    const jsUrl = await jsonReq(`${baseUrl}/api/v1/assessments`, 'POST', {
      name: 'Bad Scheme',
      targetName: 'Example',
      targetUrl: 'javascript:alert(1)',
      authorizationConfirmed: true,
    });
    assert.equal(jsUrl.status, 400);
    assert.equal(jsUrl.data.code, 'UNSUPPORTED_URL_SCHEME');

    const credUrl = await jsonReq(`${baseUrl}/api/v1/assessments`, 'POST', {
      name: 'Creds In URL',
      targetName: 'Example',
      targetUrl: 'https://user:pass@example.internal',
      authorizationConfirmed: true,
    });
    assert.equal(credUrl.status, 400);
    assert.equal(credUrl.data.code, 'URL_CREDENTIALS_DISALLOWED');

    const badRange = await jsonReq(`${baseUrl}/api/v1/assessments`, 'POST', {
      name: 'Date Reversal',
      targetName: 'Example',
      targetUrl: 'https://example.internal',
      authorizationConfirmed: true,
      startDate: '2026-12-10',
      completionDate: '2026-12-01',
    });
    assert.equal(badRange.status, 400);
    assert.equal(badRange.data.code, 'INVALID_DATE_RANGE');
  });

  it('supports create, read, update, search, filter, sort, history, and cascade delete', async () => {
    const created = await jsonReq(`${baseUrl}/api/v1/assessments`, 'POST', {
      name: 'Staging Billing API Audit',
      targetName: 'Billing API v2',
      targetUrl: 'https://staging.billing.internal',
      description: 'Authorized API authorization review.',
      scope: '/api/v2/invoices/*',
      outOfScope: 'Production cluster',
      authorizationConfirmed: true,
      startDate: '2026-11-01',
      status: 'Planned',
    });
    assert.equal(created.status, 201);
    const id = created.data.id;
    assert.match(id, /^ASM-/);

    const updated = await jsonReq(`${baseUrl}/api/v1/assessments/${id}`, 'PUT', {
      status: 'In Progress',
      testerNotes: 'Token validation review underway.',
    });
    assert.equal(updated.status, 200);
    assert.equal(updated.data.status, 'In Progress');

    const filtered = await jsonReq(
      `${baseUrl}/api/v1/assessments?search=Billing&status=In%20Progress&sort=name`
    );
    assert.equal(filtered.status, 200);
    assert.equal(filtered.data.items.length, 1);
    assert.equal(filtered.data.items[0].id, id);

    const hist = await jsonReq(`${baseUrl}/api/v1/assessments/${id}/history`);
    assert.equal(hist.status, 200);
    assert.ok(hist.data.items.length >= 2);

    // Add a linked finding and verify non-cascade delete returns 409
    const linked = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: id,
      title: 'Temporary Cascade Test Finding',
      category: 'Broken Access Control',
      owaspClassification: 'A01:2021',
      cweReference: 'CWE-639',
      severity: 'High',
      confirmationState: 'Confirmed',
    });
    assert.equal(linked.status, 201);

    const blocked = await jsonReq(`${baseUrl}/api/v1/assessments/${id}`, 'DELETE');
    assert.equal(blocked.status, 409);
    assert.equal(blocked.data.code, 'ASSESSMENT_HAS_FINDINGS');

    const cascaded = await jsonReq(`${baseUrl}/api/v1/assessments/${id}?cascade=true`, 'DELETE');
    assert.equal(cascaded.status, 200);
    assert.equal(cascaded.data.deletedId, id);
    assert.equal(cascaded.data.removedFindings, 1);

    const gone = await jsonReq(`${baseUrl}/api/v1/findings/${linked.data.id}`);
    assert.equal(gone.status, 404);
  });
});

describe('Vulnerability Finding CRUD, validation, and server-side CVSS enforcement', () => {
  it('rejects missing assessment references, invalid enums, and bad OWASP/CWE codes', async () => {
    const missingAsm = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: 'ASM-DOES-NOT-EXIST',
      title: 'Orphan Finding',
      category: 'Injection',
    });
    assert.equal(missingAsm.status, 404);
    assert.equal(missingAsm.data.code, 'ASSESSMENT_NOT_FOUND');

    const badStatus = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      title: 'Bad Status',
      category: 'Injection',
      status: 'ImaginaryStatus',
    });
    assert.equal(badStatus.status, 400);
    assert.equal(badStatus.data.code, 'INVALID_ENUM');

    const badOwasp = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      title: 'Bad OWASP',
      category: 'Injection',
      owaspClassification: 'A99:2099',
    });
    assert.equal(badOwasp.status, 400);
    assert.equal(badOwasp.data.code, 'INVALID_OWASP');

    const badCwe = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      title: 'Bad CWE',
      category: 'Injection',
      cweReference: 'CWE-000000',
    });
    assert.equal(badCwe.status, 400);
    assert.equal(badCwe.data.code, 'INVALID_CWE');
  });

  it('recomputes CVSS score server-side, updates status, filters, and deletes', async () => {
    const created = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: 'ASM-JUICE-001',
      title: 'Simulated Lab High Finding',
      category: 'Injection',
      owaspClassification: 'A03:2021',
      cweReference: 'CWE-89',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',
      cvssScore: 1.0, // spoofed score must be ignored in favor of server calc (8.1)
      confidence: 'High',
      confirmationState: 'Confirmed',
      status: 'Open',
    });
    assert.equal(created.status, 201);
    assert.equal(created.data.cvssScore, 8.1);
    assert.equal(created.data.severity, 'High');

    const inRemediation = await jsonReq(`${baseUrl}/api/v1/findings/${created.data.id}`, 'PUT', {
      status: 'In Remediation',
      verificationNotes: 'Engineering preparing parameterized query patch.',
    });
    assert.equal(inRemediation.status, 200);
    assert.equal(inRemediation.data.status, 'In Remediation');

    const retestPending = await jsonReq(`${baseUrl}/api/v1/findings/${created.data.id}`, 'PUT', {
      status: 'Retest Pending',
      verificationNotes: 'Patch deployed to staging; awaiting verification retest.',
    });
    assert.equal(retestPending.status, 200);
    assert.equal(retestPending.data.status, 'Retest Pending');

    const filtered = await jsonReq(
      `${baseUrl}/api/v1/findings?severity=High&status=Retest%20Pending&assessmentId=ASM-JUICE-001`
    );
    assert.equal(filtered.status, 200);
    assert.equal(filtered.data.items.length, 1);

    const dash = await jsonReq(`${baseUrl}/api/v1/dashboard`);
    assert.equal(dash.status, 200);
    assert.equal(dash.data.totals.high, 1);
    assert.equal(dash.data.totals.retestPending, 1);

    const deleted = await jsonReq(`${baseUrl}/api/v1/findings/${created.data.id}`, 'DELETE');
    assert.equal(deleted.status, 200);
  });
});

describe('FIRST CVSS v3.1 Base Score Calculator', () => {
  const referenceVectors = [
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8, 'Critical'],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N', 8.1, 'High'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1, 'Medium'],
    ['CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N', 1.8, 'Low'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0.0, 'Informational'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0, 'Critical'],
  ];

  it('matches official FIRST CVSS v3.1 reference base scores', async () => {
    for (const [vector, expectedScore, expectedSeverity] of referenceVectors) {
      const local = calculateCvss31(vector);
      assert.equal(local.baseScore, expectedScore, vector);
      assert.equal(local.severity, expectedSeverity, vector);

      const apiRes = await jsonReq(`${baseUrl}/api/v1/cvss/calculate`, 'POST', { vector });
      assert.equal(apiRes.status, 200);
      assert.equal(apiRes.data.baseScore, expectedScore);
      assert.equal(apiRes.data.severity, expectedSeverity);
    }
  });

  it('rejects malformed or incomplete vectors', async () => {
    const res = await jsonReq(`${baseUrl}/api/v1/cvss/calculate`, 'POST', {
      vector: 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    });
    assert.equal(res.status, 400);
    assert.equal(res.data.code, 'INVALID_CVSS_INPUT');
  });
});

describe('SQLite persistence across application restarts', () => {
  it('retains created assessments, findings, and audit history after server restart', async () => {
    const createdAsm = await jsonReq(`${baseUrl}/api/v1/assessments`, 'POST', {
      name: 'Restart Persistence Target',
      targetName: 'Internal Auth Gateway',
      targetUrl: 'https://auth.internal.example',
      authorizationConfirmed: true,
      status: 'Completed',
    });
    assert.equal(createdAsm.status, 201);

    const createdFinding = await jsonReq(`${baseUrl}/api/v1/findings`, 'POST', {
      assessmentId: createdAsm.data.id,
      title: 'Persisted Test Finding',
      category: 'Authentication & Session',
      owaspClassification: 'A07:2021',
      cweReference: 'CWE-287',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
      confirmationState: 'Confirmed',
      status: 'Open',
    });
    assert.equal(createdFinding.status, 201);

    // Restart server pointing at the exact same SQLite database file
    await stopServer(server, app);
    const restarted = await startServer(dbFile);
    app = restarted.app;
    server = restarted.server;
    baseUrl = restarted.url;

    const fetchedAsm = await jsonReq(`${baseUrl}/api/v1/assessments/${createdAsm.data.id}`);
    assert.equal(fetchedAsm.status, 200);
    assert.equal(fetchedAsm.data.name, 'Restart Persistence Target');
    assert.equal(fetchedAsm.data.findings.length, 1);
    assert.equal(fetchedAsm.data.findings[0].cvssScore, 6.1);

    const dash = await jsonReq(`${baseUrl}/api/v1/dashboard`);
    assert.equal(dash.status, 200);
    assert.ok(dash.data.totals.assessments >= 2);
    assert.ok(dash.data.totals.completedAssessments >= 1);
    assert.ok(dash.data.totals.findings >= 3);
    assert.ok(dash.data.recentActivity.length >= 2);
  });
});
