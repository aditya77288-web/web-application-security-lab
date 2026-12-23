import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/app.js';

const ROOT_DIR = process.cwd();

function spawnServerWithEnv(extraEnv = {}) {
  return new Promise((resolve, reject) => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-bind-'));
    const env = {
      ...process.env,
      PORT: '0',
      SENTINELX_DB_PATH: path.join(tempDir, 'bind.db'),
      SENTINELX_VAULT_DIR: path.join(tempDir, 'vault'),
      SENTINELX_GENERATED_REPORTS_DIR: path.join(tempDir, 'reports'),
      ...extraEnv,
    };
    if (!('HOST' in extraEnv)) {
      delete env.HOST;
    }

    const child = spawn(process.execPath, [path.join(ROOT_DIR, 'server.js')], {
      cwd: ROOT_DIR,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGKILL');
        fs.rmSync(tempDir, { recursive: true, force: true });
        reject(new Error(`Server startup timed out. stdout=${stdout} stderr=${stderr}`));
      }
    }, 8000);

    const stop = () =>
      new Promise((resStop) => {
        const done = () => {
          fs.rmSync(tempDir, { recursive: true, force: true });
          resStop();
        };
        if (child.exitCode !== null) {
          done();
          return;
        }
        child.once('exit', done);
        child.kill('SIGTERM');
      });

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
      const match = stdout.match(/bound to ([^:]+):(\d+)\)/);
      if (match && !settled) {
        settled = true;
        clearTimeout(timer);
        resolve({
          boundHost: match[1],
          boundPort: Number(match[2]),
          stdout,
          stop,
        });
      }
    });

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });

    child.once('exit', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        fs.rmSync(tempDir, { recursive: true, force: true });
        reject(new Error(`Server exited early with code ${code}. stdout=${stdout} stderr=${stderr}`));
      }
    });
  });
}

describe('P1 — Default server binding & HOST override', () => {
  it('binds to loopback 127.0.0.1 by default and logs the actual bound address', async () => {
    const proc = await spawnServerWithEnv();
    try {
      assert.equal(proc.boundHost, '127.0.0.1');
      assert.ok(proc.boundPort > 0);
      assert.ok(proc.stdout.includes(`http://127.0.0.1:${proc.boundPort}`));
      const res = await fetch(`http://127.0.0.1:${proc.boundPort}/api/health`);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.status, 'ok');
    } finally {
      await proc.stop();
    }
  });

  it('honors explicit HOST=0.0.0.0 override when configured', async () => {
    const proc = await spawnServerWithEnv({ HOST: '0.0.0.0' });
    try {
      assert.equal(proc.boundHost, '0.0.0.0');
      assert.ok(proc.boundPort > 0);
      assert.ok(proc.stdout.includes(`bound to 0.0.0.0:${proc.boundPort}`));
      const res = await fetch(`http://127.0.0.1:${proc.boundPort}/api/health`);
      assert.equal(res.status, 200);
    } finally {
      await proc.stop();
    }
  });
});

describe('P1 — Clickjacking protection, CSP hardening, self-hosted fonts, and archived report preview integrity', () => {
  let tempDir;
  let vaultDir;
  let reportsDir;
  let app;
  let server;
  let baseUrl;

  before(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-p1-'));
    vaultDir = path.join(tempDir, 'vault');
    reportsDir = path.join(tempDir, 'reports');
    app = createApp({
      dbPath: path.join(tempDir, 'p1.db'),
      vaultDir,
      reportsDir,
    });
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

  it('sets frame-ancestors self, X-Frame-Options SAMEORIGIN, and removes Google Fonts from main CSP', async () => {
    const res = await fetch(`${baseUrl}/`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-frame-options'), 'SAMEORIGIN');

    const csp = res.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("frame-ancestors 'self'"), `Missing frame-ancestors 'self': ${csp}`);
    assert.ok(csp.includes("script-src 'self'"), `Missing script-src 'self': ${csp}`);
    assert.ok(csp.includes("object-src 'none'"), `Missing object-src 'none': ${csp}`);
    assert.ok(csp.includes("style-src 'self'"), `Missing style-src 'self': ${csp}`);
    assert.ok(csp.includes("font-src 'self'"), `Missing font-src 'self': ${csp}`);
    assert.ok(!csp.includes('fonts.googleapis.com'), 'CSP must not allow fonts.googleapis.com');
    assert.ok(!csp.includes('fonts.gstatic.com'), 'CSP must not allow fonts.gstatic.com');
  });

  it('removes external Google Fonts links and serves self-hosted JetBrains Mono font files cleanly', async () => {
    const html = await (await fetch(`${baseUrl}/`)).text();
    assert.ok(!html.includes('fonts.googleapis.com'), 'index.html must not reference fonts.googleapis.com');
    assert.ok(!html.includes('fonts.gstatic.com'), 'index.html must not reference fonts.gstatic.com');

    for (const cssFile of ['tokens.css', 'layout.css', 'components.css']) {
      const css = fs.readFileSync(path.join(ROOT_DIR, 'public/styles', cssFile), 'utf8');
      assert.ok(!css.includes('fonts.googleapis.com'), `${cssFile} must not reference fonts.googleapis.com`);
      assert.ok(!css.includes('fonts.gstatic.com'), `${cssFile} must not reference fonts.gstatic.com`);
    }

    for (const asset of [
      '/fonts/JetBrainsMono-Regular.ttf',
      '/fonts/JetBrainsMono-Medium.ttf',
      '/fonts/LICENSE-JetBrainsMono.txt',
    ]) {
      const res = await fetch(`${baseUrl}${asset}`);
      assert.equal(res.status, 200, asset);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      const buf = Buffer.from(await res.arrayBuffer());
      assert.ok(buf.length > 500, `${asset} unexpectedly small`);
    }
  });

  it('keeps sandboxed HTML preview CSP compatible with same-origin iframe embedding and flags live PDF re-renders', async () => {
    // Create an isolated assessment & finding so we can prove live re-render reflects post-generation edits
    const asmRes = await fetch(`${baseUrl}/api/v1/assessments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Preview Integrity Assessment',
        targetName: 'Local Test Target',
        targetUrl: 'http://127.0.0.1:9090',
        authorizationConfirmed: true,
        status: 'In Progress',
      }),
    });
    assert.equal(asmRes.status, 201);
    const asm = await asmRes.json();

    const fRes = await fetch(`${baseUrl}/api/v1/findings`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assessmentId: asm.id,
        title: 'Original Snapshot Title',
        category: 'Security Misconfiguration',
        severity: 'Low',
        status: 'Open',
      }),
    });
    assert.equal(fRes.status, 201);
    const finding = await fRes.json();

    // Generate archived PDF and archived HTML reports
    const pdfGenRes = await fetch(`${baseUrl}/api/v1/reports/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assessmentId: asm.id,
        format: 'pdf',
        title: 'Archived PDF Snapshot Report',
      }),
    });
    assert.equal(pdfGenRes.status, 201);
    const pdfReport = await pdfGenRes.json();

    const htmlGenRes = await fetch(`${baseUrl}/api/v1/reports/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assessmentId: asm.id,
        format: 'html',
        title: 'Archived HTML Snapshot Report',
      }),
    });
    assert.equal(htmlGenRes.status, 201);
    const htmlReport = await htmlGenRes.json();

    // Modify finding AFTER report generation
    const updRes = await fetch(`${baseUrl}/api/v1/findings/${finding.id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Modified After PDF Generation' }),
    });
    assert.equal(updRes.status, 200);

    // 1. Live HTML re-render for PDF must warn clearly and carry strict clickjacking + sandbox headers
    const liveHtmlRes = await fetch(`${baseUrl}${pdfReport.previewUrl}?mode=html`);
    assert.equal(liveHtmlRes.status, 200);
    assert.equal(liveHtmlRes.headers.get('x-frame-options'), 'SAMEORIGIN');
    assert.equal(liveHtmlRes.headers.get('x-sentinelx-preview-mode'), 'live-rerender');
    const previewCsp = liveHtmlRes.headers.get('content-security-policy') || '';
    assert.ok(previewCsp.includes("frame-ancestors 'self'"), previewCsp);
    assert.ok(previewCsp.includes("script-src 'none'"), previewCsp);
    assert.ok(previewCsp.includes("object-src 'none'"), previewCsp);
    assert.ok(previewCsp.includes('sandbox'), previewCsp);
    assert.ok(previewCsp.includes("style-src 'unsafe-inline'"), previewCsp);
    assert.ok(previewCsp.includes('img-src data:'), previewCsp);

    const liveHtml = await liveHtmlRes.text();
    assert.ok(liveHtml.includes('LIVE RE-RENDER — NOT AN IMMUTABLE HISTORICAL SNAPSHOT'));
    assert.ok(liveHtml.includes('SHA-256-verified archived PDF'));
    assert.ok(liveHtml.includes('Modified After PDF Generation'));

    // 2. Archived HTML file must stay immutable (original title, no live warning banner)
    const archivedHtmlRes = await fetch(`${baseUrl}${htmlReport.previewUrl}`);
    assert.equal(archivedHtmlRes.status, 200);
    assert.equal(archivedHtmlRes.headers.get('x-frame-options'), 'SAMEORIGIN');
    assert.equal(archivedHtmlRes.headers.get('x-sentinelx-preview-mode'), 'archived-file');
    const archivedHtml = await archivedHtmlRes.text();
    assert.ok(archivedHtml.includes('Original Snapshot Title'));
    assert.ok(!archivedHtml.includes('Modified After PDF Generation'));
    assert.ok(!archivedHtml.includes('LIVE RE-RENDER — NOT AN IMMUTABLE HISTORICAL SNAPSHOT'));

    // 3. Archived PDF preview & download must retain clickjacking headers and exact SHA-256 match
    const pdfInlineRes = await fetch(`${baseUrl}${pdfReport.previewUrl}`);
    assert.equal(pdfInlineRes.status, 200);
    assert.equal(pdfInlineRes.headers.get('x-frame-options'), 'SAMEORIGIN');
    assert.equal(pdfInlineRes.headers.get('x-sentinelx-preview-mode'), 'archived-file');
    const inlineCsp = pdfInlineRes.headers.get('content-security-policy') || '';
    assert.ok(inlineCsp.includes("frame-ancestors 'self'"), inlineCsp);
    assert.ok(inlineCsp.includes('sandbox'), inlineCsp);
    const pdfBytes = Buffer.from(await pdfInlineRes.arrayBuffer());
    const computedInlineHash = crypto.createHash('sha256').update(pdfBytes).digest('hex');
    assert.equal(computedInlineHash, pdfReport.sha256Hash);

    const pdfDlRes = await fetch(`${baseUrl}${pdfReport.downloadUrl}`);
    assert.equal(pdfDlRes.status, 200);
    assert.equal(pdfDlRes.headers.get('x-frame-options'), 'SAMEORIGIN');
    const dlBytes = Buffer.from(await pdfDlRes.arrayBuffer());
    assert.equal(crypto.createHash('sha256').update(dlBytes).digest('hex'), pdfReport.sha256Hash);

    const verifyOk = await (await fetch(`${baseUrl}${pdfReport.verifyUrl}`)).json();
    assert.equal(verifyOk.verified, true);
    assert.equal(verifyOk.computedSha256, pdfReport.sha256Hash);

    // Tamper check confirms verify catches modified PDF bytes on disk
    const pdfPath = path.join(reportsDir, pdfReport.storageFilename);
    fs.writeFileSync(pdfPath, Buffer.concat([dlBytes, Buffer.from('x')]));
    const verifyBad = await (await fetch(`${baseUrl}${pdfReport.verifyUrl}`)).json();
    assert.equal(verifyBad.verified, false);
    fs.writeFileSync(pdfPath, dlBytes);

    // Verify preview UI source contains explicit warning copy and keeps empty sandbox=""
    const uiSrc = fs.readFileSync(path.join(ROOT_DIR, 'public/js/views/reports.js'), 'utf8');
    assert.ok(uiSrc.includes("iframe.setAttribute('sandbox', '')"));
    assert.ok(uiSrc.includes('Live Re-Render — Not an Immutable Historical Snapshot'));
    assert.ok(uiSrc.includes('may differ from the originally generated, SHA-256-verified archived PDF'));
  });
});
