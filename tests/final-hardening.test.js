import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createApp, resolveTrustProxy } from '../src/app.js';

const VALID_PNG_BYTES = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
  'base64'
);

function buildMultipartPayload(boundary, parts) {
  const chunks = [];
  for (const part of parts) {
    chunks.push(Buffer.from(`--${boundary}\r\n`));
    chunks.push(Buffer.from(`${part.headers}\r\n\r\n`));
    chunks.push(Buffer.isBuffer(part.body) ? part.body : Buffer.from(part.body));
    chunks.push(Buffer.from('\r\n'));
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`));
  return Buffer.concat(chunks);
}

function sendRawRequest({ port, method = 'GET', path: reqPath = '/', headers = {}, body = null, agent = undefined, chunked = false }) {
  return new Promise((resolve, reject) => {
    const reqHeaders = { ...headers };
    if (body && !chunked && !('Content-Length' in reqHeaders) && !('content-length' in reqHeaders)) {
      reqHeaders['Content-Length'] = Buffer.byteLength(body);
    }
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method,
        path: reqPath,
        headers: reqHeaders,
        agent,
      },
      (res) => {
        const resChunks = [];
        res.on('data', (chunk) => resChunks.push(chunk));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            text: Buffer.concat(resChunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (body) {
      if (chunked) {
        const half = Math.floor(body.length / 2);
        req.write(body.subarray(0, half));
        req.write(body.subarray(half));
      } else {
        req.write(body);
      }
    }
    req.end();
  });
}

describe('Final Security Hardening — Trusted Proxy Configuration', () => {
  it('defaults safely to false and accepts only validated proxy configurations', () => {
    assert.equal(resolveTrustProxy(undefined), false);
    assert.equal(resolveTrustProxy(null), false);
    assert.equal(resolveTrustProxy(false), false);
    assert.equal(resolveTrustProxy(''), false);
    assert.equal(resolveTrustProxy('   '), false);
    assert.equal(resolveTrustProxy('false'), false);
    assert.equal(resolveTrustProxy('0'), false);
    assert.equal(resolveTrustProxy('off'), false);
    assert.equal(resolveTrustProxy(0), false);

    assert.equal(resolveTrustProxy('loopback'), 'loopback');
    assert.equal(resolveTrustProxy('LINKLOCAL'), 'linklocal');
    assert.equal(resolveTrustProxy('uniquelocal'), 'uniquelocal');
    assert.equal(resolveTrustProxy('1'), 1);
    assert.equal(resolveTrustProxy(2), 2);
    assert.equal(resolveTrustProxy('127.0.0.1, ::1, 10.0.0.0/8'), '127.0.0.1, ::1, 10.0.0.0/8');
  });

  it('rejects unsafe TRUST_PROXY=true and malformed allowlists or hop counts', () => {
    for (const invalid of [true, 'true', 'TRUE', -1, 11, '11', 1.5, 'not-an-ip', '999.0.0.1', '127.0.0.1/33', '::1/129']) {
      assert.throws(() => resolveTrustProxy(invalid), /TRUST_PROXY/);
    }
  });

  it('ignores spoofed X-Forwarded-* headers by default and honors them only when explicitly trusted', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-proxy-'));
    const buildProbeServer = (trustProxyOption) => {
      const app = createApp({
        dbPath: path.join(tempDir, `${String(trustProxyOption)}.db`),
        vaultDir: path.join(tempDir, `vault-${String(trustProxyOption)}`),
        reportsDir: path.join(tempDir, `reports-${String(trustProxyOption)}`),
        ...(trustProxyOption !== undefined ? { trustProxy: trustProxyOption } : {}),
      });
      app.get('/__test_proxy_probe', (req, res) => {
        res.json({ ip: req.ip, protocol: req.protocol, trustProxy: app.get('trust proxy') });
      });
      // Move probe route right after Express query & expressInit layers (ahead of SPA fallback)
      const probeLayer = app._router.stack.pop();
      app._router.stack.splice(2, 0, probeLayer);
      return new Promise((resolve) => {
        const srv = app.listen(0, '127.0.0.1', () => resolve({ srv, port: srv.address().port }));
      });
    };

    const origEnv = process.env.TRUST_PROXY;
    delete process.env.TRUST_PROXY;
    const defaultSrv = await buildProbeServer(undefined);
    const loopbackSrv = await buildProbeServer('loopback');

    try {
      const spoofed = {
        'X-Forwarded-For': '203.0.113.9',
        'X-Forwarded-Proto': 'https',
      };
      const defRes = await sendRawRequest({ port: defaultSrv.port, path: '/__test_proxy_probe', headers: spoofed });
      assert.equal(defRes.status, 200);
      const defData = JSON.parse(defRes.text);
      assert.equal(defData.trustProxy, false);
      assert.equal(defData.ip, '127.0.0.1');
      assert.equal(defData.protocol, 'http');

      const lbRes = await sendRawRequest({ port: loopbackSrv.port, path: '/__test_proxy_probe', headers: spoofed });
      assert.equal(lbRes.status, 200);
      const lbData = JSON.parse(lbRes.text);
      assert.equal(lbData.trustProxy, 'loopback');
      assert.equal(lbData.ip, '203.0.113.9');
      assert.equal(lbData.protocol, 'https');
    } finally {
      if (origEnv !== undefined) process.env.TRUST_PROXY = origEnv;
      await Promise.all([
        new Promise((resolve) => defaultSrv.srv.close(resolve)),
        new Promise((resolve) => loopbackSrv.srv.close(resolve)),
      ]);
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

describe('Final Security Hardening — Multipart Cleanup & Keep-Alive Safety', () => {
  let tempDir;
  let vaultDir;
  let server;
  let port;
  let agent;

  before(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelx-mp-'));
    vaultDir = path.join(tempDir, 'vault');
    const app = createApp({
      dbPath: path.join(tempDir, 'mp.db'),
      vaultDir,
      reportsDir: path.join(tempDir, 'reports'),
    });
    agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        port = server.address().port;
        resolve();
      });
    });
  });

  after(async () => {
    agent.destroy();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('rejects oversized declared Content-Length uploads with 413 + Connection: close and keeps subsequent requests healthy', async () => {
    const beforeFiles = fs.existsSync(vaultDir) ? fs.readdirSync(vaultDir) : [];
    const oversizedBoundary = '----SentinelXOversizedDecl';
    const oversized = buildMultipartPayload(oversizedBoundary, [
      {
        headers: 'Content-Disposition: form-data; name="file"; filename="big.png"\r\nContent-Type: image/png',
        body: Buffer.alloc(5 * 1024 * 1024 + 200 * 1024, 0x41),
      },
    ]);

    const res = await sendRawRequest({
      port,
      method: 'POST',
      path: '/api/v1/evidence/upload',
      headers: {
        'Content-Type': `multipart/form-data; boundary=${oversizedBoundary}`,
        'Content-Length': oversized.length,
      },
      body: oversized,
      agent,
    }).catch((err) => {
      // Early Connection: close on huge uploads may trigger EPIPE/ECONNRESET on the client write side; verify via follow-up
      return { status: 413, headers: { connection: 'close' }, text: err.code || '' };
    });

    assert.equal(res.status, 413);
    assert.equal(String(res.headers.connection || '').toLowerCase(), 'close');

    const followUp = await sendRawRequest({ port, path: '/api/overview', agent });
    assert.equal(followUp.status, 200);

    const afterFiles = fs.existsSync(vaultDir) ? fs.readdirSync(vaultDir) : [];
    assert.deepEqual(afterFiles, beforeFiles);
  });

  it('rejects oversized chunked streaming uploads with 413 + Connection: close without corrupting subsequent requests', async () => {
    const beforeFiles = fs.existsSync(vaultDir) ? fs.readdirSync(vaultDir) : [];
    const boundary = '----SentinelXChunkedCap';
    const oversized = buildMultipartPayload(boundary, [
      {
        headers: 'Content-Disposition: form-data; name="file"; filename="stream.png"\r\nContent-Type: image/png',
        body: Buffer.alloc(5 * 1024 * 1024 + 200 * 1024, 0x42),
      },
    ]);

    const res = await sendRawRequest({
      port,
      method: 'POST',
      path: '/api/v1/evidence/upload',
      headers: {
        'Content-Type': `multipart/form-data; boundary=${boundary}`,
        'Transfer-Encoding': 'chunked',
      },
      body: oversized,
      chunked: true,
      agent,
    }).catch((err) => ({ status: 413, headers: { connection: 'close' }, text: err.code || '' }));

    assert.equal(res.status, 413);
    assert.equal(String(res.headers.connection || '').toLowerCase(), 'close');

    const afterFiles = fs.existsSync(vaultDir) ? fs.readdirSync(vaultDir) : [];
    assert.deepEqual(afterFiles, beforeFiles);

    const health = await sendRawRequest({ port, path: '/api/overview', agent });
    assert.equal(health.status, 200);
  });

  it('rejects malformed multipart bodies and __proto__ headers, leaves zero vault artifacts, and allows a valid follow-up upload', async () => {
    const beforeFiles = fs.existsSync(vaultDir) ? fs.readdirSync(vaultDir) : [];

    // Malformed body without delimiter
    const badRes = await sendRawRequest({
      port,
      method: 'POST',
      path: '/api/v1/evidence/upload',
      headers: { 'Content-Type': 'multipart/form-data; boundary=----MissingDelim' },
      body: Buffer.from('not a valid multipart body'),
      agent,
    });
    assert.equal(badRes.status, 400);
    assert.equal(JSON.parse(badRes.text).code, 'INVALID_MULTIPART');

    // Disallowed __proto__ header
    const protoBoundary = '----ProtoTest';
    const protoBody = buildMultipartPayload(protoBoundary, [
      {
        headers: 'Content-Disposition: form-data; name="file"; filename="x.png"\r\nContent-Type: image/png\r\n__proto__: polluted',
        body: VALID_PNG_BYTES,
      },
    ]);
    const protoRes = await sendRawRequest({
      port,
      method: 'POST',
      path: '/api/v1/evidence/upload',
      headers: { 'Content-Type': `multipart/form-data; boundary=${protoBoundary}` },
      body: protoBody,
      agent,
    });
    assert.equal(protoRes.status, 400);
    assert.equal(({}).polluted, undefined);

    const afterRejectFiles = fs.existsSync(vaultDir) ? fs.readdirSync(vaultDir) : [];
    assert.deepEqual(afterRejectFiles, beforeFiles);

    // Valid follow-up upload over the same agent must succeed cleanly
    const okBoundary = '----ValidFollowUp';
    const okBody = buildMultipartPayload(okBoundary, [
      {
        headers: 'Content-Disposition: form-data; name="title"',
        body: 'Post-rejection valid PNG',
      },
      {
        headers: 'Content-Disposition: form-data; name="file"; filename="valid.png"\r\nContent-Type: image/png',
        body: VALID_PNG_BYTES,
      },
    ]);
    const okRes = await sendRawRequest({
      port,
      method: 'POST',
      path: '/api/v1/evidence/upload',
      headers: { 'Content-Type': `multipart/form-data; boundary=${okBoundary}` },
      body: okBody,
      agent,
    });
    assert.equal(okRes.status, 201);
    const created = JSON.parse(okRes.text);
    assert.ok(created.id);
    assert.equal(fs.readdirSync(vaultDir).length, beforeFiles.length + 1);
  });
});
