import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/app.js';

let app;
let server;
let baseUrl;

before(async () => {
  app = createApp({ dbPath: ':memory:', rateLimitOptions: { windowMs: 60_000, max: 4 } });
  server = await new Promise((resolve) => {
    const instance = app.listen(0, '127.0.0.1', () => resolve(instance));
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server) await new Promise((resolve) => server.close(resolve));
  app?.locals?.store?.close();
});

describe('Request protection middleware', () => {
  it('blocks cross-site browser mutations before route handlers', async () => {
    const response = await fetch(`${baseUrl}/api/sql-demo`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://attacker.example',
        'Sec-Fetch-Site': 'cross-site',
      },
      body: JSON.stringify({ username: 'alice' }),
    });
    assert.equal(response.status, 403);
    assert.equal((await response.json()).code, 'CROSS_SITE_REQUEST_BLOCKED');
  });

  it('rejects mismatched Origin even when Fetch Metadata is absent', async () => {
    const response = await fetch(`${baseUrl}/api/sql-demo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://attacker.example' },
      body: JSON.stringify({ username: 'alice' }),
    });
    assert.equal(response.status, 403);
    assert.equal((await response.json()).code, 'CROSS_ORIGIN_REQUEST_BLOCKED');
  });

  it('allows a same-origin mutation and exposes rate-limit headers', async () => {
    const response = await fetch(`${baseUrl}/api/sql-demo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: JSON.stringify({ username: 'alice' }),
    });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('ratelimit-limit'), '4');
    assert.equal(response.headers.get('ratelimit-remaining'), '1');
  });

  it('returns 429 with Retry-After after the configured request budget is exceeded', async () => {
    await fetch(`${baseUrl}/api/health`);
    const response = await fetch(`${baseUrl}/api/health`);
    assert.equal(response.status, 429);
    assert.equal((await response.json()).code, 'RATE_LIMITED');
    assert.ok(Number(response.headers.get('retry-after')) >= 1);
  });
});
