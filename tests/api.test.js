import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/app.js';
import {
  DEFAULT_THEME,
  THEME_STORAGE_KEY,
  applyTheme,
  nextTheme,
  persistTheme,
  readStoredTheme,
  resolveTheme,
} from '../public/js/theme.js';

let app;
let server;
let baseUrl;

before(async () => {
  app = createApp({ dbPath: ':memory:' });
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

after(async () => {
  if (server) {
    await new Promise((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
  if (app?.locals?.store) {
    app.locals.store.close();
  }
});

describe('Security headers and server hardening', () => {
  it('omits X-Powered-By and sets defensive headers on HTML responses', async () => {
    const res = await fetch(`${baseUrl}/`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-powered-by'), null);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    assert.equal(res.headers.get('cross-origin-resource-policy'), 'same-origin');
    assert.ok(res.headers.get('permissions-policy'));
    const csp = res.headers.get('content-security-policy');
    assert.ok(csp && csp.includes("script-src 'self'"));
    assert.ok(csp.includes("object-src 'none'"));
  });

  it('sets Cache-Control: no-store on API responses', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const body = await res.json();
    assert.equal(body.status, 'ok');
    assert.equal(body.service, 'sentinelx-web-lab');
    assert.equal(body.checks.database, 'ok');
  });

  it('returns 204 for /favicon.ico and JSON 404 for unknown API routes', async () => {
    const fav = await fetch(`${baseUrl}/favicon.ico`);
    assert.equal(fav.status, 204);

    const unknown = await fetch(`${baseUrl}/api/does-not-exist`);
    assert.equal(unknown.status, 404);
    const body = await unknown.json();
    assert.equal(body.code, 'NOT_FOUND');
  });
});

describe('Malformed JSON and input validation handling', () => {
  it('returns clean JSON 400 with no stack trace for malformed JSON', async () => {
    const res = await fetch(`${baseUrl}/api/sql-demo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{bad json',
    });
    assert.equal(res.status, 400);
    assert.match(res.headers.get('content-type') || '', /application\/json/);
    const raw = await res.text();
    assert.ok(!raw.includes('SyntaxError'));
    assert.ok(!raw.includes('node_modules'));
    assert.ok(!raw.includes('<html'));
    const body = JSON.parse(raw);
    assert.equal(body.code, 'INVALID_JSON');
  });

  it('returns JSON 413 for payloads exceeding 64kb', async () => {
    const oversized = JSON.stringify({ username: 'a'.repeat(70 * 1024) });
    const res = await fetch(`${baseUrl}/api/sql-demo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: oversized,
    });
    assert.equal(res.status, 413);
    const body = await res.json();
    assert.equal(body.code, 'PAYLOAD_TOO_LARGE');
  });

  it('rejects non-object JSON arrays, non-string username, and >200 char input', async () => {
    const arrayRes = await fetch(`${baseUrl}/api/sql-demo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(['alice']),
    });
    assert.equal(arrayRes.status, 400);
    assert.equal((await arrayRes.json()).code, 'INVALID_BODY');

    const typeRes = await fetch(`${baseUrl}/api/sql-demo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 123 }),
    });
    assert.equal(typeRes.status, 400);
    assert.equal((await typeRes.json()).code, 'INVALID_USERNAME_TYPE');

    const longRes = await fetch(`${baseUrl}/api/sql-demo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'x'.repeat(201) }),
    });
    assert.equal(longRes.status, 400);
    assert.equal((await longRes.json()).code, 'USERNAME_TOO_LONG');
  });
});

describe('Preserved assessment data, evidence, and report delivery', () => {
  it('returns original overview data including F-01, T-02, and test matrix', async () => {
    const res = await fetch(`${baseUrl}/api/overview`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.metadata.preparedBy, 'Aditya Ola');
    assert.deepEqual(
      data.findings.map((f) => f.id),
      ['F-01', 'T-02']
    );
    assert.equal(data.testMatrix.length, 6);
  });

  it('lists all 5 original evidence screenshots with valid SHA-256 checksums', async () => {
    const res = await fetch(`${baseUrl}/api/evidence`);
    assert.equal(res.status, 200);
    const { items } = await res.json();
    assert.equal(items.length, 5);
    for (const item of items) {
      assert.equal(item.exists, true);
      assert.ok(item.sizeBytes > 0);
      assert.match(item.sha256, /^[a-f0-9]{64}$/);
    }
  });

  it('serves allowlisted evidence images and blocks traversal attempts', async () => {
    const okRes = await fetch(`${baseUrl}/evidence/Evidence-01-Sql-Error.png.png`);
    assert.equal(okRes.status, 200);
    assert.match(okRes.headers.get('content-type') || '', /image\/png/);

    const traversalRes = await fetch(`${baseUrl}/evidence/..%2Fserver.js`);
    assert.equal(traversalRes.status, 404);

    const unknownRes = await fetch(`${baseUrl}/evidence/not-in-allowlist.png`);
    assert.equal(unknownRes.status, 404);
  });

  it('downloads the preserved original DOCX assessment report', async () => {
    const res = await fetch(`${baseUrl}/api/report`);
    assert.equal(res.status, 200);
    assert.match(
      res.headers.get('content-type') || '',
      /vnd\.openxmlformats-officedocument\.wordprocessingml\.document/
    );
    const bytes = new Uint8Array(await res.arrayBuffer());
    assert.equal(bytes.length, 44745);
  });
});

describe('SQL injection prevention demonstration', () => {
  it('returns the baseline comparison runs matching secure_sql_demo.py', async () => {
    const res = await fetch(`${baseUrl}/api/sql-demo`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.users.length, 3);
    assert.equal(data.runs.length, 2);
    assert.deepEqual(data.runs[0].unsafe.rows, ['alice']);
    assert.deepEqual(data.runs[0].safe.rows, ['alice']);
    assert.deepEqual(data.runs[1].unsafe.rows, ['alice', 'bob', 'charlie']);
    assert.deepEqual(data.runs[1].safe.rows, []);
  });

  it('handles normal, tautology, and unclosed single-quote inputs accurately', async () => {
    const post = async (username) => {
      const res = await fetch(`${baseUrl}/api/sql-demo`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username }),
      });
      assert.equal(res.status, 200);
      return res.json();
    };

    const normal = await post('alice');
    assert.deepEqual(normal.unsafe.rows, ['alice']);
    assert.deepEqual(normal.safe.rows, ['alice']);

    const tautology = await post("' OR '1'='1' --");
    assert.deepEqual(tautology.unsafe.rows, ['alice', 'bob', 'charlie']);
    assert.deepEqual(tautology.safe.rows, []);

    const quote = await post("'");
    assert.equal(quote.unsafe.rows, null);
    assert.ok(quote.unsafe.error.includes('Database error'));
    assert.deepEqual(quote.safe.rows, []);
  });

  it('serves the recovered original scripts/secure_sql_demo.py read-only', async () => {
    const res = await fetch(`${baseUrl}/api/sql-demo/source`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.available, true);
    assert.equal(data.filename, 'scripts/secure_sql_demo.py');
    assert.ok(data.source.includes('import sqlite3'));
    assert.ok(data.source.includes('def safe_search'));
  });
});

describe('Theme preference helpers', () => {
  it('defaults to dark theme and validates stored values', () => {
    assert.equal(DEFAULT_THEME, 'dark');
    assert.equal(resolveTheme(null), 'dark');
    assert.equal(resolveTheme('invalid'), 'dark');
    assert.equal(resolveTheme('light'), 'light');
    assert.equal(resolveTheme('dark'), 'dark');
  });

  it('toggles cleanly and persists preference in storage', () => {
    assert.equal(nextTheme('dark'), 'light');
    assert.equal(nextTheme('light'), 'dark');

    const backing = new Map();
    const fakeStorage = {
      getItem: (k) => backing.get(k) ?? null,
      setItem: (k, v) => backing.set(k, v),
    };

    assert.equal(persistTheme('light', fakeStorage), true);
    assert.equal(backing.get(THEME_STORAGE_KEY), 'light');
    assert.equal(readStoredTheme(fakeStorage), 'light');

    const attrs = new Map();
    const fakeRoot = { setAttribute: (k, v) => attrs.set(k, v) };
    assert.equal(applyTheme('light', fakeRoot), 'light');
    assert.equal(attrs.get('data-theme'), 'light');
  });
});
