import express from 'express';
import { isIP } from 'node:net';
import path from 'node:path';
import { getGeneratedReportsDir, getVaultDir, PUBLIC_DIR } from './config/paths.js';
import { errorHandler, notFoundApiHandler } from './middleware/errorHandler.js';
import { securityHeaders } from './middleware/securityHeaders.js';
import { createApiRateLimiter, sameOriginMutationGuard } from './middleware/requestProtection.js';
import { createAssessmentsRouter } from './routes/assessments.js';
import { cvssRouter } from './routes/cvss.js';
import { createDashboardRouter } from './routes/dashboard.js';
import { evidenceRouter } from './routes/evidence.js';
import { createEvidenceVaultRouter } from './routes/evidenceVault.js';
import { createFindingsRouter } from './routes/findings.js';
import { overviewRouter } from './routes/overview.js';
import { reportRouter } from './routes/report.js';
import { createReportsRouter } from './routes/reports.js';
import { createRetestsRouter } from './routes/retests.js';
import { sqlDemoRouter } from './routes/sqlDemo.js';
import { createStore } from './services/store.js';

const NAMED_PROXY_RANGES = new Set(['loopback', 'linklocal', 'uniquelocal']);
const MAX_TRUSTED_PROXY_HOPS = 10;

function isValidIpOrCidr(entry) {
  if (!entry) return false;
  if (NAMED_PROXY_RANGES.has(entry)) return true;
  const slashIdx = entry.indexOf('/');
  if (slashIdx === -1) {
    return isIP(entry) !== 0;
  }
  const ipPart = entry.slice(0, slashIdx);
  const prefixPart = entry.slice(slashIdx + 1);
  const version = isIP(ipPart);
  if (version === 0 || !/^\d+$/.test(prefixPart)) return false;
  const prefix = Number(prefixPart);
  return version === 4 ? prefix >= 0 && prefix <= 32 : prefix >= 0 && prefix <= 128;
}

export function resolveTrustProxy(rawValue) {
  if (rawValue === undefined || rawValue === null || rawValue === false) {
    return false;
  }
  if (rawValue === true) {
    throw new Error('TRUST_PROXY=true is unsafe and disallowed; specify false, loopback, a hop count (0-10), or an IP/CIDR allowlist.');
  }
  if (typeof rawValue === 'number') {
    if (!Number.isInteger(rawValue) || rawValue < 0 || rawValue > MAX_TRUSTED_PROXY_HOPS) {
      throw new Error(`Invalid TRUST_PROXY hop count: ${rawValue}. Expected an integer between 0 and ${MAX_TRUSTED_PROXY_HOPS}.`);
    }
    return rawValue === 0 ? false : rawValue;
  }
  if (typeof rawValue !== 'string') {
    throw new Error('Invalid TRUST_PROXY configuration value.');
  }

  const normalized = rawValue.trim().toLowerCase();
  if (!normalized || normalized === 'false' || normalized === '0' || normalized === 'off') {
    return false;
  }
  if (normalized === 'true') {
    throw new Error('TRUST_PROXY=true is unsafe and disallowed; specify false, loopback, a hop count (0-10), or an IP/CIDR allowlist.');
  }
  if (/^\d+$/.test(normalized)) {
    const hops = Number(normalized);
    if (!Number.isInteger(hops) || hops < 0 || hops > MAX_TRUSTED_PROXY_HOPS) {
      throw new Error(`Invalid TRUST_PROXY hop count: ${rawValue}. Expected an integer between 0 and ${MAX_TRUSTED_PROXY_HOPS}.`);
    }
    return hops === 0 ? false : hops;
  }
  if (NAMED_PROXY_RANGES.has(normalized)) {
    return normalized;
  }

  const entries = rawValue
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  if (entries.length === 0 || !entries.every(isValidIpOrCidr)) {
    throw new Error(`Invalid TRUST_PROXY allowlist: "${rawValue}". Use false, loopback, linklocal, uniquelocal, a hop count (0-10), or comma-separated IP/CIDR values.`);
  }
  return entries.join(', ');
}

export function createApp(options = {}) {
  const store = options.store || createStore(options.dbPath);
  const vaultDir = options.vaultDir || getVaultDir();
  const reportsDir = options.reportsDir || getGeneratedReportsDir();
  const trustProxy = resolveTrustProxy(
    Object.hasOwn(options, 'trustProxy') ? options.trustProxy : process.env.TRUST_PROXY
  );

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', trustProxy);
  app.locals.store = store;
  app.locals.vaultDir = vaultDir;
  app.locals.reportsDir = reportsDir;

  app.use(securityHeaders);
  app.use(createApiRateLimiter(options.rateLimitOptions));
  app.use(sameOriginMutationGuard);

  app.get('/api/health', (_req, res) => {
    try {
      store.checkHealth();
      return res.json({ status: 'ok', service: 'sentinelx-web-lab', checks: { database: 'ok' }, timestamp: new Date().toISOString() });
    } catch {
      return res.status(503).json({ status: 'unavailable', service: 'sentinelx-web-lab', checks: { database: 'failed' }, timestamp: new Date().toISOString() });
    }
  });

  // express.json only parses JSON Content-Types; multipart/form-data upload streams remain untouched
  app.use(express.json({ limit: '64kb', strict: true }));

  // Phase 2 & Phase 3 v1 management APIs
  app.use(createDashboardRouter(store));
  app.use(createAssessmentsRouter(store));
  app.use(createFindingsRouter(store));
  app.use(createEvidenceVaultRouter(store, vaultDir));
  app.use(createRetestsRouter(store));
  app.use(createReportsRouter(store, vaultDir, reportsDir));
  app.use(cvssRouter);

  // Preserved Phase 1 & legacy endpoints
  app.use(overviewRouter);
  app.use(evidenceRouter);
  app.use(sqlDemoRouter);
  app.use(reportRouter);

  app.use(express.static(PUBLIC_DIR, { dotfiles: 'ignore', index: 'index.html' }));

  app.get('/favicon.ico', (_req, res) => {
    res.status(204).end();
  });

  app.use('/api', notFoundApiHandler);

  app.use((req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.setHeader('Allow', 'GET, HEAD');
      return res.status(405).json({
        error: 'Method not allowed',
        code: 'METHOD_NOT_ALLOWED',
      });
    }
    return res.sendFile(path.join(PUBLIC_DIR, 'index.html'), (err) => {
      if (err) next(err);
    });
  });

  app.use(errorHandler);

  return app;
}
