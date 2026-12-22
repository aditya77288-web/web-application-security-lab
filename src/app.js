import express from 'express';
import path from 'node:path';
import { getGeneratedReportsDir, getVaultDir, PUBLIC_DIR } from './config/paths.js';
import { errorHandler, notFoundApiHandler } from './middleware/errorHandler.js';
import { securityHeaders } from './middleware/securityHeaders.js';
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

export function createApp(options = {}) {
  const store = options.store || createStore(options.dbPath);
  const vaultDir = options.vaultDir || getVaultDir();
  const reportsDir = options.reportsDir || getGeneratedReportsDir();

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.locals.store = store;
  app.locals.vaultDir = vaultDir;
  app.locals.reportsDir = reportsDir;

  app.use(securityHeaders);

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
