import { Router } from 'express';
import { validateSqlDemoBody } from '../middleware/validate.js';
import {
  getBaselineDemoRun,
  getOriginalPythonSource,
  simulateSafeSearch,
  simulateUnsafeSearch,
} from '../services/sqlDemoService.js';

export const sqlDemoRouter = Router();

sqlDemoRouter.get('/api/sql-demo', (_req, res) => {
  res.json(getBaselineDemoRun());
});

sqlDemoRouter.post('/api/sql-demo', validateSqlDemoBody, (req, res) => {
  const username = req.validatedUsername;
  res.json({
    input: username,
    unsafe: simulateUnsafeSearch(username),
    safe: simulateSafeSearch(username),
  });
});

sqlDemoRouter.get('/api/sql-demo/source', async (_req, res, next) => {
  try {
    const payload = await getOriginalPythonSource();
    if (!payload.available) {
      return res.status(404).json({
        error: 'Original Python demonstration script is unavailable',
        code: 'SOURCE_NOT_FOUND',
      });
    }
    return res.json(payload);
  } catch (err) {
    return next(err);
  }
});
