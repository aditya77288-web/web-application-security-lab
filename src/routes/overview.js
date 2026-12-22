import { Router } from 'express';
import { ASSESSMENT_OVERVIEW } from '../data/seed.js';

export const overviewRouter = Router();

overviewRouter.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'sentinelx-web-lab',
    timestamp: new Date().toISOString(),
  });
});

overviewRouter.get('/api/overview', (_req, res) => {
  res.json(ASSESSMENT_OVERVIEW);
});
