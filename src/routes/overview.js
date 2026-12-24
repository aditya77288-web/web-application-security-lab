import { Router } from 'express';
import { ASSESSMENT_OVERVIEW } from '../data/seed.js';

export const overviewRouter = Router();

overviewRouter.get('/api/overview', (_req, res) => {
  res.json(ASSESSMENT_OVERVIEW);
});
