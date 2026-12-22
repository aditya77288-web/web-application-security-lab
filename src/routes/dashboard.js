import { Router } from 'express';
import { getReferenceCatalog } from '../data/classifications.js';

export function createDashboardRouter(store) {
  const router = Router();

  router.get('/api/v1/dashboard', (_req, res, next) => {
    try {
      res.json(store.getDashboardStats());
    } catch (err) {
      next(err);
    }
  });

  router.get('/api/v1/reference', (_req, res) => {
    res.json(getReferenceCatalog());
  });

  return router;
}
