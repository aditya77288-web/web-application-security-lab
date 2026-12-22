import { Router } from 'express';
import {
  AppError,
  validateFindingPayload,
  validateStatusTransitionPayload,
} from '../middleware/validate.js';

export function createFindingsRouter(store) {
  const router = Router();

  router.get('/api/v1/findings', (req, res, next) => {
    try {
      const items = store.listFindings({
        search: req.query.search,
        severity: req.query.severity,
        assessmentId: req.query.assessmentId,
        category: req.query.category,
        status: req.query.status,
        sort: req.query.sort,
      });
      res.json({ items, total: items.length });
    } catch (err) {
      next(err);
    }
  });

  router.post('/api/v1/findings', (req, res, next) => {
    try {
      const payload = validateFindingPayload(req.body, { partial: false });
      const created = store.createFinding(payload);
      res.status(201).json(created);
    } catch (err) {
      next(err);
    }
  });

  router.get('/api/v1/findings/:id', (req, res, next) => {
    try {
      const finding = store.getFindingById(req.params.id);
      if (!finding) {
        return next(new AppError(404, 'FINDING_NOT_FOUND', 'Finding not found'));
      }
      return res.json(finding);
    } catch (err) {
      return next(err);
    }
  });

  router.get('/api/v1/findings/:id/history', (req, res, next) => {
    try {
      const history = store.getFindingHistory(req.params.id);
      if (!history) {
        return next(new AppError(404, 'FINDING_NOT_FOUND', 'Finding not found'));
      }
      const evidence = store.listEvidence({ findingId: req.params.id });
      const retests = store.listRetests({ findingId: req.params.id });
      return res.json({ history, evidence, retests });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/api/v1/findings/:id/transition', (req, res, next) => {
    try {
      const { newStatus, verificationNotes, retestId } = validateStatusTransitionPayload(req.body);
      const result = store.transitionFindingStatus(req.params.id, {
        newStatus,
        verificationNotes,
        retestId,
      });
      return res.json(result);
    } catch (err) {
      return next(err);
    }
  });

  router.put('/api/v1/findings/:id', (req, res, next) => {
    try {
      const payload = validateFindingPayload(req.body, { partial: true });
      if (Object.keys(payload).length === 0) {
        return next(new AppError(400, 'EMPTY_UPDATE', 'No valid fields provided for update'));
      }
      const updated = store.updateFinding(req.params.id, payload);
      return res.json(updated);
    } catch (err) {
      return next(err);
    }
  });

  router.delete('/api/v1/findings/:id', (req, res, next) => {
    try {
      const result = store.deleteFinding(req.params.id);
      return res.json(result);
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
