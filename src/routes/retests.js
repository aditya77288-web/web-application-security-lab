import { Router } from 'express';
import {
  AppError,
  validateRetestPayload,
  validateStatusTransitionPayload,
} from '../middleware/validate.js';

export function createRetestsRouter(store) {
  const router = Router();

  router.get('/api/v1/retests/dashboard', (_req, res, next) => {
    try {
      return res.json(store.getRetestDashboardStats());
    } catch (err) {
      return next(err);
    }
  });

  router.get('/api/v1/retests', (req, res, next) => {
    try {
      const items = store.listRetests({
        search: req.query.search,
        findingId: req.query.findingId,
        assessmentId: req.query.assessmentId,
        result: req.query.result,
        sort: req.query.sort,
      });
      return res.json({ items, total: items.length });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/api/v1/retests', (req, res, next) => {
    try {
      const payload = validateRetestPayload(req.body, { partial: false });
      const created = store.createRetest(payload);
      return res.status(201).json(created);
    } catch (err) {
      return next(err);
    }
  });

  router.get('/api/v1/retests/:id', (req, res, next) => {
    try {
      const retest = store.getRetestById(req.params.id);
      if (!retest) {
        return next(new AppError(404, 'RETEST_NOT_FOUND', 'Retest record not found'));
      }
      const finding = store.getFindingById(retest.findingId);
      const beforeEvidence = retest.beforeEvidenceId
        ? store.getEvidenceById(retest.beforeEvidenceId)
        : null;
      const afterEvidence = retest.afterEvidenceId
        ? store.getEvidenceById(retest.afterEvidenceId)
        : null;
      const statusHistory = store.getFindingHistory(retest.findingId) || [];
      const linkedEvidence = store.listEvidence({ retestId: retest.id });

      return res.json({
        ...retest,
        finding,
        beforeEvidence,
        afterEvidence,
        linkedEvidence,
        statusHistory,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.put('/api/v1/retests/:id', (req, res, next) => {
    try {
      const updates = validateRetestPayload(req.body, { partial: true });
      if (Object.keys(updates).length === 0) {
        return next(new AppError(400, 'EMPTY_UPDATE', 'No valid retest fields provided'));
      }
      const updated = store.updateRetest(req.params.id, updates);
      return res.json(updated);
    } catch (err) {
      return next(err);
    }
  });

  router.post('/api/v1/retests/:id/transition', (req, res, next) => {
    try {
      const retest = store.getRetestById(req.params.id);
      if (!retest) {
        return next(new AppError(404, 'RETEST_NOT_FOUND', 'Retest record not found'));
      }
      const { newStatus, verificationNotes } = validateStatusTransitionPayload(req.body);

      if (newStatus === 'Verified Fixed') {
        if (retest.retestResult !== 'Successfully Remediated') {
          return next(
            new AppError(
              400,
              'OUTCOME_MISMATCH',
              'Finding can only move to Verified Fixed when the associated retest result is Successfully Remediated.'
            )
          );
        }
        if (!retest.afterEvidenceId) {
          return next(
            new AppError(
              400,
              'EVIDENCE_REQUIRED',
              'After-test evidence must be linked to this retest before marking the finding Verified Fixed.'
            )
          );
        }
      }

      const result = store.transitionFindingStatus(retest.findingId, {
        newStatus,
        verificationNotes: verificationNotes || retest.verificationDetails,
        retestId: retest.id,
      });
      return res.json({ retest: store.getRetestById(retest.id), ...result });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
