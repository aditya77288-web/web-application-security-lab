import { Router } from 'express';
import { AppError, validateAssessmentPayload } from '../middleware/validate.js';

export function createAssessmentsRouter(store) {
  const router = Router();

  router.get('/api/v1/assessments', (req, res, next) => {
    try {
      const items = store.listAssessments({
        search: req.query.search,
        status: req.query.status,
        sort: req.query.sort,
      });
      res.json({ items, total: items.length });
    } catch (err) {
      next(err);
    }
  });

  router.post('/api/v1/assessments', (req, res, next) => {
    try {
      const payload = validateAssessmentPayload(req.body, { partial: false });
      const created = store.createAssessment(payload);
      res.status(201).json(created);
    } catch (err) {
      next(err);
    }
  });

  router.get('/api/v1/assessments/:id', (req, res, next) => {
    try {
      const assessment = store.getAssessmentById(req.params.id);
      if (!assessment) {
        return next(new AppError(404, 'ASSESSMENT_NOT_FOUND', 'Assessment not found'));
      }
      const findings = store.listFindings({ assessmentId: assessment.id, sort: 'severity' });
      const history = store.getAssessmentHistory(assessment.id) || [];
      return res.json({ ...assessment, findings, history });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/api/v1/assessments/:id/history', (req, res, next) => {
    try {
      const history = store.getAssessmentHistory(req.params.id);
      if (!history) {
        return next(new AppError(404, 'ASSESSMENT_NOT_FOUND', 'Assessment not found'));
      }
      return res.json({ items: history, total: history.length });
    } catch (err) {
      return next(err);
    }
  });

  router.put('/api/v1/assessments/:id', (req, res, next) => {
    try {
      const payload = validateAssessmentPayload(req.body, { partial: true });
      if (Object.keys(payload).length === 0) {
        return next(new AppError(400, 'EMPTY_UPDATE', 'No valid fields provided for update'));
      }
      const updated = store.updateAssessment(req.params.id, payload);
      return res.json(updated);
    } catch (err) {
      return next(err);
    }
  });

  router.delete('/api/v1/assessments/:id', (req, res, next) => {
    try {
      const cascade = req.query.cascade === 'true' || req.query.cascade === '1';
      const result = store.deleteAssessment(req.params.id, { cascade });
      return res.json(result);
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
