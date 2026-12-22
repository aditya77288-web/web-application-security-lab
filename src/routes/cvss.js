import { Router } from 'express';
import { AppError, isPlainObject } from '../middleware/validate.js';
import { calculateCvss31 } from '../services/cvss.js';

export const cvssRouter = Router();

cvssRouter.post('/api/v1/cvss/calculate', (req, res, next) => {
  try {
    if (!isPlainObject(req.body)) {
      return next(new AppError(400, 'INVALID_BODY', 'Request body must be a JSON object'));
    }

    const input = req.body.vector !== undefined ? req.body.vector : req.body.metrics;
    if (input === undefined) {
      return next(
        new AppError(400, 'MISSING_CVSS_INPUT', 'Provide either metrics object or vector string')
      );
    }

    const result = calculateCvss31(input);
    return res.json(result);
  } catch (err) {
    return next(new AppError(400, 'INVALID_CVSS_INPUT', err.message));
  }
});
