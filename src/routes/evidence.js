import { Router } from 'express';
import { getEvidenceFilePath, listEvidence } from '../services/evidenceService.js';

export const evidenceRouter = Router();

evidenceRouter.get('/api/evidence', async (_req, res, next) => {
  try {
    const items = await listEvidence();
    return res.json({ items });
  } catch (err) {
    return next(err);
  }
});

evidenceRouter.get('/evidence/:filename', async (req, res, next) => {
  try {
    const filePath = await getEvidenceFilePath(req.params.filename);
    if (!filePath) {
      return res.status(404).json({
        error: 'Evidence file not found',
        code: 'EVIDENCE_NOT_FOUND',
      });
    }
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    return res.sendFile(filePath, (sendErr) => {
      if (sendErr) next(sendErr);
    });
  } catch (err) {
    return next(err);
  }
});
