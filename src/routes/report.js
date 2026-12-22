import { Router } from 'express';
import { getReportDownloadInfo } from '../services/reportService.js';

export const reportRouter = Router();

reportRouter.get('/api/report', async (_req, res, next) => {
  try {
    const info = await getReportDownloadInfo();
    if (!info) {
      return res.status(404).json({
        error: 'Report file not found',
        code: 'REPORT_NOT_FOUND',
      });
    }
    return res.download(info.filePath, info.filename, (downloadErr) => {
      if (downloadErr && !res.headersSent) {
        next(downloadErr);
      }
    });
  } catch (err) {
    return next(err);
  }
});
