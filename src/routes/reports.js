import { Router } from 'express';
import { AppError, validateReportPayload } from '../middleware/validate.js';
import { buildReportData } from '../services/reportDataBuilder.js';
import { generateReportHtml } from '../services/reportHtmlGenerator.js';
import { generateReportPdf } from '../services/reportPdfGenerator.js';
import {
  deleteGeneratedReportFileIfPresent,
  readSafeReportFile,
  sanitizeReportDownloadFilename,
  writeGeneratedReportFile,
} from '../services/reportStorage.js';

const HTML_PREVIEW_CSP = [
  "default-src 'none'",
  "style-src 'unsafe-inline'",
  "img-src data:",
  "font-src 'none'",
  "script-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'self'",
  'sandbox',
].join('; ');

const PDF_CSP = "default-src 'none'; frame-ancestors 'self'; sandbox";

function setSafeHtmlHeaders(res, dispositionFilename = null) {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Content-Security-Policy', HTML_PREVIEW_CSP);
  res.setHeader('Cache-Control', 'no-store');
  if (dispositionFilename) {
    res.setHeader('Content-Disposition', `attachment; filename="${dispositionFilename}"`);
  }
}

export function createReportsRouter(store, vaultDir, reportsDir) {
  const router = Router();

  router.get('/api/v1/reports', (req, res, next) => {
    try {
      const items = store.listReports({
        search: req.query.search,
        assessmentId: req.query.assessmentId,
        format: req.query.format,
        sort: req.query.sort,
      });
      const stats = store.getReportStats();
      return res.json({ items, total: items.length, stats });
    } catch (err) {
      return next(err);
    }
  });

  // Live print-friendly HTML preview directly from SQLite before saving
  const handleLivePreview = async (req, res, next) => {
    try {
      const source =
        req.method === 'GET'
          ? {
              assessmentId: req.query.assessmentId,
              title: req.query.title || '',
              classificationLabel: req.query.classificationLabel || '',
              preparedBy: req.query.preparedBy || '',
              executiveNote: req.query.executiveNote || '',
              includeEvidenceImages: req.query.includeEvidenceImages !== 'false',
              includeRetests: req.query.includeRetests !== 'false',
              includeMethodology: req.query.includeMethodology !== 'false',
            }
          : req.body;
      const input = validateReportPayload(source, { requireFormat: false });
      const data = await buildReportData(store, vaultDir, {
        ...input,
        format: 'html',
      });
      const html = generateReportHtml(data);
      setSafeHtmlHeaders(res, null);
      res.setHeader('X-SentinelX-Preview-Mode', 'live-unsaved');
      return res.status(200).send(html);
    } catch (err) {
      return next(err);
    }
  };

  router.get('/api/v1/reports/preview', handleLivePreview);
  router.post('/api/v1/reports/preview', handleLivePreview);

  // Generate, persist outside public/, and record versioned report metadata
  router.post('/api/v1/reports/generate', async (req, res, next) => {
    let writtenStorageFilename = null;
    try {
      const input = validateReportPayload(req.body, { requireFormat: true });
      const data = await buildReportData(store, vaultDir, input);

      let buffer;
      if (input.format === 'pdf') {
        buffer = await generateReportPdf(data);
      } else {
        buffer = Buffer.from(generateReportHtml(data), 'utf8');
      }

      const written = await writeGeneratedReportFile(reportsDir, input.format, buffer);
      writtenStorageFilename = written.storageFilename;

      const record = store.createReportRecord({
        assessmentId: data.assessment.id,
        assessmentRef: data.assessment.id,
        assessmentName: data.assessment.name,
        title: data.meta.title,
        versionNumber: data.meta.versionNumber,
        versionLabel: data.meta.versionLabel,
        format: input.format,
        classificationLabel: data.meta.classificationLabel,
        preparedBy: data.meta.preparedBy,
        storageFilename: written.storageFilename,
        fileSize: written.sizeBytes,
        sha256Hash: written.sha256,
        summary: data.summary,
        includeEvidenceImages: input.includeEvidenceImages,
        includeRetests: input.includeRetests,
        includeMethodology: input.includeMethodology,
        executiveNote: input.executiveNote,
      });

      return res.status(201).json(record);
    } catch (err) {
      if (writtenStorageFilename) {
        await deleteGeneratedReportFileIfPresent(reportsDir, writtenStorageFilename);
      }
      return next(err);
    }
  });

  router.get('/api/v1/reports/:id', (req, res, next) => {
    try {
      const record = store.getReportById(req.params.id);
      if (!record) {
        return next(new AppError(404, 'REPORT_NOT_FOUND', 'Generated report not found'));
      }
      return res.json(record);
    } catch (err) {
      return next(err);
    }
  });

  router.get('/api/v1/reports/:id/verify', async (req, res, next) => {
    try {
      const record = store.getReportById(req.params.id);
      if (!record) {
        return next(new AppError(404, 'REPORT_NOT_FOUND', 'Generated report not found'));
      }
      const file = await readSafeReportFile(reportsDir, record.storageFilename);
      if (!file.ok) {
        if (file.reason === 'missing') {
          return next(new AppError(404, 'REPORT_FILE_MISSING', 'Report file missing from disk'));
        }
        return next(new AppError(403, 'INVALID_STORAGE_PATH', 'Refused unsafe report storage path'));
      }
      return res.json({
        id: record.id,
        storedSha256: record.sha256Hash,
        computedSha256: file.sha256,
        storedSizeBytes: record.fileSize,
        computedSizeBytes: file.sizeBytes,
        verified: file.sha256 === record.sha256Hash && file.sizeBytes === record.fileSize,
        verifiedAt: new Date().toISOString(),
      });
    } catch (err) {
      return next(err);
    }
  });

  // Safe inline preview: stored HTML directly with sandbox CSP, or PDF with inline disposition
  router.get('/api/v1/reports/:id/preview', async (req, res, next) => {
    try {
      const record = store.getReportById(req.params.id);
      if (!record) {
        return next(new AppError(404, 'REPORT_NOT_FOUND', 'Generated report not found'));
      }
      const wantHtml = req.query.mode === 'html';
      if (record.format === 'pdf' && wantHtml) {
        if (!record.assessmentExists || !record.assessmentId) {
          return next(
            new AppError(
              404,
              'ASSESSMENT_NOT_FOUND',
              'Source assessment no longer exists for live HTML preview. Download the archived PDF instead.'
            )
          );
        }
        const data = await buildReportData(store, vaultDir, {
          assessmentId: record.assessmentId,
          title: record.title,
          format: 'html',
          classificationLabel: record.classificationLabel,
          preparedBy: record.preparedBy === 'Not recorded' ? '' : record.preparedBy,
          executiveNote: record.options.executiveNote,
          includeEvidenceImages: record.options.includeEvidenceImages,
          includeRetests: record.options.includeRetests,
          includeMethodology: record.options.includeMethodology,
        });
        data.meta.versionNumber = record.versionNumber;
        data.meta.versionLabel = record.versionLabel;
        data.meta.generatedAt = record.createdAt;
        data.meta.isLiveReRender = true;
        data.meta.livePreviewReportId = record.id;
        data.meta.reRenderedAt = new Date().toISOString();
        const html = generateReportHtml(data);
        setSafeHtmlHeaders(res, null);
        res.setHeader('X-SentinelX-Preview-Mode', 'live-rerender');
        return res.status(200).send(html);
      }

      const file = await readSafeReportFile(reportsDir, record.storageFilename);
      if (!file.ok) {
        if (file.reason === 'missing') {
          return next(new AppError(404, 'REPORT_FILE_MISSING', 'Report file missing from disk'));
        }
        return next(new AppError(403, 'INVALID_STORAGE_PATH', 'Refused unsafe report storage path'));
      }

      const filename = sanitizeReportDownloadFilename(
        record.title,
        record.versionLabel,
        record.format
      );

      if (record.format === 'html') {
        setSafeHtmlHeaders(res, null);
        res.setHeader('X-SentinelX-Preview-Mode', 'archived-file');
        res.setHeader('Content-Disposition', `inline; filename="${filename}"`);
        return res.status(200).send(file.bytes);
      }

      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'SAMEORIGIN');
      res.setHeader('Content-Security-Policy', PDF_CSP);
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-SentinelX-Preview-Mode', 'archived-file');
      res.setHeader('Content-Disposition', `inline; filename="${filename}"`);
      return res.status(200).send(file.bytes);
    } catch (err) {
      return next(err);
    }
  });

  router.get('/api/v1/reports/:id/download', async (req, res, next) => {
    try {
      const record = store.getReportById(req.params.id);
      if (!record) {
        return next(new AppError(404, 'REPORT_NOT_FOUND', 'Generated report not found'));
      }
      const file = await readSafeReportFile(reportsDir, record.storageFilename);
      if (!file.ok) {
        if (file.reason === 'missing') {
          return next(new AppError(404, 'REPORT_FILE_MISSING', 'Report file missing from disk'));
        }
        return next(new AppError(403, 'INVALID_STORAGE_PATH', 'Refused unsafe report storage path'));
      }

      const filename = sanitizeReportDownloadFilename(
        record.title,
        record.versionLabel,
        record.format
      );

      if (record.format === 'html') {
        setSafeHtmlHeaders(res, filename);
        return res.status(200).send(file.bytes);
      }

      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'SAMEORIGIN');
      res.setHeader('Content-Security-Policy', PDF_CSP);
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      return res.status(200).send(file.bytes);
    } catch (err) {
      return next(err);
    }
  });

  router.delete('/api/v1/reports/:id', async (req, res, next) => {
    try {
      const deleted = store.deleteReportRecord(req.params.id);
      await deleteGeneratedReportFileIfPresent(reportsDir, deleted.storageFilename);
      return res.json({ deletedId: deleted.id });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
