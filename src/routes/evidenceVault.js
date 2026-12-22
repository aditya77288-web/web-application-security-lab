import fs from 'node:fs/promises';
import { Router } from 'express';
import { MAX_EVIDENCE_FILE_BYTES } from '../config/paths.js';
import { parseMultipartUpload } from '../middleware/multipart.js';
import { AppError, validateEvidenceMetadataPayload } from '../middleware/validate.js';
import {
  computeFileSha256,
  deleteVaultFileIfPresent,
  resolveSafeStoragePath,
  sanitizeDownloadFilename,
  verifyAndClassifyEvidence,
  writeVaultFile,
} from '../services/fileVault.js';

export function createEvidenceVaultRouter(store, vaultDir) {
  const router = Router();

  router.get('/api/v1/evidence', (req, res, next) => {
    try {
      const items = store.listEvidence({
        search: req.query.search,
        category: req.query.category,
        assessmentId: req.query.assessmentId,
        findingId: req.query.findingId,
        retestId: req.query.retestId,
        mimeType: req.query.mimeType,
        sort: req.query.sort,
      });
      return res.json({ items, total: items.length });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/api/v1/evidence/upload', async (req, res, next) => {
    let writtenStorageName = null;
    try {
      const { fields, file } = await parseMultipartUpload(req, MAX_EVIDENCE_FILE_BYTES);

      const verified = verifyAndClassifyEvidence({
        buffer: file.buffer,
        originalFilename: file.originalFilename,
        claimedMimeType: file.claimedMimeType,
      });

      const metadata = validateEvidenceMetadataPayload(fields, { partial: false });
      const title = metadata.title || verified.originalFilename;

      // Check duplicate SHA-256 BEFORE writing bytes to disk
      const existingDup = store.findEvidenceByHash(verified.sha256);
      if (existingDup) {
        return res.status(409).json({
          error: `Duplicate evidence detected. Identical SHA-256 already exists as ${existingDup.id} (${existingDup.title}).`,
          code: 'DUPLICATE_EVIDENCE',
          existingEvidenceId: existingDup.id,
        });
      }

      const written = await writeVaultFile(vaultDir, verified.extension, file.buffer);
      writtenStorageName = written.storageFilename;

      const record = store.createEvidenceRecord({
        originalFilename: verified.originalFilename,
        storageFilename: written.storageFilename,
        mimeType: verified.mimeType,
        fileSize: verified.sizeBytes,
        sha256Hash: verified.sha256,
        title,
        description: metadata.description,
        caption: metadata.caption,
        category: metadata.category,
        assessmentId: metadata.assessmentId,
        findingId: metadata.findingId,
        retestId: metadata.retestId,
      });

      return res.status(201).json(record);
    } catch (err) {
      if (writtenStorageName) {
        await deleteVaultFileIfPresent(vaultDir, writtenStorageName);
      }
      return next(err);
    }
  });

  router.get('/api/v1/evidence/:id', (req, res, next) => {
    try {
      const item = store.getEvidenceById(req.params.id);
      if (!item) {
        return next(new AppError(404, 'EVIDENCE_NOT_FOUND', 'Evidence record not found'));
      }
      return res.json(item);
    } catch (err) {
      return next(err);
    }
  });

  router.put('/api/v1/evidence/:id', (req, res, next) => {
    try {
      const updates = validateEvidenceMetadataPayload(req.body, { partial: true });
      if (Object.keys(updates).length === 0) {
        return next(new AppError(400, 'EMPTY_UPDATE', 'No valid metadata fields provided'));
      }
      const updated = store.updateEvidenceRecord(req.params.id, updates);
      return res.json(updated);
    } catch (err) {
      return next(err);
    }
  });

  router.delete('/api/v1/evidence/:id', async (req, res, next) => {
    try {
      const deleted = store.deleteEvidenceRecord(req.params.id);
      if (deleted.storageSource === 'vault') {
        await deleteVaultFileIfPresent(vaultDir, deleted.storageFilename);
      }
      return res.json({ deletedId: deleted.id });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/api/v1/evidence/:id/verify', async (req, res, next) => {
    try {
      const item = store.getEvidenceById(req.params.id);
      if (!item) {
        return next(new AppError(404, 'EVIDENCE_NOT_FOUND', 'Evidence record not found'));
      }
      const filePath = resolveSafeStoragePath(item, vaultDir);
      if (!filePath) {
        return next(new AppError(403, 'INVALID_STORAGE_PATH', 'Refused unsafe storage path'));
      }
      const stats = await fs.lstat(filePath);
      if (stats.isSymbolicLink() || !stats.isFile()) {
        return next(new AppError(403, 'INVALID_STORAGE_PATH', 'Refused symlink or non-regular file'));
      }
      const { sha256, sizeBytes } = await computeFileSha256(filePath);
      return res.json({
        id: item.id,
        storedSha256: item.sha256Hash,
        computedSha256: sha256,
        storedSizeBytes: item.fileSize,
        computedSizeBytes: sizeBytes,
        verified: sha256 === item.sha256Hash && sizeBytes === item.fileSize,
        verifiedAt: new Date().toISOString(),
      });
    } catch (err) {
      if (err.code === 'ENOENT') {
        return next(new AppError(404, 'EVIDENCE_FILE_MISSING', 'Evidence file missing from disk'));
      }
      return next(err);
    }
  });

  async function serveEvidenceFile(req, res, next, { asDownload }) {
    try {
      const item = store.getEvidenceById(req.params.id);
      if (!item) {
        return next(new AppError(404, 'EVIDENCE_NOT_FOUND', 'Evidence record not found'));
      }
      const filePath = resolveSafeStoragePath(item, vaultDir);
      if (!filePath) {
        return next(new AppError(403, 'INVALID_STORAGE_PATH', 'Refused unsafe storage path'));
      }
      const stats = await fs.lstat(filePath);
      if (stats.isSymbolicLink() || !stats.isFile()) {
        return next(new AppError(403, 'INVALID_STORAGE_PATH', 'Refused symlink or non-regular file'));
      }

      const bytes = await fs.readFile(filePath);
      const extMap = {
        'image/png': '.png',
        'image/jpeg': '.jpg',
        'image/webp': '.webp',
        'text/plain': '.txt',
        'application/json': '.json',
      };
      const canonicalExt = extMap[item.mimeType] || '.bin';
      const downloadName = sanitizeDownloadFilename(item.originalFilename, canonicalExt);

      res.setHeader('Content-Type', item.mimeType);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader(
        'Content-Disposition',
        asDownload ? `attachment; filename="${downloadName}"` : `inline; filename="${downloadName}"`
      );
      return res.status(200).send(bytes);
    } catch (err) {
      if (err.code === 'ENOENT') {
        return next(new AppError(404, 'EVIDENCE_FILE_MISSING', 'Evidence file missing from disk'));
      }
      return next(err);
    }
  }

  router.get('/api/v1/evidence/:id/file', (req, res, next) =>
    serveEvidenceFile(req, res, next, { asDownload: false })
  );

  router.get('/api/v1/evidence/:id/download', (req, res, next) =>
    serveEvidenceFile(req, res, next, { asDownload: true })
  );

  return router;
}
