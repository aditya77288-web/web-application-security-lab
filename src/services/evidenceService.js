import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { EVIDENCE_DIR } from '../config/paths.js';
import { EVIDENCE_ITEMS } from '../data/seed.js';

const EVIDENCE_MAP = new Map(EVIDENCE_ITEMS.map((item) => [item.filename, item]));
const HASH_CACHE = new Map();

const RESOLVED_EVIDENCE_BASE = path.resolve(EVIDENCE_DIR) + path.sep;

export function resolveAllowedEvidencePath(filename) {
  if (typeof filename !== 'string' || !EVIDENCE_MAP.has(filename)) {
    return null;
  }
  const safeName = path.basename(filename);
  const candidate = path.resolve(EVIDENCE_DIR, safeName);
  if (!candidate.startsWith(RESOLVED_EVIDENCE_BASE)) {
    return null;
  }
  return candidate;
}

async function computeFileDigest(filePath) {
  const stats = await fs.stat(filePath);
  const cacheKey = `${filePath}:${stats.size}:${stats.mtimeMs}`;
  const cached = HASH_CACHE.get(cacheKey);
  if (cached) {
    return { sizeBytes: stats.size, sha256: cached };
  }
  const buffer = await fs.readFile(filePath);
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  HASH_CACHE.set(cacheKey, sha256);
  return { sizeBytes: stats.size, sha256 };
}

export async function listEvidence() {
  const results = await Promise.all(
    EVIDENCE_ITEMS.map(async (item) => {
      const filePath = resolveAllowedEvidencePath(item.filename);
      let exists = false;
      let sizeBytes = 0;
      let sha256 = null;

      if (filePath) {
        try {
          const digest = await computeFileDigest(filePath);
          exists = true;
          sizeBytes = digest.sizeBytes;
          sha256 = digest.sha256;
        } catch {
          exists = false;
        }
      }

      return {
        ...item,
        url: `/evidence/${encodeURIComponent(item.filename)}`,
        exists,
        sizeBytes,
        sha256,
      };
    })
  );

  return results;
}

export async function getEvidenceFilePath(filename) {
  const filePath = resolveAllowedEvidencePath(filename);
  if (!filePath) {
    return null;
  }
  try {
    const stats = await fs.lstat(filePath);
    if (stats.isSymbolicLink() || !stats.isFile()) {
      return null;
    }
    return filePath;
  } catch {
    return null;
  }
}
