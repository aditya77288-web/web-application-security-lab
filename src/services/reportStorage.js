import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const REPORT_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(pdf|html)$/i;

export function sanitizeReportDownloadFilename(title, versionLabel, format) {
  const safeExt = format === 'html' ? '.html' : '.pdf';
  const cleanedBase = String(title || 'sentinelx-report')
    .replace(/[\x00-\x1F\x7F\u202A-\u202E\u2066-\u2069]/g, '')
    .replace(/\.\.+/g, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[.-]+|[.-]+$/g, '')
    .slice(0, 72);

  const cleanedVersion = String(versionLabel || 'v1.0')
    .replace(/[^a-zA-Z0-9._-]/g, '')
    .slice(0, 16);

  const stem = cleanedBase || 'sentinelx-report';
  return cleanedVersion ? `${stem}-${cleanedVersion}${safeExt}` : `${stem}${safeExt}`;
}

export function resolveSafeReportPath(reportsDir, storageFilename) {
  const filename = String(storageFilename || '');
  if (!REPORT_UUID_RE.test(filename)) {
    return null;
  }
  const baseDir = path.resolve(reportsDir) + path.sep;
  const resolved = path.resolve(reportsDir, filename);
  if (!resolved.startsWith(baseDir)) {
    return null;
  }
  return resolved;
}

export async function writeGeneratedReportFile(reportsDir, format, buffer) {
  if (format !== 'pdf' && format !== 'html') {
    throw new Error('Unsupported report format');
  }
  const safeExt = format === 'html' ? '.html' : '.pdf';
  // Generated assessment reports may contain sensitive findings and evidence.
  await fs.mkdir(reportsDir, { recursive: true, mode: 0o700 });
  const storageFilename = `${crypto.randomUUID()}${safeExt}`;
  const targetPath = resolveSafeReportPath(reportsDir, storageFilename);
  if (!targetPath) {
    throw new Error('Failed to generate a safe report storage path');
  }
  await fs.writeFile(targetPath, buffer, { mode: 0o600, flag: 'wx' });
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  return {
    storageFilename,
    filePath: targetPath,
    sizeBytes: buffer.length,
    sha256,
  };
}

export async function readSafeReportFile(reportsDir, storageFilename) {
  const filePath = resolveSafeReportPath(reportsDir, storageFilename);
  if (!filePath) {
    return { ok: false, reason: 'unsafe_path' };
  }
  try {
    const stats = await fs.lstat(filePath);
    if (stats.isSymbolicLink() || !stats.isFile()) {
      return { ok: false, reason: 'symlink_or_non_file' };
    }
    const bytes = await fs.readFile(filePath);
    const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    return {
      ok: true,
      filePath,
      bytes,
      sizeBytes: stats.size,
      sha256,
    };
  } catch (err) {
    if (err.code === 'ENOENT') {
      return { ok: false, reason: 'missing' };
    }
    throw err;
  }
}

export async function deleteGeneratedReportFileIfPresent(reportsDir, storageFilename) {
  const filePath = resolveSafeReportPath(reportsDir, storageFilename);
  if (!filePath) return false;
  try {
    const stats = await fs.lstat(filePath);
    if (stats.isSymbolicLink() || !stats.isFile()) {
      return false;
    }
    await fs.unlink(filePath);
    return true;
  } catch (err) {
    if (err.code === 'ENOENT') return false;
    throw err;
  }
}
