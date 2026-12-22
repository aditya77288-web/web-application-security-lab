import fs from 'node:fs/promises';
import path from 'node:path';
import { REPORT_FILENAME, REPORT_PATH, REPORTS_DIR } from '../config/paths.js';

const RESOLVED_REPORTS_BASE = path.resolve(REPORTS_DIR) + path.sep;

export async function getReportDownloadInfo() {
  const resolved = path.resolve(REPORT_PATH);
  if (!resolved.startsWith(RESOLVED_REPORTS_BASE)) {
    return null;
  }
  try {
    const stats = await fs.lstat(resolved);
    if (stats.isSymbolicLink() || !stats.isFile()) {
      return null;
    }
    return {
      filename: REPORT_FILENAME,
      filePath: resolved,
      sizeBytes: stats.size,
    };
  } catch {
    return null;
  }
}
