import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const ROOT_DIR = path.resolve(__dirname, '..', '..');
export const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
export const EVIDENCE_DIR = path.join(ROOT_DIR, 'evidence');
export const REPORTS_DIR = path.join(ROOT_DIR, 'reports');
export const SCRIPTS_DIR = path.join(ROOT_DIR, 'scripts');
export const DATA_DIR = path.join(ROOT_DIR, 'data');

export const REPORT_FILENAME =
  'OWASP_Juice_Shop_Web_Application_Security_Assessment_Report_UPDATED.docx';
export const REPORT_PATH = path.join(REPORTS_DIR, REPORT_FILENAME);

export const ORIGINAL_SQL_DEMO_FILENAME = 'secure_sql_demo.py';
export const ORIGINAL_SQL_DEMO_PATH = path.join(SCRIPTS_DIR, ORIGINAL_SQL_DEMO_FILENAME);

export const MAX_SQL_DEMO_INPUT_LENGTH = 200;
export const MAX_EVIDENCE_FILE_BYTES = 5 * 1024 * 1024; // 5 MB strict cap
export const MAX_REPORT_IMAGE_BYTES = 2 * 1024 * 1024; // 2 MB per embedded image cap
export const GENERATED_REPORTS_DIR = path.join(DATA_DIR, 'generated-reports');

export function getDbPath() {
  if (process.env.SENTINELX_DB_PATH) {
    return process.env.SENTINELX_DB_PATH;
  }
  return path.join(DATA_DIR, 'sentinelx.db');
}

export function getVaultDir() {
  if (process.env.SENTINELX_VAULT_DIR) {
    return path.resolve(process.env.SENTINELX_VAULT_DIR);
  }
  return path.join(DATA_DIR, 'vault');
}

export function getGeneratedReportsDir() {
  if (process.env.SENTINELX_GENERATED_REPORTS_DIR) {
    return path.resolve(process.env.SENTINELX_GENERATED_REPORTS_DIR);
  }
  return GENERATED_REPORTS_DIR;
}
