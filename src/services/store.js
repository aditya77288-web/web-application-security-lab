import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { EVIDENCE_DIR, getDbPath } from '../config/paths.js';
import {
  ALLOWED_FINDING_TRANSITIONS,
  ASSESSMENT_STATUSES,
  CONFIDENCE_LEVELS,
  CONFIRMATION_STATES,
  EVIDENCE_CATEGORIES,
  FINDING_STATUSES,
  REPORT_FORMATS,
  RETEST_RESULTS,
  SEVERITIES,
} from '../data/classifications.js';
import { ASSESSMENT_OVERVIEW, EVIDENCE_ITEMS } from '../data/seed.js';
import { AppError } from '../middleware/validate.js';

const LOCAL_OWNER_ID = 'local-owner';

const ORIGINAL_ASSESSMENT_ID = 'ASM-JUICE-001';
const ORIGINAL_TIMESTAMP = '2026-10-23T07:01:45.000Z';

function generateId(prefix) {
  return `${prefix}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

function nowIso() {
  return new Date().toISOString();
}

function escapeLikePattern(value) {
  return `%${String(value).replace(/[\\%_]/g, '\\$&')}%`;
}

function toAssessmentDto(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    targetName: row.target_name,
    targetUrl: row.target_url,
    description: row.description,
    scope: row.scope,
    outOfScope: row.out_of_scope,
    authorizationConfirmed: Boolean(row.authorization_confirmed),
    startDate: row.start_date,
    completionDate: row.completion_date,
    status: row.status,
    testerNotes: row.tester_notes,
    limitations: row.limitations,
    isOriginalSeed: Boolean(row.is_original_seed),
    findingCount: Number(row.finding_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function toFindingDto(row) {
  if (!row) return null;
  return {
    id: row.id,
    assessmentId: row.assessment_id,
    assessmentName: row.assessment_name || null,
    title: row.title,
    description: row.description,
    category: row.category,
    owaspClassification: row.owasp_classification,
    cweReference: row.cwe_reference,
    cvssVersion: row.cvss_version,
    cvssVector: row.cvss_vector,
    cvssScore: row.cvss_score === null || row.cvss_score === undefined ? null : Number(row.cvss_score),
    severity: row.severity,
    confidence: row.confidence,
    confirmationState: row.confirmation_state,
    affectedEndpoint: row.affected_endpoint,
    evidenceReference: row.evidence_reference,
    reproductionSteps: row.reproduction_steps,
    technicalImpact: row.technical_impact,
    remediation: row.remediation,
    discoveryDate: row.discovery_date,
    status: row.status,
    verificationNotes: row.verification_notes,
    isOriginalSeed: Boolean(row.is_original_seed),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function toActivityDto(row) {
  return {
    id: row.id,
    entityType: row.entity_type,
    entityId: row.entity_id,
    action: row.action,
    summary: row.summary,
    createdAt: row.created_at,
  };
}

function toEvidenceDto(row) {
  if (!row) return null;
  return {
    id: row.id,
    originalFilename: row.original_filename,
    storageFilename: row.storage_filename,
    storageSource: row.storage_source,
    mimeType: row.mime_type,
    fileSize: Number(row.file_size),
    sha256Hash: row.sha256_hash,
    title: row.title,
    description: row.description,
    caption: row.caption,
    category: row.category,
    assessmentId: row.assessment_id || null,
    assessmentName: row.assessment_name || null,
    findingId: row.finding_id || null,
    findingTitle: row.finding_title || null,
    retestId: row.retest_id || null,
    isOriginalSeed: Boolean(row.is_original_seed),
    viewUrl: `/api/v1/evidence/${encodeURIComponent(row.id)}/file`,
    downloadUrl: `/api/v1/evidence/${encodeURIComponent(row.id)}/download`,
    verifyUrl: `/api/v1/evidence/${encodeURIComponent(row.id)}/verify`,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function toRetestDto(row) {
  if (!row) return null;
  return {
    id: row.id,
    findingId: row.finding_id,
    findingTitle: row.finding_title || null,
    findingSeverity: row.finding_severity || null,
    currentFindingStatus: row.current_finding_status || null,
    assessmentId: row.assessment_id,
    assessmentName: row.assessment_name || null,
    retestDate: row.retest_date,
    testerNotes: row.tester_notes,
    originalStatus: row.original_status,
    retestResult: row.retest_result,
    beforeEvidenceId: row.before_evidence_id || null,
    afterEvidenceId: row.after_evidence_id || null,
    originalRequest: row.original_request,
    originalResponse: row.original_response,
    remediationPerformed: row.remediation_performed,
    retestRequest: row.retest_request,
    retestResponse: row.retest_response,
    verificationDetails: row.verification_details,
    finalOutcome: row.final_outcome,
    appliedStatus: row.applied_status || null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function toStatusHistoryDto(row) {
  return {
    id: row.id,
    findingId: row.finding_id,
    previousStatus: row.previous_status || null,
    newStatus: row.new_status,
    retestId: row.retest_id || null,
    verificationNotes: row.verification_notes || '',
    createdAt: row.created_at,
  };
}

function toReportDto(row) {
  if (!row) return null;
  return {
    id: row.id,
    assessmentId: row.assessment_id || null,
    assessmentRef: row.assessment_ref,
    assessmentName: row.assessment_name_snapshot,
    assessmentExists: Boolean(row.assessment_exists),
    title: row.title,
    versionNumber: Number(row.version_number),
    versionLabel: row.version_label,
    format: row.format,
    classificationLabel: row.classification_label,
    preparedBy: row.prepared_by,
    storageFilename: row.storage_filename,
    fileSize: Number(row.file_size),
    sha256Hash: row.sha256_hash,
    summary: {
      findings: Number(row.finding_count),
      critical: Number(row.critical_count),
      high: Number(row.high_count),
      medium: Number(row.medium_count),
      low: Number(row.low_count),
      informational: Number(row.info_count),
      evidence: Number(row.evidence_count),
      retests: Number(row.retest_count),
    },
    options: {
      includeEvidenceImages: Boolean(row.include_evidence_images),
      includeRetests: Boolean(row.include_retests),
      includeMethodology: Boolean(row.include_methodology),
      executiveNote: row.executive_note || '',
    },
    downloadUrl: `/api/v1/reports/${encodeURIComponent(row.id)}/download`,
    previewUrl: `/api/v1/reports/${encodeURIComponent(row.id)}/preview`,
    verifyUrl: `/api/v1/reports/${encodeURIComponent(row.id)}/verify`,
    createdAt: row.created_at,
  };
}

function assertValidTransition(previousStatus, newStatus) {
  if (previousStatus === newStatus) return;
  const allowed = ALLOWED_FINDING_TRANSITIONS[previousStatus] || [];
  if (!allowed.includes(newStatus)) {
    throw new AppError(
      400,
      'INVALID_STATUS_TRANSITION',
      `Transition from "${previousStatus}" to "${newStatus}" is not permitted. Allowed next statuses: ${allowed.join(', ')}.`
    );
  }
}

function hashFileSync(filePath) {
  const bytes = fs.readFileSync(filePath);
  return {
    sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
    sizeBytes: bytes.length,
  };
}

function wrapDbError(err, fallbackMessage = 'Database operation failed') {
  if (err instanceof AppError) {
    return err;
  }
  const msg = String(err?.message || '');
  if (msg.includes('UNIQUE constraint failed')) {
    if (msg.includes('sha256_hash')) {
      return new AppError(409, 'DUPLICATE_EVIDENCE', 'Duplicate evidence detected with an identical SHA-256 hash');
    }
    return new AppError(409, 'DUPLICATE_RECORD', 'A record with this identifier already exists');
  }
  if (msg.includes('FOREIGN KEY constraint failed')) {
    return new AppError(400, 'INVALID_REFERENCE', 'Referenced assessment does not exist');
  }
  if (msg.includes('CHECK constraint failed')) {
    return new AppError(400, 'INVALID_CONSTRAINT', 'One or more field values are invalid');
  }
  console.error('SQLite error:', msg);
  return new AppError(500, 'STORAGE_ERROR', fallbackMessage);
}

export function createStore(dbPath = getDbPath()) {
  const isMemory = dbPath === ':memory:';
  if (!isMemory) {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA foreign_keys = ON;');
  if (!isMemory) {
    try {
      db.exec('PRAGMA journal_mode = WAL;');
    } catch {
      // Fallback cleanly if filesystem doesn't support WAL
    }
  }

  const assessmentStatusCheck = ASSESSMENT_STATUSES.map((s) => `'${s}'`).join(',');
  const findingStatusCheck = FINDING_STATUSES.map((s) => `'${s}'`).join(',');
  const severityCheck = SEVERITIES.map((s) => `'${s}'`).join(',');
  const confidenceCheck = CONFIDENCE_LEVELS.map((s) => `'${s}'`).join(',');
  const confirmationCheck = CONFIRMATION_STATES.map((s) => `'${s}'`).join(',');

  db.exec(`
    CREATE TABLE IF NOT EXISTS assessments (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      name TEXT NOT NULL,
      target_name TEXT NOT NULL,
      target_url TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      scope TEXT NOT NULL DEFAULT '',
      out_of_scope TEXT NOT NULL DEFAULT '',
      authorization_confirmed INTEGER NOT NULL CHECK (authorization_confirmed IN (0, 1)),
      start_date TEXT,
      completion_date TEXT,
      status TEXT NOT NULL CHECK (status IN (${assessmentStatusCheck})),
      tester_notes TEXT NOT NULL DEFAULT '',
      limitations TEXT NOT NULL DEFAULT '',
      is_original_seed INTEGER NOT NULL DEFAULT 0 CHECK (is_original_seed IN (0, 1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS findings (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      assessment_id TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      category TEXT NOT NULL,
      owasp_classification TEXT NOT NULL DEFAULT 'UNCLASSIFIED',
      cwe_reference TEXT NOT NULL DEFAULT 'UNCLASSIFIED',
      cvss_version TEXT,
      cvss_vector TEXT,
      cvss_score REAL,
      severity TEXT NOT NULL CHECK (severity IN (${severityCheck})),
      confidence TEXT NOT NULL CHECK (confidence IN (${confidenceCheck})),
      confirmation_state TEXT NOT NULL DEFAULT 'Provisional' CHECK (confirmation_state IN (${confirmationCheck})),
      affected_endpoint TEXT NOT NULL DEFAULT '',
      evidence_reference TEXT NOT NULL DEFAULT '',
      reproduction_steps TEXT NOT NULL DEFAULT '',
      technical_impact TEXT NOT NULL DEFAULT '',
      remediation TEXT NOT NULL DEFAULT '',
      discovery_date TEXT,
      status TEXT NOT NULL CHECK (status IN (${findingStatusCheck})),
      verification_notes TEXT NOT NULL DEFAULT '',
      is_original_seed INTEGER NOT NULL DEFAULT 0 CHECK (is_original_seed IN (0, 1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE RESTRICT
    );

    CREATE TABLE IF NOT EXISTS activity_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      owner_id TEXT NOT NULL,
      entity_type TEXT NOT NULL,
      entity_id TEXT NOT NULL,
      action TEXT NOT NULL,
      summary TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

  const evidenceCategoryCheck = EVIDENCE_CATEGORIES.map((c) => `'${c}'`).join(',');
  const retestResultCheck = RETEST_RESULTS.map((r) => `'${r}'`).join(',');

  db.exec(`
    CREATE TABLE IF NOT EXISTS retests (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      finding_id TEXT NOT NULL,
      assessment_id TEXT NOT NULL,
      retest_date TEXT NOT NULL,
      tester_notes TEXT NOT NULL DEFAULT '',
      original_status TEXT NOT NULL,
      retest_result TEXT NOT NULL CHECK (retest_result IN (${retestResultCheck})),
      before_evidence_id TEXT,
      after_evidence_id TEXT,
      original_request TEXT NOT NULL DEFAULT '',
      original_response TEXT NOT NULL DEFAULT '',
      remediation_performed TEXT NOT NULL DEFAULT '',
      retest_request TEXT NOT NULL DEFAULT '',
      retest_response TEXT NOT NULL DEFAULT '',
      verification_details TEXT NOT NULL DEFAULT '',
      final_outcome TEXT NOT NULL DEFAULT '',
      applied_status TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE RESTRICT,
      FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE RESTRICT
    );

    CREATE TABLE IF NOT EXISTS evidence (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      original_filename TEXT NOT NULL,
      storage_filename TEXT NOT NULL UNIQUE,
      storage_source TEXT NOT NULL CHECK (storage_source IN ('imported', 'vault')),
      mime_type TEXT NOT NULL,
      file_size INTEGER NOT NULL CHECK (file_size > 0),
      sha256_hash TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      caption TEXT NOT NULL DEFAULT '',
      category TEXT NOT NULL CHECK (category IN (${evidenceCategoryCheck})),
      assessment_id TEXT,
      finding_id TEXT,
      retest_id TEXT,
      is_original_seed INTEGER NOT NULL DEFAULT 0 CHECK (is_original_seed IN (0, 1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE SET NULL,
      FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL,
      FOREIGN KEY (retest_id) REFERENCES retests(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS status_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      owner_id TEXT NOT NULL,
      finding_id TEXT NOT NULL,
      previous_status TEXT,
      new_status TEXT NOT NULL CHECK (new_status IN (${findingStatusCheck})),
      retest_id TEXT,
      verification_notes TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE,
      FOREIGN KEY (retest_id) REFERENCES retests(id) ON DELETE SET NULL
    );

    CREATE INDEX IF NOT EXISTS idx_assessments_owner_status ON assessments(owner_id, status);
    CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
    CREATE INDEX IF NOT EXISTS idx_findings_owner_severity ON findings(owner_id, severity);
    CREATE INDEX IF NOT EXISTS idx_findings_owner_status ON findings(owner_id, status);
    CREATE INDEX IF NOT EXISTS idx_activity_created ON activity_log(created_at DESC);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_evidence_owner_sha256 ON evidence(owner_id, sha256_hash);
    CREATE INDEX IF NOT EXISTS idx_evidence_assessment ON evidence(assessment_id);
    CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id);
    CREATE INDEX IF NOT EXISTS idx_evidence_retest ON evidence(retest_id);
    CREATE INDEX IF NOT EXISTS idx_evidence_category ON evidence(category);
    CREATE INDEX IF NOT EXISTS idx_retests_finding ON retests(finding_id);
    CREATE INDEX IF NOT EXISTS idx_retests_assessment ON retests(assessment_id);
    CREATE INDEX IF NOT EXISTS idx_retests_result ON retests(retest_result);
    CREATE INDEX IF NOT EXISTS idx_status_history_finding ON status_history(finding_id, id DESC);

    CREATE TABLE IF NOT EXISTS generated_reports (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      assessment_id TEXT,
      assessment_ref TEXT NOT NULL,
      assessment_name_snapshot TEXT NOT NULL,
      title TEXT NOT NULL,
      version_number INTEGER NOT NULL CHECK (version_number >= 1),
      version_label TEXT NOT NULL,
      format TEXT NOT NULL CHECK (format IN (${REPORT_FORMATS.map((f) => `'${f}'`).join(',')})),
      classification_label TEXT NOT NULL DEFAULT 'Confidential — Internal Assessment',
      prepared_by TEXT NOT NULL DEFAULT 'Not recorded',
      storage_filename TEXT NOT NULL UNIQUE,
      file_size INTEGER NOT NULL CHECK (file_size > 0),
      sha256_hash TEXT NOT NULL,
      finding_count INTEGER NOT NULL DEFAULT 0,
      critical_count INTEGER NOT NULL DEFAULT 0,
      high_count INTEGER NOT NULL DEFAULT 0,
      medium_count INTEGER NOT NULL DEFAULT 0,
      low_count INTEGER NOT NULL DEFAULT 0,
      info_count INTEGER NOT NULL DEFAULT 0,
      evidence_count INTEGER NOT NULL DEFAULT 0,
      retest_count INTEGER NOT NULL DEFAULT 0,
      include_evidence_images INTEGER NOT NULL DEFAULT 1 CHECK (include_evidence_images IN (0, 1)),
      include_retests INTEGER NOT NULL DEFAULT 1 CHECK (include_retests IN (0, 1)),
      include_methodology INTEGER NOT NULL DEFAULT 1 CHECK (include_methodology IN (0, 1)),
      executive_note TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE SET NULL
    );

    CREATE INDEX IF NOT EXISTS idx_reports_owner_created ON generated_reports(owner_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_reports_assessment_ref ON generated_reports(owner_id, assessment_ref, version_number DESC);
    CREATE INDEX IF NOT EXISTS idx_reports_format ON generated_reports(owner_id, format);
  `);

  const logActivityStmt = db.prepare(`
    INSERT INTO activity_log (owner_id, entity_type, entity_id, action, summary, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `);

  function recordActivity(entityType, entityId, action, summary, timestamp = nowIso()) {
    logActivityStmt.run(LOCAL_OWNER_ID, entityType, entityId, action, summary, timestamp);
  }

  function seedOriginalLab() {
    const existing = db
      .prepare('SELECT id FROM assessments WHERE id = ? AND owner_id = ?')
      .get(ORIGINAL_ASSESSMENT_ID, LOCAL_OWNER_ID);
    if (existing) return;

    const f01 = ASSESSMENT_OVERVIEW.findings.find((f) => f.id === 'F-01');
    const t02 = ASSESSMENT_OVERVIEW.findings.find((f) => f.id === 'T-02');

    db.exec('BEGIN TRANSACTION;');
    try {
      db.prepare(`
        INSERT INTO assessments (
          id, owner_id, name, target_name, target_url, description, scope, out_of_scope,
          authorization_confirmed, start_date, completion_date, status, tester_notes,
          limitations, is_original_seed, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        ORIGINAL_ASSESSMENT_ID,
        LOCAL_OWNER_ID,
        'OWASP Juice Shop Local Security Assessment',
        'OWASP Juice Shop (Local Container)',
        'http://localhost:3000',
        ASSESSMENT_OVERVIEW.executiveSummary.join('\n\n'),
        'Product-search endpoint /rest/products/search using Burp Suite Repeater. Normal search, non-existent search term, single quote (%27), crafted SQL-like input, and two basic XSS payload attempts in the search interface.',
        'Public or third-party systems; comprehensive authentication, authorization, session, file-upload, or API-wide testing; automated ZAP scans; patching Juice Shop source code.',
        1,
        '2026-10-23',
        null,
        'In Progress',
        'Prepared by Aditya Ola. Initial, limited assessment with a separate Python/SQLite parameterized-query demonstration (scripts/secure_sql_demo.py).',
        ASSESSMENT_OVERVIEW.limitations.join('\n'),
        1,
        ORIGINAL_TIMESTAMP,
        ORIGINAL_TIMESTAMP
      );

      const insertFinding = db.prepare(`
        INSERT INTO findings (
          id, owner_id, assessment_id, title, description, category,
          owasp_classification, cwe_reference, cvss_version, cvss_vector, cvss_score,
          severity, confidence, confirmation_state, affected_endpoint, evidence_reference,
          reproduction_steps, technical_impact, remediation, discovery_date, status,
          verification_notes, is_original_seed, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);

      if (f01) {
        insertFinding.run(
          'F-01',
          LOCAL_OWNER_ID,
          ORIGINAL_ASSESSMENT_ID,
          f01.title,
          f01.description,
          'Information Disclosure',
          'A05:2021',
          'CWE-209',
          null,
          null,
          null,
          'Medium',
          'Provisional',
          'Provisional',
          f01.component,
          'Evidence-01-Sql-Error.png.png (HTTP 500 SQLite error disclosure); baseline 03_Search_Endpoint_Baseline.png.png; SQL_Injection_Banana_Search_200_OK.png.png; 04_SQL_Injection_Single_Quote_Test.png.png',
          "1. Capture GET /rest/products/search?q=banana (200 OK baseline).\n2. Test non-existent term test123 (200 OK empty array) and %27 (200 OK empty array).\n3. Send crafted SQL-like input GET /rest/products/search?q=%27%20OR%201%3D1-- HTTP/1.1 via Burp Repeater.\n4. Observe HTTP 500 exposing SQLITE_ERROR: incomplete input and SQL query text.",
          f01.potentialImpact,
          f01.remediation.join('\n'),
          '2026-10-23',
          'Open',
          'High confidence that error details were exposed; insufficient evidence to conclusively confirm exploitable SQL injection. No CVSS vector was assigned in the original report.',
          1,
          ORIGINAL_TIMESTAMP,
          ORIGINAL_TIMESTAMP
        );
      }

      if (t02) {
        insertFinding.run(
          'T-02',
          LOCAL_OWNER_ID,
          ORIGINAL_ASSESSMENT_ID,
          t02.title,
          t02.description,
          'Cross-Site Scripting (XSS)',
          'A03:2021',
          'CWE-79',
          null,
          null,
          null,
          'Informational',
          'Low',
          'Not Demonstrated',
          t02.component,
          'Recorded in OWASP_Juice_Shop_Web_Application_Security_Assessment_Report_UPDATED.docx section 6.5 & 7.2',
          "1. Enter <script>alert('XSS')</script> in the product-search interface; observe 'No results found' and no alert.\n2. Enter <img src=x onerror=alert(1)> in the product-search interface; observe 'No results found' and no alert.",
          t02.potentialImpact,
          t02.remediation.join('\n'),
          '2026-10-23',
          'Open',
          'XSS was not demonstrated with the two tested payloads. Result is inconclusive beyond those tested cases; not a confirmed vulnerability.',
          1,
          ORIGINAL_TIMESTAMP,
          ORIGINAL_TIMESTAMP
        );
      }

      recordActivity(
        'assessment',
        ORIGINAL_ASSESSMENT_ID,
        'seeded',
        'Imported original OWASP Juice Shop local assessment and findings F-01 and T-02.',
        ORIGINAL_TIMESTAMP
      );
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw wrapDbError(err, 'Failed to seed initial assessment data');
    }
  }

  function seedOriginalEvidenceAndHistory() {
    const insertEv = db.prepare(`
      INSERT OR IGNORE INTO evidence (
        id, owner_id, original_filename, storage_filename, storage_source, mime_type,
        file_size, sha256_hash, title, description, caption, category,
        assessment_id, finding_id, retest_id, is_original_seed, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'imported', 'image/png', ?, ?, ?, ?, ?, ?, ?, ?, NULL, 1, ?, ?)
    `);

    const seedDefs = [
      { id: 'EV-ORIG-01', key: 'baseline', category: 'HTTP Request / Response', findingId: 'F-01' },
      { id: 'EV-ORIG-02', key: 'banana', category: 'HTTP Request / Response', findingId: 'F-01' },
      { id: 'EV-ORIG-03', key: 'single-quote', category: 'HTTP Request / Response', findingId: 'F-01' },
      { id: 'EV-ORIG-04', key: 'sql-error', category: 'Error Disclosure', findingId: 'F-01' },
      { id: 'EV-ORIG-05', key: 'prevention-demo', category: 'Source Code / Demo', findingId: null },
    ];

    for (const def of seedDefs) {
      const exists = db
        .prepare('SELECT id FROM evidence WHERE id = ? AND owner_id = ?')
        .get(def.id, LOCAL_OWNER_ID);
      if (exists) continue;

      const meta = EVIDENCE_ITEMS.find((e) => e.id === def.key);
      if (!meta) continue;
      const diskPath = path.join(EVIDENCE_DIR, meta.filename);
      if (!fs.existsSync(diskPath)) continue;

      const { sha256, sizeBytes } = hashFileSync(diskPath);
      const dupHash = db
        .prepare('SELECT id FROM evidence WHERE owner_id = ? AND sha256_hash = ?')
        .get(LOCAL_OWNER_ID, sha256);
      if (dupHash) continue;

      insertEv.run(
        def.id,
        LOCAL_OWNER_ID,
        meta.displayName,
        meta.filename,
        sizeBytes,
        sha256,
        meta.title,
        `${meta.summary} ${meta.interpretation}`,
        `${meta.request} — ${meta.status}`,
        def.category,
        ORIGINAL_ASSESSMENT_ID,
        def.findingId,
        ORIGINAL_TIMESTAMP,
        ORIGINAL_TIMESTAMP
      );
    }

    // Seed immutable baseline status history for F-01 and T-02 if empty
    const insertHist = db.prepare(`
      INSERT INTO status_history (owner_id, finding_id, previous_status, new_status, retest_id, verification_notes, created_at)
      VALUES (?, ?, NULL, ?, NULL, ?, ?)
    `);
    for (const [fId, note] of [
      ['F-01', 'Initial seeded status from original OWASP Juice Shop local assessment report.'],
      ['T-02', 'Initial seeded status from original OWASP Juice Shop XSS check record (not demonstrated).'],
    ]) {
      const found = db.prepare('SELECT id, status FROM findings WHERE id = ? AND owner_id = ?').get(fId, LOCAL_OWNER_ID);
      if (!found) continue;
      const countRow = db
        .prepare('SELECT COUNT(*) AS cnt FROM status_history WHERE finding_id = ? AND owner_id = ?')
        .get(fId, LOCAL_OWNER_ID);
      if (Number(countRow.cnt) === 0) {
        insertHist.run(LOCAL_OWNER_ID, fId, found.status, note, ORIGINAL_TIMESTAMP);
      }
    }
  }

  seedOriginalLab();
  seedOriginalEvidenceAndHistory();

  // --- Assessment CRUD ---
  function listAssessments({ search = '', status = '', sort = 'newest' } = {}) {
    try {
      const clauses = ['a.owner_id = ?'];
      const params = [LOCAL_OWNER_ID];

      if (status && ASSESSMENT_STATUSES.includes(status)) {
        clauses.push('a.status = ?');
        params.push(status);
      }

      const trimmedSearch = String(search || '').trim();
      if (trimmedSearch) {
        const pattern = escapeLikePattern(trimmedSearch);
        clauses.push(
          "(a.id LIKE ? ESCAPE '\\' OR a.name LIKE ? ESCAPE '\\' OR a.target_name LIKE ? ESCAPE '\\' OR a.target_url LIKE ? ESCAPE '\\' OR a.description LIKE ? ESCAPE '\\')"
        );
        params.push(pattern, pattern, pattern, pattern, pattern);
      }

      let orderBy = 'a.created_at DESC';
      if (sort === 'oldest') orderBy = 'a.created_at ASC';
      else if (sort === 'status') orderBy = 'a.status ASC, a.created_at DESC';
      else if (sort === 'name') orderBy = 'LOWER(a.name) ASC';

      const rows = db
        .prepare(`
          SELECT a.*,
            (SELECT COUNT(*) FROM findings f WHERE f.assessment_id = a.id AND f.owner_id = a.owner_id) AS finding_count
          FROM assessments a
          WHERE ${clauses.join(' AND ')}
          ORDER BY ${orderBy}
        `)
        .all(...params);

      return rows.map(toAssessmentDto);
    } catch (err) {
      throw wrapDbError(err, 'Failed to list assessments');
    }
  }

  function getAssessmentById(id) {
    try {
      const row = db
        .prepare(`
          SELECT a.*,
            (SELECT COUNT(*) FROM findings f WHERE f.assessment_id = a.id AND f.owner_id = a.owner_id) AS finding_count
          FROM assessments a
          WHERE a.id = ? AND a.owner_id = ?
        `)
        .get(id, LOCAL_OWNER_ID);
      return toAssessmentDto(row);
    } catch (err) {
      throw wrapDbError(err, 'Failed to load assessment');
    }
  }

  function getAssessmentHistory(id) {
    try {
      const exists = getAssessmentById(id);
      if (!exists) return null;

      const findingIds = db
        .prepare('SELECT id FROM findings WHERE assessment_id = ? AND owner_id = ?')
        .all(id, LOCAL_OWNER_ID)
        .map((r) => r.id);

      if (findingIds.length === 0) {
        const rows = db
          .prepare(`
            SELECT * FROM activity_log
            WHERE owner_id = ? AND entity_type = 'assessment' AND entity_id = ?
            ORDER BY id DESC
            LIMIT 50
          `)
          .all(LOCAL_OWNER_ID, id);
        return rows.map(toActivityDto);
      }

      const placeholders = findingIds.map(() => '?').join(',');
      const rows = db
        .prepare(`
          SELECT * FROM activity_log
          WHERE owner_id = ? AND (
            (entity_type = 'assessment' AND entity_id = ?) OR
            (entity_type = 'finding' AND entity_id IN (${placeholders}))
          )
          ORDER BY id DESC
          LIMIT 50
        `)
        .all(LOCAL_OWNER_ID, id, ...findingIds);
      return rows.map(toActivityDto);
    } catch (err) {
      throw wrapDbError(err, 'Failed to load assessment history');
    }
  }

  function createAssessment(data) {
    db.exec('BEGIN TRANSACTION;');
    try {
      const id = generateId('ASM');
      const ts = nowIso();
      db.prepare(`
        INSERT INTO assessments (
          id, owner_id, name, target_name, target_url, description, scope, out_of_scope,
          authorization_confirmed, start_date, completion_date, status, tester_notes,
          limitations, is_original_seed, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
      `).run(
        id,
        LOCAL_OWNER_ID,
        data.name,
        data.targetName,
        data.targetUrl,
        data.description,
        data.scope,
        data.outOfScope,
        data.authorizationConfirmed ? 1 : 0,
        data.startDate,
        data.completionDate,
        data.status,
        data.testerNotes,
        data.limitations,
        ts,
        ts
      );

      recordActivity('assessment', id, 'created', `Created assessment "${data.name}" (${data.status}).`, ts);
      db.exec('COMMIT;');
      return getAssessmentById(id);
    } catch (err) {
      db.exec('ROLLBACK;');
      throw wrapDbError(err, 'Failed to create assessment');
    }
  }

  function updateAssessment(id, updates) {
    const existing = getAssessmentById(id);
    if (!existing) {
      throw new AppError(404, 'ASSESSMENT_NOT_FOUND', 'Assessment not found');
    }

    const merged = {
      name: updates.name ?? existing.name,
      targetName: updates.targetName ?? existing.targetName,
      targetUrl: updates.targetUrl ?? existing.targetUrl,
      description: updates.description ?? existing.description,
      scope: updates.scope ?? existing.scope,
      outOfScope: updates.outOfScope ?? existing.outOfScope,
      authorizationConfirmed:
        updates.authorizationConfirmed !== undefined
          ? updates.authorizationConfirmed
          : existing.authorizationConfirmed,
      startDate: updates.startDate !== undefined ? updates.startDate : existing.startDate,
      completionDate:
        updates.completionDate !== undefined ? updates.completionDate : existing.completionDate,
      status: updates.status ?? existing.status,
      testerNotes: updates.testerNotes ?? existing.testerNotes,
      limitations: updates.limitations ?? existing.limitations,
    };

    if (
      merged.authorizationConfirmed === false &&
      ['Planned', 'In Progress'].includes(merged.status)
    ) {
      throw new AppError(
        400,
        'AUTHORIZATION_REQUIRED',
        'Active or planned assessments require explicit authorization confirmation.'
      );
    }

    if (merged.startDate && merged.completionDate && merged.completionDate < merged.startDate) {
      throw new AppError(
        400,
        'INVALID_DATE_RANGE',
        'Completion date cannot be earlier than start date'
      );
    }

    try {
      const ts = nowIso();
      db.prepare(`
        UPDATE assessments
        SET name = ?, target_name = ?, target_url = ?, description = ?, scope = ?,
            out_of_scope = ?, authorization_confirmed = ?, start_date = ?, completion_date = ?,
            status = ?, tester_notes = ?, limitations = ?, updated_at = ?
        WHERE id = ? AND owner_id = ?
      `).run(
        merged.name,
        merged.targetName,
        merged.targetUrl,
        merged.description,
        merged.scope,
        merged.outOfScope,
        merged.authorizationConfirmed ? 1 : 0,
        merged.startDate,
        merged.completionDate,
        merged.status,
        merged.testerNotes,
        merged.limitations,
        ts,
        id,
        LOCAL_OWNER_ID
      );

      recordActivity(
        'assessment',
        id,
        'updated',
        `Updated assessment "${merged.name}" (status: ${merged.status}).`,
        ts
      );
      return getAssessmentById(id);
    } catch (err) {
      throw wrapDbError(err, 'Failed to update assessment');
    }
  }

  function deleteAssessment(id, { cascade = false } = {}) {
    const existing = getAssessmentById(id);
    if (!existing) {
      throw new AppError(404, 'ASSESSMENT_NOT_FOUND', 'Assessment not found');
    }
    if (existing.isOriginalSeed) {
      throw new AppError(
        409,
        'PROTECTED_RECORD',
        'The original OWASP Juice Shop assessment is protected and cannot be deleted.'
      );
    }

    const linkedFindings = db
      .prepare('SELECT id, is_original_seed FROM findings WHERE assessment_id = ? AND owner_id = ?')
      .all(id, LOCAL_OWNER_ID);

    if (linkedFindings.some((f) => f.is_original_seed)) {
      throw new AppError(
        409,
        'PROTECTED_RECORD',
        'Cannot delete an assessment containing protected original findings.'
      );
    }

    if (linkedFindings.length > 0 && !cascade) {
      throw new AppError(
        409,
        'ASSESSMENT_HAS_FINDINGS',
        `Assessment has ${linkedFindings.length} linked finding(s). Confirm deletion with cascade=true to remove them.`
      );
    }

    db.exec('BEGIN TRANSACTION;');
    try {
      if (linkedFindings.length > 0) {
        // Delete user retests tied to this assessment before removing findings
        db.prepare('DELETE FROM retests WHERE assessment_id = ? AND owner_id = ?').run(
          id,
          LOCAL_OWNER_ID
        );
        db.prepare('DELETE FROM findings WHERE assessment_id = ? AND owner_id = ?').run(
          id,
          LOCAL_OWNER_ID
        );
      }
      db.prepare('DELETE FROM assessments WHERE id = ? AND owner_id = ?').run(id, LOCAL_OWNER_ID);
      recordActivity(
        'assessment',
        id,
        'deleted',
        `Deleted assessment "${existing.name}" (${linkedFindings.length} linked finding(s) removed; original evidence untouched).`
      );
      db.exec('COMMIT;');
      return { deletedId: id, removedFindings: linkedFindings.length };
    } catch (err) {
      db.exec('ROLLBACK;');
      throw wrapDbError(err, 'Failed to delete assessment');
    }
  }

  // --- Finding CRUD ---
  function listFindings({
    search = '',
    severity = '',
    assessmentId = '',
    category = '',
    status = '',
    sort = 'newest',
  } = {}) {
    try {
      const clauses = ['f.owner_id = ?'];
      const params = [LOCAL_OWNER_ID];

      if (severity && SEVERITIES.includes(severity)) {
        clauses.push('f.severity = ?');
        params.push(severity);
      }
      if (status && FINDING_STATUSES.includes(status)) {
        clauses.push('f.status = ?');
        params.push(status);
      }
      if (assessmentId) {
        clauses.push('f.assessment_id = ?');
        params.push(assessmentId);
      }
      if (category) {
        clauses.push('f.category = ?');
        params.push(category);
      }

      const trimmed = String(search || '').trim();
      if (trimmed) {
        const pattern = escapeLikePattern(trimmed);
        clauses.push(
          "(f.id LIKE ? ESCAPE '\\' OR f.title LIKE ? ESCAPE '\\' OR f.description LIKE ? ESCAPE '\\' OR f.affected_endpoint LIKE ? ESCAPE '\\' OR f.cwe_reference LIKE ? ESCAPE '\\' OR f.owasp_classification LIKE ? ESCAPE '\\')"
        );
        params.push(pattern, pattern, pattern, pattern, pattern, pattern);
      }

      let orderBy = 'f.created_at DESC';
      if (sort === 'oldest') orderBy = 'f.created_at ASC';
      else if (sort === 'cvss') orderBy = 'COALESCE(f.cvss_score, -1) DESC, f.created_at DESC';
      else if (sort === 'severity') {
        orderBy = `CASE f.severity
          WHEN 'Critical' THEN 1
          WHEN 'High' THEN 2
          WHEN 'Medium' THEN 3
          WHEN 'Low' THEN 4
          ELSE 5 END ASC, f.created_at DESC`;
      } else if (sort === 'status') {
        orderBy = 'f.status ASC, f.created_at DESC';
      }

      const rows = db
        .prepare(`
          SELECT f.*, a.name AS assessment_name
          FROM findings f
          LEFT JOIN assessments a ON a.id = f.assessment_id
          WHERE ${clauses.join(' AND ')}
          ORDER BY ${orderBy}
        `)
        .all(...params);

      return rows.map(toFindingDto);
    } catch (err) {
      throw wrapDbError(err, 'Failed to list findings');
    }
  }

  function getFindingById(id) {
    try {
      const row = db
        .prepare(`
          SELECT f.*, a.name AS assessment_name
          FROM findings f
          LEFT JOIN assessments a ON a.id = f.assessment_id
          WHERE f.id = ? AND f.owner_id = ?
        `)
        .get(id, LOCAL_OWNER_ID);
      return toFindingDto(row);
    } catch (err) {
      throw wrapDbError(err, 'Failed to load finding');
    }
  }

  function createFinding(data) {
    const assessment = getAssessmentById(data.assessmentId);
    if (!assessment) {
      throw new AppError(404, 'ASSESSMENT_NOT_FOUND', 'Referenced assessment does not exist');
    }
    if (data.status === 'Verified Fixed') {
      throw new AppError(
        400,
        'EVIDENCE_REQUIRED',
        'New findings cannot be created directly as Verified Fixed. Record the finding first, then verify remediation via the Retesting Center with after-test evidence.'
      );
    }

    db.exec('BEGIN TRANSACTION;');
    try {
      const id = generateId('FND');
      const ts = nowIso();
      db.prepare(`
        INSERT INTO findings (
          id, owner_id, assessment_id, title, description, category,
          owasp_classification, cwe_reference, cvss_version, cvss_vector, cvss_score,
          severity, confidence, confirmation_state, affected_endpoint, evidence_reference,
          reproduction_steps, technical_impact, remediation, discovery_date, status,
          verification_notes, is_original_seed, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
      `).run(
        id,
        LOCAL_OWNER_ID,
        data.assessmentId,
        data.title,
        data.description,
        data.category,
        data.owaspClassification,
        data.cweReference,
        data.cvssVersion,
        data.cvssVector,
        data.cvssScore,
        data.severity,
        data.confidence,
        data.confirmationState,
        data.affectedEndpoint,
        data.evidenceReference,
        data.reproductionSteps,
        data.technicalImpact,
        data.remediation,
        data.discoveryDate,
        data.status,
        data.verificationNotes,
        ts,
        ts
      );

      db.prepare(`
        INSERT INTO status_history (owner_id, finding_id, previous_status, new_status, retest_id, verification_notes, created_at)
        VALUES (?, ?, NULL, ?, NULL, ?, ?)
      `).run(LOCAL_OWNER_ID, id, data.status, data.verificationNotes || 'Initial finding creation.', ts);

      recordActivity(
        'finding',
        id,
        'created',
        `Recorded ${data.severity} finding "${data.title}" under ${data.assessmentId}.`,
        ts
      );
      db.exec('COMMIT;');
      return getFindingById(id);
    } catch (err) {
      db.exec('ROLLBACK;');
      throw wrapDbError(err, 'Failed to create finding');
    }
  }

  function updateFinding(id, updates) {
    const existing = getFindingById(id);
    if (!existing) {
      throw new AppError(404, 'FINDING_NOT_FOUND', 'Finding not found');
    }

    const targetAssessmentId = updates.assessmentId ?? existing.assessmentId;
    if (targetAssessmentId !== existing.assessmentId && !getAssessmentById(targetAssessmentId)) {
      throw new AppError(404, 'ASSESSMENT_NOT_FOUND', 'Referenced assessment does not exist');
    }

    const merged = {
      assessmentId: targetAssessmentId,
      title: updates.title ?? existing.title,
      description: updates.description ?? existing.description,
      category: updates.category ?? existing.category,
      owaspClassification: updates.owaspClassification ?? existing.owaspClassification,
      cweReference: updates.cweReference ?? existing.cweReference,
      cvssVersion: updates.cvssVersion !== undefined ? updates.cvssVersion : existing.cvssVersion,
      cvssVector: updates.cvssVector !== undefined ? updates.cvssVector : existing.cvssVector,
      cvssScore: updates.cvssScore !== undefined ? updates.cvssScore : existing.cvssScore,
      severity: updates.severity ?? existing.severity,
      confidence: updates.confidence ?? existing.confidence,
      confirmationState: updates.confirmationState ?? existing.confirmationState,
      affectedEndpoint: updates.affectedEndpoint ?? existing.affectedEndpoint,
      evidenceReference: updates.evidenceReference ?? existing.evidenceReference,
      reproductionSteps: updates.reproductionSteps ?? existing.reproductionSteps,
      technicalImpact: updates.technicalImpact ?? existing.technicalImpact,
      remediation: updates.remediation ?? existing.remediation,
      discoveryDate:
        updates.discoveryDate !== undefined ? updates.discoveryDate : existing.discoveryDate,
      status: updates.status ?? existing.status,
      verificationNotes: updates.verificationNotes ?? existing.verificationNotes,
    };

    if (existing.status !== merged.status) {
      assertValidTransition(existing.status, merged.status);
      if (merged.status === 'Verified Fixed') {
        throw new AppError(
          400,
          'EVIDENCE_REQUIRED',
          'Use the Retesting Center or status transition endpoint with a linked Successfully Remediated retest, after-test evidence, and verification notes to mark a finding Verified Fixed.'
        );
      }
    }

    db.exec('BEGIN TRANSACTION;');
    try {
      const ts = nowIso();
      db.prepare(`
        UPDATE findings
        SET assessment_id = ?, title = ?, description = ?, category = ?,
            owasp_classification = ?, cwe_reference = ?, cvss_version = ?, cvss_vector = ?,
            cvss_score = ?, severity = ?, confidence = ?, confirmation_state = ?,
            affected_endpoint = ?, evidence_reference = ?, reproduction_steps = ?,
            technical_impact = ?, remediation = ?, discovery_date = ?, status = ?,
            verification_notes = ?, updated_at = ?
        WHERE id = ? AND owner_id = ?
      `).run(
        merged.assessmentId,
        merged.title,
        merged.description,
        merged.category,
        merged.owaspClassification,
        merged.cweReference,
        merged.cvssVersion,
        merged.cvssVector,
        merged.cvssScore,
        merged.severity,
        merged.confidence,
        merged.confirmationState,
        merged.affectedEndpoint,
        merged.evidenceReference,
        merged.reproductionSteps,
        merged.technicalImpact,
        merged.remediation,
        merged.discoveryDate,
        merged.status,
        merged.verificationNotes,
        ts,
        id,
        LOCAL_OWNER_ID
      );

      if (existing.status !== merged.status) {
        db.prepare(`
          INSERT INTO status_history (owner_id, finding_id, previous_status, new_status, retest_id, verification_notes, created_at)
          VALUES (?, ?, ?, ?, NULL, ?, ?)
        `).run(
          LOCAL_OWNER_ID,
          id,
          existing.status,
          merged.status,
          updates.verificationNotes || 'Status updated via finding record.',
          ts
        );
      }

      const statusNote =
        existing.status !== merged.status
          ? `status changed from ${existing.status} to ${merged.status}`
          : `status: ${merged.status}`;
      recordActivity('finding', id, 'updated', `Updated finding "${merged.title}" (${statusNote}).`, ts);
      db.exec('COMMIT;');
      return getFindingById(id);
    } catch (err) {
      db.exec('ROLLBACK;');
      throw wrapDbError(err, 'Failed to update finding');
    }
  }

  function deleteFinding(id) {
    const existing = getFindingById(id);
    if (!existing) {
      throw new AppError(404, 'FINDING_NOT_FOUND', 'Finding not found');
    }
    if (existing.isOriginalSeed) {
      throw new AppError(
        409,
        'PROTECTED_RECORD',
        'Original findings F-01 and T-02 are preserved archive records and cannot be deleted.'
      );
    }

    const retestCount = Number(
      db
        .prepare('SELECT COUNT(*) AS cnt FROM retests WHERE finding_id = ? AND owner_id = ?')
        .get(id, LOCAL_OWNER_ID).cnt
    );
    if (retestCount > 0) {
      throw new AppError(
        409,
        'FINDING_HAS_RETESTS',
        `Cannot delete finding with ${retestCount} linked retest record(s) to preserve audit history.`
      );
    }

    try {
      db.prepare('DELETE FROM findings WHERE id = ? AND owner_id = ?').run(id, LOCAL_OWNER_ID);
      recordActivity('finding', id, 'deleted', `Deleted finding "${existing.title}".`);
      return { deletedId: id };
    } catch (err) {
      throw wrapDbError(err, 'Failed to delete finding');
    }
  }

  function transitionFindingStatus(id, { newStatus, verificationNotes = '', retestId = null }) {
    const existing = getFindingById(id);
    if (!existing) {
      throw new AppError(404, 'FINDING_NOT_FOUND', 'Finding not found');
    }

    if (existing.status === newStatus) {
      throw new AppError(400, 'NO_STATUS_CHANGE', `Finding is already in status "${newStatus}".`);
    }

    assertValidTransition(existing.status, newStatus);

    let linkedRetest = null;
    if (retestId) {
      linkedRetest = getRetestById(retestId);
      if (!linkedRetest || linkedRetest.findingId !== id) {
        throw new AppError(400, 'INVALID_RETEST_REF', 'Retest reference does not match this finding.');
      }
    }

    if (newStatus === 'Verified Fixed') {
      if (!verificationNotes || verificationNotes.trim().length < 10) {
        throw new AppError(
          400,
          'VERIFICATION_REQUIRED',
          'Documented verification notes (at least 10 characters) are required to mark a finding Verified Fixed.'
        );
      }
      if (linkedRetest) {
        if (linkedRetest.retestResult !== 'Successfully Remediated') {
          throw new AppError(
            400,
            'OUTCOME_MISMATCH',
            'Finding can only move to Verified Fixed when the linked retest result is Successfully Remediated.'
          );
        }
        if (!linkedRetest.afterEvidenceId) {
          throw new AppError(
            400,
            'EVIDENCE_REQUIRED',
            'After-test evidence must be linked to the retest before marking the finding Verified Fixed.'
          );
        }
      } else {
        const verifiedRetest = db
          .prepare(
            "SELECT id FROM retests WHERE finding_id = ? AND owner_id = ? AND retest_result = 'Successfully Remediated' AND after_evidence_id IS NOT NULL LIMIT 1"
          )
          .get(id, LOCAL_OWNER_ID);
        if (!verifiedRetest) {
          throw new AppError(
            400,
            'EVIDENCE_REQUIRED',
            'Verified Fixed requires a linked Successfully Remediated retest with after-test evidence.'
          );
        }
      }
    }

    db.exec('BEGIN TRANSACTION;');
    try {
      const ts = nowIso();
      db.prepare('UPDATE findings SET status = ?, verification_notes = ?, updated_at = ? WHERE id = ? AND owner_id = ?').run(
        newStatus,
        verificationNotes || existing.verificationNotes,
        ts,
        id,
        LOCAL_OWNER_ID
      );
      db.prepare(`
        INSERT INTO status_history (owner_id, finding_id, previous_status, new_status, retest_id, verification_notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(LOCAL_OWNER_ID, id, existing.status, newStatus, retestId, verificationNotes, ts);
      if (retestId) {
        db.prepare('UPDATE retests SET applied_status = ?, updated_at = ? WHERE id = ? AND owner_id = ?').run(
          newStatus,
          ts,
          retestId,
          LOCAL_OWNER_ID
        );
      }
      recordActivity(
        'finding',
        id,
        'status_changed',
        `Transitioned ${id} from ${existing.status} to ${newStatus}${retestId ? ` (retest ${retestId})` : ''}.`,
        ts
      );
      db.exec('COMMIT;');
      return {
        finding: getFindingById(id),
        history: getFindingHistory(id),
      };
    } catch (err) {
      db.exec('ROLLBACK;');
      throw wrapDbError(err, 'Failed to transition finding status');
    }
  }

  function getFindingHistory(findingId) {
    const existing = getFindingById(findingId);
    if (!existing) return null;
    try {
      return db
        .prepare(`
          SELECT * FROM status_history
          WHERE finding_id = ? AND owner_id = ?
          ORDER BY id DESC
        `)
        .all(findingId, LOCAL_OWNER_ID)
        .map(toStatusHistoryDto);
    } catch (err) {
      throw wrapDbError(err, 'Failed to load finding lifecycle history');
    }
  }

  // --- Evidence Vault CRUD ---
  function validateEvidenceLinks({ assessmentId, findingId, retestId }) {
    if (assessmentId && !getAssessmentById(assessmentId)) {
      throw new AppError(404, 'ASSESSMENT_NOT_FOUND', 'Linked assessment does not exist');
    }
    if (findingId && !getFindingById(findingId)) {
      throw new AppError(404, 'FINDING_NOT_FOUND', 'Linked finding does not exist');
    }
    if (retestId && !getRetestById(retestId)) {
      throw new AppError(404, 'RETEST_NOT_FOUND', 'Linked retest does not exist');
    }
  }

  function listEvidence({
    search = '',
    category = '',
    assessmentId = '',
    findingId = '',
    retestId = '',
    mimeType = '',
    sort = 'newest',
  } = {}) {
    try {
      const clauses = ['e.owner_id = ?'];
      const params = [LOCAL_OWNER_ID];

      if (category && EVIDENCE_CATEGORIES.includes(category)) {
        clauses.push('e.category = ?');
        params.push(category);
      }
      if (assessmentId) {
        clauses.push('e.assessment_id = ?');
        params.push(assessmentId);
      }
      if (findingId) {
        clauses.push('e.finding_id = ?');
        params.push(findingId);
      }
      if (retestId) {
        clauses.push('e.retest_id = ?');
        params.push(retestId);
      }
      if (mimeType) {
        clauses.push('e.mime_type = ?');
        params.push(mimeType);
      }

      const trimmed = String(search || '').trim();
      if (trimmed) {
        const pattern = escapeLikePattern(trimmed);
        clauses.push(
          "(e.id LIKE ? ESCAPE '\\' OR e.title LIKE ? ESCAPE '\\' OR e.original_filename LIKE ? ESCAPE '\\' OR e.description LIKE ? ESCAPE '\\' OR e.caption LIKE ? ESCAPE '\\' OR e.sha256_hash LIKE ? ESCAPE '\\')"
        );
        params.push(pattern, pattern, pattern, pattern, pattern, pattern);
      }

      let orderBy = 'e.created_at DESC, e.id ASC';
      if (sort === 'oldest') orderBy = 'e.created_at ASC, e.id ASC';
      else if (sort === 'size') orderBy = 'e.file_size DESC';
      else if (sort === 'title') orderBy = 'LOWER(e.title) ASC';

      const rows = db
        .prepare(`
          SELECT e.*, a.name AS assessment_name, f.title AS finding_title
          FROM evidence e
          LEFT JOIN assessments a ON a.id = e.assessment_id
          LEFT JOIN findings f ON f.id = e.finding_id
          WHERE ${clauses.join(' AND ')}
          ORDER BY ${orderBy}
        `)
        .all(...params);

      return rows.map(toEvidenceDto);
    } catch (err) {
      throw wrapDbError(err, 'Failed to list evidence vault records');
    }
  }

  function getEvidenceById(id) {
    try {
      const row = db
        .prepare(`
          SELECT e.*, a.name AS assessment_name, f.title AS finding_title
          FROM evidence e
          LEFT JOIN assessments a ON a.id = e.assessment_id
          LEFT JOIN findings f ON f.id = e.finding_id
          WHERE e.id = ? AND e.owner_id = ?
        `)
        .get(id, LOCAL_OWNER_ID);
      return toEvidenceDto(row);
    } catch (err) {
      throw wrapDbError(err, 'Failed to load evidence record');
    }
  }

  function findEvidenceByHash(sha256Hash) {
    try {
      const row = db
        .prepare(`
          SELECT e.*, a.name AS assessment_name, f.title AS finding_title
          FROM evidence e
          LEFT JOIN assessments a ON a.id = e.assessment_id
          LEFT JOIN findings f ON f.id = e.finding_id
          WHERE e.owner_id = ? AND e.sha256_hash = ?
        `)
        .get(LOCAL_OWNER_ID, sha256Hash);
      return toEvidenceDto(row);
    } catch (err) {
      throw wrapDbError(err, 'Failed to check duplicate evidence hash');
    }
  }

  function createEvidenceRecord(data) {
    validateEvidenceLinks(data);

    const existingDup = findEvidenceByHash(data.sha256Hash);
    if (existingDup) {
      const err = new AppError(
        409,
        'DUPLICATE_EVIDENCE',
        `Duplicate evidence detected. Identical SHA-256 already exists as ${existingDup.id} (${existingDup.title}).`
      );
      err.existingEvidenceId = existingDup.id;
      throw err;
    }

    try {
      const id = generateId('EV');
      const ts = nowIso();
      db.prepare(`
        INSERT INTO evidence (
          id, owner_id, original_filename, storage_filename, storage_source, mime_type,
          file_size, sha256_hash, title, description, caption, category,
          assessment_id, finding_id, retest_id, is_original_seed, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'vault', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
      `).run(
        id,
        LOCAL_OWNER_ID,
        data.originalFilename,
        data.storageFilename,
        data.mimeType,
        data.fileSize,
        data.sha256Hash,
        data.title,
        data.description,
        data.caption,
        data.category,
        data.assessmentId,
        data.findingId,
        data.retestId,
        ts,
        ts
      );

      recordActivity('evidence', id, 'uploaded', `Uploaded evidence "${data.title}" (${data.mimeType}, ${data.fileSize} B).`, ts);
      return getEvidenceById(id);
    } catch (err) {
      throw wrapDbError(err, 'Failed to save evidence metadata');
    }
  }

  function updateEvidenceRecord(id, updates) {
    const existing = getEvidenceById(id);
    if (!existing) {
      throw new AppError(404, 'EVIDENCE_NOT_FOUND', 'Evidence record not found');
    }

    const merged = {
      title: updates.title ?? existing.title,
      description: updates.description ?? existing.description,
      caption: updates.caption ?? existing.caption,
      category: updates.category ?? existing.category,
      assessmentId: updates.assessmentId !== undefined ? updates.assessmentId : existing.assessmentId,
      findingId: updates.findingId !== undefined ? updates.findingId : existing.findingId,
      retestId: updates.retestId !== undefined ? updates.retestId : existing.retestId,
    };

    validateEvidenceLinks(merged);

    try {
      const ts = nowIso();
      db.prepare(`
        UPDATE evidence
        SET title = ?, description = ?, caption = ?, category = ?,
            assessment_id = ?, finding_id = ?, retest_id = ?, updated_at = ?
        WHERE id = ? AND owner_id = ?
      `).run(
        merged.title,
        merged.description,
        merged.caption,
        merged.category,
        merged.assessmentId,
        merged.findingId,
        merged.retestId,
        ts,
        id,
        LOCAL_OWNER_ID
      );
      recordActivity('evidence', id, 'updated', `Updated evidence metadata "${merged.title}".`, ts);
      return getEvidenceById(id);
    } catch (err) {
      throw wrapDbError(err, 'Failed to update evidence metadata');
    }
  }

  function deleteEvidenceRecord(id) {
    const existing = getEvidenceById(id);
    if (!existing) {
      throw new AppError(404, 'EVIDENCE_NOT_FOUND', 'Evidence record not found');
    }
    if (existing.isOriginalSeed) {
      throw new AppError(
        409,
        'PROTECTED_RECORD',
        'Original imported evidence files are immutable and cannot be deleted.'
      );
    }

    const refRetestCount = Number(
      db
        .prepare(
          'SELECT COUNT(*) AS cnt FROM retests WHERE owner_id = ? AND (before_evidence_id = ? OR after_evidence_id = ?)'
        )
        .get(LOCAL_OWNER_ID, id, id).cnt
    );
    if (refRetestCount > 0) {
      throw new AppError(
        409,
        'EVIDENCE_IN_USE',
        `Cannot delete evidence linked to ${refRetestCount} retest record(s) to preserve audit integrity.`
      );
    }

    try {
      db.prepare('DELETE FROM evidence WHERE id = ? AND owner_id = ?').run(id, LOCAL_OWNER_ID);
      recordActivity('evidence', id, 'deleted', `Deleted uploaded evidence "${existing.title}".`);
      return existing;
    } catch (err) {
      throw wrapDbError(err, 'Failed to delete evidence record');
    }
  }

  // --- Retesting Center CRUD & Dashboard ---
  function listRetests({ search = '', findingId = '', assessmentId = '', result = '', sort = 'newest' } = {}) {
    try {
      const clauses = ['r.owner_id = ?'];
      const params = [LOCAL_OWNER_ID];

      if (findingId) {
        clauses.push('r.finding_id = ?');
        params.push(findingId);
      }
      if (assessmentId) {
        clauses.push('r.assessment_id = ?');
        params.push(assessmentId);
      }
      if (result && RETEST_RESULTS.includes(result)) {
        clauses.push('r.retest_result = ?');
        params.push(result);
      }

      const trimmed = String(search || '').trim();
      if (trimmed) {
        const pattern = escapeLikePattern(trimmed);
        clauses.push(
          "(r.id LIKE ? ESCAPE '\\' OR r.finding_id LIKE ? ESCAPE '\\' OR f.title LIKE ? ESCAPE '\\' OR r.tester_notes LIKE ? ESCAPE '\\' OR r.verification_details LIKE ? ESCAPE '\\' OR r.remediation_performed LIKE ? ESCAPE '\\')"
        );
        params.push(pattern, pattern, pattern, pattern, pattern, pattern);
      }

      let orderBy = 'r.created_at DESC, r.id DESC';
      if (sort === 'oldest') orderBy = 'r.created_at ASC, r.id ASC';
      else if (sort === 'date') orderBy = 'r.retest_date DESC, r.id DESC';
      else if (sort === 'result') orderBy = 'r.retest_result ASC, r.created_at DESC';

      const rows = db
        .prepare(`
          SELECT r.*, f.title AS finding_title, f.severity AS finding_severity,
                 f.status AS current_finding_status, a.name AS assessment_name
          FROM retests r
          LEFT JOIN findings f ON f.id = r.finding_id
          LEFT JOIN assessments a ON a.id = r.assessment_id
          WHERE ${clauses.join(' AND ')}
          ORDER BY ${orderBy}
        `)
        .all(...params);

      return rows.map(toRetestDto);
    } catch (err) {
      throw wrapDbError(err, 'Failed to list retests');
    }
  }

  function getRetestById(id) {
    try {
      const row = db
        .prepare(`
          SELECT r.*, f.title AS finding_title, f.severity AS finding_severity,
                 f.status AS current_finding_status, a.name AS assessment_name
          FROM retests r
          LEFT JOIN findings f ON f.id = r.finding_id
          LEFT JOIN assessments a ON a.id = r.assessment_id
          WHERE r.id = ? AND r.owner_id = ?
        `)
        .get(id, LOCAL_OWNER_ID);
      return toRetestDto(row);
    } catch (err) {
      throw wrapDbError(err, 'Failed to load retest record');
    }
  }

  function validateRetestEvidence(beforeId, afterId, result, verificationDetails) {
    if (beforeId && !getEvidenceById(beforeId)) {
      throw new AppError(404, 'EVIDENCE_NOT_FOUND', 'Before-test evidence record does not exist');
    }
    if (afterId && !getEvidenceById(afterId)) {
      throw new AppError(404, 'EVIDENCE_NOT_FOUND', 'After-test evidence record does not exist');
    }
    if (result === 'Successfully Remediated') {
      if (!afterId) {
        throw new AppError(
          400,
          'EVIDENCE_REQUIRED',
          'After-test evidence is required before recording a Successfully Remediated outcome.'
        );
      }
      if (beforeId && beforeId === afterId) {
        throw new AppError(
          400,
          'DUPLICATE_EVIDENCE_COMPARISON',
          'After-test evidence must be distinct from before-test evidence when recording Successfully Remediated.'
        );
      }
      if (!verificationDetails || verificationDetails.trim().length < 10) {
        throw new AppError(
          400,
          'VERIFICATION_REQUIRED',
          'Documented verification details (at least 10 characters) are required to claim a vulnerability was successfully remediated.'
        );
      }
    }
  }

  function createRetest(data) {
    const finding = getFindingById(data.findingId);
    if (!finding) {
      throw new AppError(404, 'FINDING_NOT_FOUND', 'Referenced finding does not exist');
    }

    validateRetestEvidence(
      data.beforeEvidenceId,
      data.afterEvidenceId,
      data.retestResult,
      data.verificationDetails
    );

    if (data.targetStatus && data.targetStatus !== finding.status) {
      assertValidTransition(finding.status, data.targetStatus);
      if (data.targetStatus === 'Verified Fixed' && data.retestResult !== 'Successfully Remediated') {
        throw new AppError(
          400,
          'OUTCOME_MISMATCH',
          'Finding can only move to Verified Fixed when retest result is Successfully Remediated.'
        );
      }
    }

    db.exec('BEGIN TRANSACTION;');
    try {
      const id = generateId('RET');
      const ts = nowIso();
      const finalOutcome = data.finalOutcome || data.retestResult;

      db.prepare(`
        INSERT INTO retests (
          id, owner_id, finding_id, assessment_id, retest_date, tester_notes,
          original_status, retest_result, before_evidence_id, after_evidence_id,
          original_request, original_response, remediation_performed,
          retest_request, retest_response, verification_details, final_outcome,
          applied_status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        LOCAL_OWNER_ID,
        finding.id,
        finding.assessmentId,
        data.retestDate,
        data.testerNotes,
        finding.status,
        data.retestResult,
        data.beforeEvidenceId,
        data.afterEvidenceId,
        data.originalRequest,
        data.originalResponse,
        data.remediationPerformed,
        data.retestRequest,
        data.retestResponse,
        data.verificationDetails,
        finalOutcome,
        data.targetStatus || null,
        ts,
        ts
      );

      if (data.afterEvidenceId) {
        db.prepare('UPDATE evidence SET retest_id = ?, updated_at = ? WHERE id = ? AND owner_id = ?').run(
          id,
          ts,
          data.afterEvidenceId,
          LOCAL_OWNER_ID
        );
      }

      if (data.targetStatus && data.targetStatus !== finding.status) {
        db.prepare('UPDATE findings SET status = ?, verification_notes = ?, updated_at = ? WHERE id = ? AND owner_id = ?').run(
          data.targetStatus,
          data.verificationDetails || data.testerNotes || finding.verificationNotes,
          ts,
          finding.id,
          LOCAL_OWNER_ID
        );
        db.prepare(`
          INSERT INTO status_history (owner_id, finding_id, previous_status, new_status, retest_id, verification_notes, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).run(
          LOCAL_OWNER_ID,
          finding.id,
          finding.status,
          data.targetStatus,
          id,
          data.verificationDetails || data.testerNotes || `Updated via retest ${id}.`,
          ts
        );
      }

      recordActivity(
        'retest',
        id,
        'created',
        `Recorded retest for ${finding.id}: ${data.retestResult}${data.targetStatus ? ` → ${data.targetStatus}` : ''}.`,
        ts
      );
      db.exec('COMMIT;');
      return getRetestById(id);
    } catch (err) {
      db.exec('ROLLBACK;');
      throw wrapDbError(err, 'Failed to create retest record');
    }
  }

  function updateRetest(id, updates) {
    const existing = getRetestById(id);
    if (!existing) {
      throw new AppError(404, 'RETEST_NOT_FOUND', 'Retest record not found');
    }

    const merged = {
      retestDate: updates.retestDate ?? existing.retestDate,
      testerNotes: updates.testerNotes ?? existing.testerNotes,
      retestResult: updates.retestResult ?? existing.retestResult,
      beforeEvidenceId:
        updates.beforeEvidenceId !== undefined ? updates.beforeEvidenceId : existing.beforeEvidenceId,
      afterEvidenceId:
        updates.afterEvidenceId !== undefined ? updates.afterEvidenceId : existing.afterEvidenceId,
      originalRequest: updates.originalRequest ?? existing.originalRequest,
      originalResponse: updates.originalResponse ?? existing.originalResponse,
      remediationPerformed: updates.remediationPerformed ?? existing.remediationPerformed,
      retestRequest: updates.retestRequest ?? existing.retestRequest,
      retestResponse: updates.retestResponse ?? existing.retestResponse,
      verificationDetails: updates.verificationDetails ?? existing.verificationDetails,
      finalOutcome: updates.finalOutcome ?? existing.finalOutcome,
    };

    if (
      existing.appliedStatus === 'Verified Fixed' &&
      (merged.retestResult !== 'Successfully Remediated' || !merged.afterEvidenceId)
    ) {
      throw new AppError(
        409,
        'LOCKED_VERIFIED_RETEST',
        'A retest that transitioned a finding to Verified Fixed cannot be downgraded or stripped of after-test evidence. Create a new retest and reopen the finding instead.'
      );
    }

    validateRetestEvidence(
      merged.beforeEvidenceId,
      merged.afterEvidenceId,
      merged.retestResult,
      merged.verificationDetails
    );

    db.exec('BEGIN TRANSACTION;');
    try {
      const ts = nowIso();
      db.prepare(`
        UPDATE retests
        SET retest_date = ?, tester_notes = ?, retest_result = ?,
            before_evidence_id = ?, after_evidence_id = ?,
            original_request = ?, original_response = ?, remediation_performed = ?,
            retest_request = ?, retest_response = ?, verification_details = ?,
            final_outcome = ?, updated_at = ?
        WHERE id = ? AND owner_id = ?
      `).run(
        merged.retestDate,
        merged.testerNotes,
        merged.retestResult,
        merged.beforeEvidenceId,
        merged.afterEvidenceId,
        merged.originalRequest,
        merged.originalResponse,
        merged.remediationPerformed,
        merged.retestRequest,
        merged.retestResponse,
        merged.verificationDetails,
        merged.finalOutcome,
        ts,
        id,
        LOCAL_OWNER_ID
      );
      if (merged.afterEvidenceId && merged.afterEvidenceId !== existing.afterEvidenceId) {
        db.prepare('UPDATE evidence SET retest_id = ?, updated_at = ? WHERE id = ? AND owner_id = ?').run(
          id,
          ts,
          merged.afterEvidenceId,
          LOCAL_OWNER_ID
        );
      }
      recordActivity('retest', id, 'updated', `Updated retest ${id} (${merged.retestResult}).`, ts);
      db.exec('COMMIT;');
      return getRetestById(id);
    } catch (err) {
      db.exec('ROLLBACK;');
      throw wrapDbError(err, 'Failed to update retest record');
    }
  }

  function getRetestDashboardStats() {
    try {
      const rows = db
        .prepare('SELECT retest_result, COUNT(*) AS count FROM retests WHERE owner_id = ? GROUP BY retest_result')
        .all(LOCAL_OWNER_ID);

      const distribution = Object.fromEntries(RETEST_RESULTS.map((r) => [r, 0]));
      let total = 0;
      for (const row of rows) {
        const cnt = Number(row.count);
        distribution[row.retest_result] = cnt;
        total += cnt;
      }

      const recentActivity = db
        .prepare(`
          SELECT * FROM activity_log
          WHERE owner_id = ? AND entity_type IN ('retest', 'evidence', 'finding')
          ORDER BY id DESC
          LIMIT 12
        `)
        .all(LOCAL_OWNER_ID)
        .map(toActivityDto);

      const recentRetests = listRetests({ sort: 'newest' }).slice(0, 6);

      return {
        totals: {
          totalRetests: total,
          successfullyRemediated: distribution['Successfully Remediated'],
          stillPresent: distribution['Vulnerability Still Present'],
          partiallyRemediated: distribution['Partially Remediated'],
          inconclusive: distribution.Inconclusive,
        },
        resultDistribution: distribution,
        recentRetests,
        recentActivity,
        generatedAt: nowIso(),
      };
    } catch (err) {
      throw wrapDbError(err, 'Failed to compute retest dashboard metrics');
    }
  }

  // --- Live Executive Dashboard Aggregation ---
  function getDashboardStats() {
    try {
      const assessmentRows = db
        .prepare(
          'SELECT status, COUNT(*) AS count FROM assessments WHERE owner_id = ? GROUP BY status'
        )
        .all(LOCAL_OWNER_ID);

      const assessmentByStatus = Object.fromEntries(ASSESSMENT_STATUSES.map((s) => [s, 0]));
      let totalAssessments = 0;
      for (const row of assessmentRows) {
        const cnt = Number(row.count);
        assessmentByStatus[row.status] = cnt;
        totalAssessments += cnt;
      }

      const severityRows = db
        .prepare(
          'SELECT severity, COUNT(*) AS count FROM findings WHERE owner_id = ? GROUP BY severity'
        )
        .all(LOCAL_OWNER_ID);

      const severityDistribution = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
      let totalFindings = 0;
      for (const row of severityRows) {
        const cnt = Number(row.count);
        severityDistribution[row.severity] = cnt;
        totalFindings += cnt;
      }

      const findingStatusRows = db
        .prepare('SELECT status, COUNT(*) AS count FROM findings WHERE owner_id = ? GROUP BY status')
        .all(LOCAL_OWNER_ID);

      const statusDistribution = Object.fromEntries(FINDING_STATUSES.map((s) => [s, 0]));
      for (const row of findingStatusRows) {
        statusDistribution[row.status] = Number(row.count);
      }

      const confirmationRows = db
        .prepare(
          'SELECT confirmation_state, COUNT(*) AS count FROM findings WHERE owner_id = ? GROUP BY confirmation_state'
        )
        .all(LOCAL_OWNER_ID);
      const confirmationDistribution = Object.fromEntries(CONFIRMATION_STATES.map((s) => [s, 0]));
      for (const row of confirmationRows) {
        confirmationDistribution[row.confirmation_state] = Number(row.count);
      }

      const recentFindings = db
        .prepare(`
          SELECT f.*, a.name AS assessment_name
          FROM findings f
          LEFT JOIN assessments a ON a.id = f.assessment_id
          WHERE f.owner_id = ?
          ORDER BY f.created_at DESC, f.id ASC
          LIMIT 6
        `)
        .all(LOCAL_OWNER_ID)
        .map(toFindingDto);

      const recentActivity = db
        .prepare(`
          SELECT * FROM activity_log
          WHERE owner_id = ?
          ORDER BY id DESC
          LIMIT 10
        `)
        .all(LOCAL_OWNER_ID)
        .map(toActivityDto);

      const evidenceCount = Number(
        db.prepare('SELECT COUNT(*) AS cnt FROM evidence WHERE owner_id = ?').get(LOCAL_OWNER_ID).cnt
      );
      const retestCount = Number(
        db.prepare('SELECT COUNT(*) AS cnt FROM retests WHERE owner_id = ?').get(LOCAL_OWNER_ID).cnt
      );
      const reportCount = Number(
        db.prepare('SELECT COUNT(*) AS cnt FROM generated_reports WHERE owner_id = ?').get(LOCAL_OWNER_ID).cnt
      );

      return {
        totals: {
          assessments: totalAssessments,
          activeAssessments: assessmentByStatus['In Progress'] + assessmentByStatus['Planned'],
          completedAssessments: assessmentByStatus['Completed'],
          findings: totalFindings,
          critical: severityDistribution.Critical,
          high: severityDistribution.High,
          medium: severityDistribution.Medium,
          low: severityDistribution.Low,
          informational: severityDistribution.Informational,
          open: statusDistribution.Open,
          inRemediation: statusDistribution['In Remediation'],
          retestPending: statusDistribution['Retest Pending'],
          verifiedFixed: statusDistribution['Verified Fixed'],
          evidenceCount,
          retestCount,
          reportCount,
        },
        assessmentStatusDistribution: assessmentByStatus,
        severityDistribution,
        statusDistribution,
        confirmationDistribution,
        recentFindings,
        recentActivity,
        generatedAt: nowIso(),
      };
    } catch (err) {
      throw wrapDbError(err, 'Failed to compute dashboard metrics');
    }
  }

  // --- Generated Reports CRUD (Phase 5) ---
  function listReports({ search = '', assessmentId = '', format = '', sort = 'newest' } = {}) {
    try {
      const clauses = ['r.owner_id = ?'];
      const params = [LOCAL_OWNER_ID];

      if (assessmentId) {
        clauses.push('(r.assessment_id = ? OR r.assessment_ref = ?)');
        params.push(assessmentId, assessmentId);
      }
      if (format && REPORT_FORMATS.includes(format)) {
        clauses.push('r.format = ?');
        params.push(format);
      }

      const trimmed = String(search || '').trim();
      if (trimmed) {
        const pattern = escapeLikePattern(trimmed);
        clauses.push(
          "(r.id LIKE ? ESCAPE '\\' OR r.title LIKE ? ESCAPE '\\' OR r.assessment_ref LIKE ? ESCAPE '\\' OR r.assessment_name_snapshot LIKE ? ESCAPE '\\' OR r.prepared_by LIKE ? ESCAPE '\\' OR r.version_label LIKE ? ESCAPE '\\')"
        );
        params.push(pattern, pattern, pattern, pattern, pattern, pattern);
      }

      let orderBy = 'r.created_at DESC, r.version_number DESC';
      if (sort === 'oldest') orderBy = 'r.created_at ASC, r.version_number ASC';
      else if (sort === 'version') orderBy = 'r.assessment_ref ASC, r.version_number DESC';
      else if (sort === 'title') orderBy = 'LOWER(r.title) ASC, r.created_at DESC';

      const rows = db
        .prepare(`
          SELECT r.*,
            CASE WHEN a.id IS NOT NULL THEN 1 ELSE 0 END AS assessment_exists
          FROM generated_reports r
          LEFT JOIN assessments a ON a.id = r.assessment_id
          WHERE ${clauses.join(' AND ')}
          ORDER BY ${orderBy}
        `)
        .all(...params);

      return rows.map(toReportDto);
    } catch (err) {
      throw wrapDbError(err, 'Failed to list generated reports');
    }
  }

  function getReportById(id) {
    try {
      const row = db
        .prepare(`
          SELECT r.*,
            CASE WHEN a.id IS NOT NULL THEN 1 ELSE 0 END AS assessment_exists
          FROM generated_reports r
          LEFT JOIN assessments a ON a.id = r.assessment_id
          WHERE r.id = ? AND r.owner_id = ?
        `)
        .get(id, LOCAL_OWNER_ID);
      return toReportDto(row);
    } catch (err) {
      throw wrapDbError(err, 'Failed to load generated report');
    }
  }

  function getNextReportVersion(assessmentRef) {
    try {
      const row = db
        .prepare(
          'SELECT COALESCE(MAX(version_number), 0) AS max_ver FROM generated_reports WHERE owner_id = ? AND assessment_ref = ?'
        )
        .get(LOCAL_OWNER_ID, assessmentRef);
      const nextNum = Number(row?.max_ver || 0) + 1;
      return {
        versionNumber: nextNum,
        versionLabel: `v${nextNum}.0`,
      };
    } catch (err) {
      throw wrapDbError(err, 'Failed to determine next report version');
    }
  }

  function createReportRecord(data) {
    db.exec('BEGIN TRANSACTION;');
    try {
      const id = generateId('RPT');
      const ts = nowIso();
      const versionNumber = Number(data.versionNumber);
      const versionLabel = data.versionLabel || `v${versionNumber}.0`;

      db.prepare(`
        INSERT INTO generated_reports (
          id, owner_id, assessment_id, assessment_ref, assessment_name_snapshot,
          title, version_number, version_label, format, classification_label,
          prepared_by, storage_filename, file_size, sha256_hash,
          finding_count, critical_count, high_count, medium_count, low_count, info_count,
          evidence_count, retest_count, include_evidence_images, include_retests,
          include_methodology, executive_note, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id,
        LOCAL_OWNER_ID,
        data.assessmentId,
        data.assessmentRef,
        data.assessmentName,
        data.title,
        versionNumber,
        versionLabel,
        data.format,
        data.classificationLabel,
        data.preparedBy || 'Not recorded',
        data.storageFilename,
        data.fileSize,
        data.sha256Hash,
        data.summary.findings,
        data.summary.critical,
        data.summary.high,
        data.summary.medium,
        data.summary.low,
        data.summary.informational,
        data.summary.evidence,
        data.summary.retests,
        data.includeEvidenceImages ? 1 : 0,
        data.includeRetests ? 1 : 0,
        data.includeMethodology ? 1 : 0,
        data.executiveNote || '',
        ts
      );

      recordActivity(
        'report',
        id,
        'generated',
        `Generated ${data.format.toUpperCase()} report "${data.title}" (${versionLabel}) for ${data.assessmentRef}.`,
        ts
      );
      db.exec('COMMIT;');
      return getReportById(id);
    } catch (err) {
      db.exec('ROLLBACK;');
      throw wrapDbError(err, 'Failed to save generated report metadata');
    }
  }

  function deleteReportRecord(id) {
    const existing = getReportById(id);
    if (!existing) {
      throw new AppError(404, 'REPORT_NOT_FOUND', 'Generated report not found');
    }
    db.exec('BEGIN TRANSACTION;');
    try {
      db.prepare('DELETE FROM generated_reports WHERE id = ? AND owner_id = ?').run(
        id,
        LOCAL_OWNER_ID
      );
      recordActivity(
        'report',
        id,
        'deleted',
        `Deleted generated ${existing.format.toUpperCase()} report "${existing.title}" (${existing.versionLabel}).`
      );
      db.exec('COMMIT;');
      return existing;
    } catch (err) {
      db.exec('ROLLBACK;');
      throw wrapDbError(err, 'Failed to delete generated report record');
    }
  }

  function getReportStats() {
    try {
      const totalsRow = db
        .prepare(`
          SELECT
            COUNT(*) AS total_reports,
            SUM(CASE WHEN format = 'pdf' THEN 1 ELSE 0 END) AS pdf_count,
            SUM(CASE WHEN format = 'html' THEN 1 ELSE 0 END) AS html_count,
            COUNT(DISTINCT assessment_ref) AS assessments_covered
          FROM generated_reports
          WHERE owner_id = ?
        `)
        .get(LOCAL_OWNER_ID);
      return {
        totalReports: Number(totalsRow?.total_reports || 0),
        pdfReports: Number(totalsRow?.pdf_count || 0),
        htmlReports: Number(totalsRow?.html_count || 0),
        assessmentsCovered: Number(totalsRow?.assessments_covered || 0),
      };
    } catch (err) {
      throw wrapDbError(err, 'Failed to compute report statistics');
    }
  }

  function checkHealth() {
    const result = db.prepare('SELECT 1 AS ok').get();
    if (result?.ok !== 1) throw new Error('SQLite readiness check failed');
    return true;
  }

  function close() {
    db.close();
  }

  return {
    dbPath,
    checkHealth,
    listAssessments,
    getAssessmentById,
    getAssessmentHistory,
    createAssessment,
    updateAssessment,
    deleteAssessment,
    listFindings,
    getFindingById,
    createFinding,
    updateFinding,
    deleteFinding,
    transitionFindingStatus,
    getFindingHistory,
    listEvidence,
    getEvidenceById,
    findEvidenceByHash,
    createEvidenceRecord,
    updateEvidenceRecord,
    deleteEvidenceRecord,
    listRetests,
    getRetestById,
    createRetest,
    updateRetest,
    getRetestDashboardStats,
    getDashboardStats,
    listReports,
    getReportById,
    getNextReportVersion,
    createReportRecord,
    deleteReportRecord,
    getReportStats,
    close,
  };
}
