import { MAX_SQL_DEMO_INPUT_LENGTH } from '../config/paths.js';
import {
  ASSESSMENT_STATUSES,
  CONFIDENCE_LEVELS,
  CONFIRMATION_STATES,
  CWE_REFERENCES,
  EVIDENCE_CATEGORIES,
  FINDING_STATUSES,
  OWASP_TOP_10,
  REPORT_CLASSIFICATIONS,
  REPORT_FORMATS,
  RETEST_RESULTS,
  SEVERITIES,
  VULNERABILITY_CATEGORIES,
} from '../data/classifications.js';
import { calculateCvss31 } from '../services/cvss.js';

const VALID_OWASP_CODES = new Set(OWASP_TOP_10.map((o) => o.code));
const VALID_CWE_IDS = new Set(CWE_REFERENCES.map((c) => c.id));
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export class AppError extends Error {
  constructor(statusCode, code, message) {
    super(message);
    this.name = 'AppError';
    this.statusCode = statusCode;
    this.code = code;
    this.expose = true;
  }
}

export function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function validateSqlDemoBody(req, _res, next) {
  if (!isPlainObject(req.body)) {
    return next(new AppError(400, 'INVALID_BODY', 'Request body must be a JSON object'));
  }

  const { username } = req.body;
  if (typeof username !== 'string') {
    return next(new AppError(400, 'INVALID_USERNAME_TYPE', 'username must be a string'));
  }

  if (username.length > MAX_SQL_DEMO_INPUT_LENGTH) {
    return next(
      new AppError(
        400,
        'USERNAME_TOO_LONG',
        `username must be ${MAX_SQL_DEMO_INPUT_LENGTH} characters or fewer`
      )
    );
  }

  req.validatedUsername = username;
  return next();
}

function readBoundedString(obj, key, { required = false, maxLen = 2000, label = key } = {}) {
  const value = obj[key];
  if (value === undefined) {
    if (required) {
      throw new AppError(400, 'MISSING_FIELD', `${label} is required`);
    }
    return undefined;
  }
  if (typeof value !== 'string') {
    throw new AppError(400, 'INVALID_FIELD_TYPE', `${label} must be a string`);
  }
  const trimmed = value.trim();
  if (required && !trimmed) {
    throw new AppError(400, 'EMPTY_FIELD', `${label} cannot be empty`);
  }
  if (trimmed.length > maxLen) {
    throw new AppError(400, 'FIELD_TOO_LONG', `${label} must be ${maxLen} characters or fewer`);
  }
  return trimmed;
}

function validateSafeHttpUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new AppError(400, 'INVALID_URL', 'targetUrl must be a valid URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new AppError(400, 'UNSUPPORTED_URL_SCHEME', 'targetUrl must use http:// or https://');
  }
  if (parsed.username || parsed.password) {
    throw new AppError(
      400,
      'URL_CREDENTIALS_DISALLOWED',
      'targetUrl must not embed usernames or passwords'
    );
  }
  return parsed.toString();
}

function validateOptionalDate(obj, key, label) {
  const val = obj[key];
  if (val === undefined) return undefined;
  if (val === null || val === '') return null;
  if (typeof val !== 'string' || !ISO_DATE_RE.test(val.trim())) {
    throw new AppError(400, 'INVALID_DATE', `${label} must use YYYY-MM-DD format`);
  }
  const dateStr = val.trim();
  const parsed = new Date(`${dateStr}T00:00:00.000Z`);
  if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== dateStr) {
    throw new AppError(400, 'INVALID_DATE', `${label} is not a valid calendar date`);
  }
  return dateStr;
}

function validateEnum(value, allowed, label, required = false) {
  if (value === undefined) {
    if (required) throw new AppError(400, 'MISSING_FIELD', `${label} is required`);
    return undefined;
  }
  if (typeof value !== 'string' || !allowed.includes(value)) {
    throw new AppError(400, 'INVALID_ENUM', `Invalid ${label}. Allowed: ${allowed.join(', ')}`);
  }
  return value;
}

export function validateAssessmentPayload(body, { partial = false } = {}) {
  if (!isPlainObject(body)) {
    throw new AppError(400, 'INVALID_BODY', 'Request body must be a JSON object');
  }

  const out = {};

  const name = readBoundedString(body, 'name', {
    required: !partial,
    maxLen: 140,
    label: 'Assessment name',
  });
  if (name !== undefined) out.name = name;

  const targetName = readBoundedString(body, 'targetName', {
    required: !partial,
    maxLen: 140,
    label: 'Target name',
  });
  if (targetName !== undefined) out.targetName = targetName;

  const rawUrl = readBoundedString(body, 'targetUrl', {
    required: !partial,
    maxLen: 500,
    label: 'Target URL',
  });
  if (rawUrl !== undefined) out.targetUrl = validateSafeHttpUrl(rawUrl);

  for (const [key, maxLen, label] of [
    ['description', 4000, 'Description'],
    ['scope', 3000, 'Testing scope'],
    ['outOfScope', 3000, 'Out-of-scope assets'],
    ['testerNotes', 3000, 'Tester notes'],
    ['limitations', 3000, 'Limitations'],
  ]) {
    const val = readBoundedString(body, key, { required: false, maxLen, label });
    if (val !== undefined) out[key] = val;
    else if (!partial) out[key] = '';
  }

  if (body.authorizationConfirmed !== undefined) {
    if (typeof body.authorizationConfirmed !== 'boolean') {
      throw new AppError(
        400,
        'INVALID_FIELD_TYPE',
        'authorizationConfirmed must be a boolean'
      );
    }
    out.authorizationConfirmed = body.authorizationConfirmed;
  }

  const status = validateEnum(body.status, ASSESSMENT_STATUSES, 'assessment status', false);
  if (status !== undefined) out.status = status;
  else if (!partial) out.status = 'Draft';

  if (!partial && out.authorizationConfirmed !== true) {
    throw new AppError(
      400,
      'AUTHORIZATION_REQUIRED',
      'Explicit authorization confirmation is required before registering an assessment target.'
    );
  }

  if (
    partial &&
    out.authorizationConfirmed === false &&
    ['Planned', 'In Progress'].includes(out.status)
  ) {
    throw new AppError(
      400,
      'AUTHORIZATION_REQUIRED',
      'Active or planned assessments require explicit authorization confirmation.'
    );
  }

  const startDate = validateOptionalDate(body, 'startDate', 'Start date');
  if (startDate !== undefined) out.startDate = startDate;
  else if (!partial) out.startDate = null;

  const completionDate = validateOptionalDate(body, 'completionDate', 'Completion date');
  if (completionDate !== undefined) out.completionDate = completionDate;
  else if (!partial) out.completionDate = null;

  if (out.startDate && out.completionDate && out.completionDate < out.startDate) {
    throw new AppError(
      400,
      'INVALID_DATE_RANGE',
      'Completion date cannot be earlier than start date'
    );
  }

  return out;
}

export function validateFindingPayload(body, { partial = false } = {}) {
  if (!isPlainObject(body)) {
    throw new AppError(400, 'INVALID_BODY', 'Request body must be a JSON object');
  }

  const out = {};

  const assessmentId = readBoundedString(body, 'assessmentId', {
    required: !partial,
    maxLen: 64,
    label: 'Assessment ID',
  });
  if (assessmentId !== undefined) out.assessmentId = assessmentId;

  const title = readBoundedString(body, 'title', {
    required: !partial,
    maxLen: 180,
    label: 'Vulnerability title',
  });
  if (title !== undefined) out.title = title;

  const category = validateEnum(
    body.category,
    VULNERABILITY_CATEGORIES,
    'vulnerability category',
    !partial
  );
  if (category !== undefined) out.category = category;

  if (body.owaspClassification !== undefined) {
    if (typeof body.owaspClassification !== 'string' || !VALID_OWASP_CODES.has(body.owaspClassification)) {
      throw new AppError(400, 'INVALID_OWASP', 'Invalid OWASP Top 10 classification code');
    }
    out.owaspClassification = body.owaspClassification;
  } else if (!partial) {
    out.owaspClassification = 'UNCLASSIFIED';
  }

  if (body.cweReference !== undefined) {
    if (typeof body.cweReference !== 'string' || !VALID_CWE_IDS.has(body.cweReference)) {
      throw new AppError(400, 'INVALID_CWE', 'Invalid CWE reference identifier');
    }
    out.cweReference = body.cweReference;
  } else if (!partial) {
    out.cweReference = 'UNCLASSIFIED';
  }

  for (const [key, maxLen, label] of [
    ['description', 5000, 'Description'],
    ['affectedEndpoint', 300, 'Affected endpoint'],
    ['evidenceReference', 1000, 'Evidence reference'],
    ['reproductionSteps', 5000, 'Reproduction steps'],
    ['technicalImpact', 3000, 'Technical impact'],
    ['remediation', 4000, 'Remediation recommendation'],
    ['verificationNotes', 3000, 'Verification notes'],
  ]) {
    const val = readBoundedString(body, key, { required: false, maxLen, label });
    if (val !== undefined) out[key] = val;
    else if (!partial) out[key] = '';
  }

  const discoveryDate = validateOptionalDate(body, 'discoveryDate', 'Discovery date');
  if (discoveryDate !== undefined) out.discoveryDate = discoveryDate;
  else if (!partial) out.discoveryDate = new Date().toISOString().slice(0, 10);

  const status = validateEnum(body.status, FINDING_STATUSES, 'finding status', false);
  if (status !== undefined) out.status = status;
  else if (!partial) out.status = 'Open';

  const confidence = validateEnum(body.confidence, CONFIDENCE_LEVELS, 'confidence level', false);
  if (confidence !== undefined) out.confidence = confidence;
  else if (!partial) out.confidence = 'Provisional';

  const confirmationState = validateEnum(
    body.confirmationState,
    CONFIRMATION_STATES,
    'confirmation state',
    false
  );
  if (confirmationState !== undefined) out.confirmationState = confirmationState;
  else if (!partial) out.confirmationState = 'Provisional';

  // Server-authoritative CVSS 3.1 handling: if a vector is provided, recompute score & severity
  if (body.cvssVector !== undefined) {
    if (body.cvssVector === null || body.cvssVector === '') {
      out.cvssVersion = null;
      out.cvssVector = null;
      out.cvssScore = null;
    } else {
      let calc;
      try {
        calc = calculateCvss31(body.cvssVector);
      } catch (err) {
        throw new AppError(400, 'INVALID_CVSS_VECTOR', err.message);
      }
      out.cvssVersion = calc.version;
      out.cvssVector = calc.vector;
      out.cvssScore = calc.baseScore;
      // The CVSS vector is authoritative: never allow a client-supplied
      // severity to contradict the server-calculated base score.
      out.severity = calc.severity;
    }
  } else if (!partial) {
    out.cvssVersion = null;
    out.cvssVector = null;
    out.cvssScore = null;
  }

  const severity = validateEnum(body.severity, SEVERITIES, 'severity', false);
  // A supplied CVSS vector is authoritative over a contradictory manual severity.
  // Without a vector (or when clearing one), retain the explicitly selected severity.
  if (
    severity !== undefined &&
    (body.cvssVector === undefined || body.cvssVector === null || body.cvssVector === '')
  ) {
    out.severity = severity;
  } else if (!partial && out.severity === undefined) {
    out.severity = 'Medium';
  }

  return out;
}

function readOptionalId(obj, key, label) {
  const val = obj[key];
  if (val === undefined) return undefined;
  if (val === null || val === '') return null;
  if (typeof val !== 'string') {
    throw new AppError(400, 'INVALID_FIELD_TYPE', `${label} must be a string or null`);
  }
  const trimmed = val.trim();
  if (!trimmed) return null;
  if (trimmed.length > 64) {
    throw new AppError(400, 'FIELD_TOO_LONG', `${label} must be 64 characters or fewer`);
  }
  return trimmed;
}

export function validateEvidenceMetadataPayload(body, { partial = false } = {}) {
  if (!isPlainObject(body)) {
    throw new AppError(400, 'INVALID_BODY', 'Request body must be a JSON object');
  }

  const out = {};

  const title = readBoundedString(body, 'title', {
    required: false,
    maxLen: 180,
    label: 'Evidence title',
  });
  if (title !== undefined) out.title = title;

  const description = readBoundedString(body, 'description', {
    required: false,
    maxLen: 3000,
    label: 'Description',
  });
  if (description !== undefined) out.description = description;
  else if (!partial) out.description = '';

  const caption = readBoundedString(body, 'caption', {
    required: false,
    maxLen: 500,
    label: 'Caption',
  });
  if (caption !== undefined) out.caption = caption;
  else if (!partial) out.caption = '';

  const category = validateEnum(body.category, EVIDENCE_CATEGORIES, 'evidence category', false);
  if (category !== undefined) out.category = category;
  else if (!partial) out.category = 'Screenshot';

  const assessmentId = readOptionalId(body, 'assessmentId', 'Assessment ID');
  if (assessmentId !== undefined) out.assessmentId = assessmentId;
  else if (!partial) out.assessmentId = null;

  const findingId = readOptionalId(body, 'findingId', 'Finding ID');
  if (findingId !== undefined) out.findingId = findingId;
  else if (!partial) out.findingId = null;

  const retestId = readOptionalId(body, 'retestId', 'Retest ID');
  if (retestId !== undefined) out.retestId = retestId;
  else if (!partial) out.retestId = null;

  return out;
}

export function validateRetestPayload(body, { partial = false } = {}) {
  if (!isPlainObject(body)) {
    throw new AppError(400, 'INVALID_BODY', 'Request body must be a JSON object');
  }

  const out = {};

  const findingId = readBoundedString(body, 'findingId', {
    required: !partial,
    maxLen: 64,
    label: 'Finding ID',
  });
  if (findingId !== undefined) out.findingId = findingId;

  const retestDate = validateOptionalDate(body, 'retestDate', 'Retest date');
  if (retestDate !== undefined) out.retestDate = retestDate;
  else if (!partial) out.retestDate = new Date().toISOString().slice(0, 10);

  const retestResult = validateEnum(body.retestResult, RETEST_RESULTS, 'retest result', !partial);
  if (retestResult !== undefined) out.retestResult = retestResult;

  for (const [key, maxLen, label] of [
    ['testerNotes', 3000, 'Tester notes'],
    ['originalRequest', 8000, 'Original request'],
    ['originalResponse', 8000, 'Original response'],
    ['remediationPerformed', 4000, 'Remediation performed'],
    ['retestRequest', 8000, 'Retest request'],
    ['retestResponse', 8000, 'Retest response'],
    ['verificationDetails', 4000, 'Verification details'],
    ['finalOutcome', 1000, 'Final outcome'],
  ]) {
    const val = readBoundedString(body, key, { required: false, maxLen, label });
    if (val !== undefined) out[key] = val;
    else if (!partial) out[key] = '';
  }

  const beforeEvidenceId = readOptionalId(body, 'beforeEvidenceId', 'Before-test evidence ID');
  if (beforeEvidenceId !== undefined) out.beforeEvidenceId = beforeEvidenceId;
  else if (!partial) out.beforeEvidenceId = null;

  const afterEvidenceId = readOptionalId(body, 'afterEvidenceId', 'After-test evidence ID');
  if (afterEvidenceId !== undefined) out.afterEvidenceId = afterEvidenceId;
  else if (!partial) out.afterEvidenceId = null;

  if (body.targetStatus !== undefined && body.targetStatus !== null && body.targetStatus !== '') {
    out.targetStatus = validateEnum(body.targetStatus, FINDING_STATUSES, 'target status', false);
  }

  return out;
}

export function validateStatusTransitionPayload(body) {
  if (!isPlainObject(body)) {
    throw new AppError(400, 'INVALID_BODY', 'Request body must be a JSON object');
  }
  const newStatus = validateEnum(body.status, FINDING_STATUSES, 'finding status', true);
  const verificationNotes =
    readBoundedString(body, 'verificationNotes', {
      required: false,
      maxLen: 3000,
      label: 'Verification notes',
    }) || '';
  const retestId = readOptionalId(body, 'retestId', 'Retest ID') ?? null;

  return { newStatus, verificationNotes, retestId };
}

function readOptionalBoolean(obj, key, defaultValue) {
  const val = obj[key];
  if (val === undefined) return defaultValue;
  if (typeof val !== 'boolean') {
    throw new AppError(400, 'INVALID_FIELD_TYPE', `${key} must be a boolean`);
  }
  return val;
}

export function validateReportPayload(body, { requireFormat = true } = {}) {
  if (!isPlainObject(body)) {
    throw new AppError(400, 'INVALID_BODY', 'Request body must be a JSON object');
  }

  const assessmentId = readBoundedString(body, 'assessmentId', {
    required: true,
    maxLen: 64,
    label: 'Assessment ID',
  });

  let normalizedFormat = requireFormat ? undefined : 'html';
  if (body.format !== undefined) {
    if (typeof body.format !== 'string') {
      throw new AppError(400, 'INVALID_FIELD_TYPE', 'Report format must be a string');
    }
    normalizedFormat = body.format.trim().toLowerCase();
  }
  const format = validateEnum(
    normalizedFormat,
    REPORT_FORMATS,
    'report format',
    requireFormat
  );

  const title = readBoundedString(body, 'title', {
    required: false,
    maxLen: 160,
    label: 'Report title',
  });

  const classificationLabel =
    validateEnum(
      body.classificationLabel,
      REPORT_CLASSIFICATIONS,
      'classification label',
      false
    ) || REPORT_CLASSIFICATIONS[0];

  const preparedBy = readBoundedString(body, 'preparedBy', {
    required: false,
    maxLen: 120,
    label: 'Prepared by',
  });

  const executiveNote = readBoundedString(body, 'executiveNote', {
    required: false,
    maxLen: 2000,
    label: 'Executive note',
  });

  return {
    assessmentId,
    format: format || 'html',
    title: title || '',
    classificationLabel,
    preparedBy: preparedBy || '',
    executiveNote: executiveNote || '',
    includeEvidenceImages: readOptionalBoolean(body, 'includeEvidenceImages', true),
    includeRetests: readOptionalBoolean(body, 'includeRetests', true),
    includeMethodology: readOptionalBoolean(body, 'includeMethodology', true),
  };
}
