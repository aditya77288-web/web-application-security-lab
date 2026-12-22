/**
 * Official FIRST CVSS v3.1 Base Score Calculator.
 * Specification: https://www.first.org/cvss/v3.1/specification-document
 */

const METRIC_DEFINITIONS = Object.freeze({
  AV: Object.freeze({ N: 0.85, A: 0.62, L: 0.55, P: 0.2 }),
  AC: Object.freeze({ L: 0.77, H: 0.44 }),
  PR: Object.freeze({
    U: Object.freeze({ N: 0.85, L: 0.62, H: 0.27 }),
    C: Object.freeze({ N: 0.85, L: 0.68, H: 0.5 }),
  }),
  UI: Object.freeze({ N: 0.85, R: 0.62 }),
  S: Object.freeze({ U: 'Unchanged', C: 'Changed' }),
  C: Object.freeze({ N: 0, L: 0.22, H: 0.56 }),
  I: Object.freeze({ N: 0, L: 0.22, H: 0.56 }),
  A: Object.freeze({ N: 0, L: 0.22, H: 0.56 }),
});

const REQUIRED_ORDER = Object.freeze(['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']);

const METRIC_LABELS = Object.freeze({
  AV: { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' },
  AC: { L: 'Low', H: 'High' },
  PR: { N: 'None', L: 'Low', H: 'High' },
  UI: { N: 'None', R: 'Required' },
  S: { U: 'Unchanged', C: 'Changed' },
  C: { N: 'None', L: 'Low', H: 'High' },
  I: { N: 'None', L: 'Low', H: 'High' },
  A: { N: 'None', L: 'Low', H: 'High' },
});

/**
 * Exact CVSS v3.1 Roundup specification using integer scaling to prevent
 * IEEE 754 floating-point boundary inaccuracies.
 */
function roundUp(input) {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function severityFromScore(score) {
  if (score === 0) return 'Informational';
  if (score >= 9.0) return 'Critical';
  if (score >= 7.0) return 'High';
  if (score >= 4.0) return 'Medium';
  return 'Low';
}

export function parseCvssVector(vector) {
  if (typeof vector !== 'string') {
    return { valid: false, error: 'CVSS vector must be a string' };
  }
  const trimmed = vector.trim();
  if (!trimmed.startsWith('CVSS:3.1/')) {
    return { valid: false, error: 'Vector must start with CVSS:3.1/' };
  }

  const parts = trimmed.slice('CVSS:3.1/'.length).split('/');
  if (parts.length !== REQUIRED_ORDER.length) {
    return {
      valid: false,
      error: 'Vector must include all 8 base metrics (AV, AC, PR, UI, S, C, I, A)',
    };
  }

  const metrics = Object.create(null);
  for (const part of parts) {
    const segments = part.split(':');
    if (segments.length !== 2) {
      return { valid: false, error: `Invalid metric segment: ${part}` };
    }
    const [key, val] = segments;
    if (!key || !val || key in metrics) {
      return { valid: false, error: `Invalid or duplicate metric segment: ${part}` };
    }
    metrics[key] = val;
  }

  for (const key of REQUIRED_ORDER) {
    if (!(key in metrics)) {
      return { valid: false, error: `Missing required CVSS 3.1 metric: ${key}` };
    }
  }

  return { valid: true, metrics };
}

export function validateMetrics(rawMetrics) {
  if (!rawMetrics || typeof rawMetrics !== 'object' || Array.isArray(rawMetrics)) {
    return { valid: false, error: 'Metrics object is required' };
  }

  const metrics = {};
  for (const key of REQUIRED_ORDER) {
    const val = rawMetrics[key];
    if (typeof val !== 'string') {
      return { valid: false, error: `Missing or invalid metric value for ${key}` };
    }
    const allowed =
      key === 'PR' ? Object.keys(METRIC_DEFINITIONS.PR.U) : Object.keys(METRIC_DEFINITIONS[key]);
    if (!allowed.includes(val)) {
      return {
        valid: false,
        error: `Invalid value "${val}" for ${key}. Allowed: ${allowed.join(', ')}`,
      };
    }
    metrics[key] = val;
  }

  return { valid: true, metrics };
}

export function calculateCvss31(input) {
  let rawMetrics = input;
  if (typeof input === 'string') {
    const parsed = parseCvssVector(input);
    if (!parsed.valid) {
      throw new Error(parsed.error);
    }
    rawMetrics = parsed.metrics;
  }

  const checked = validateMetrics(rawMetrics);
  if (!checked.valid) {
    throw new Error(checked.error);
  }

  const m = checked.metrics;
  const av = METRIC_DEFINITIONS.AV[m.AV];
  const ac = METRIC_DEFINITIONS.AC[m.AC];
  const pr = METRIC_DEFINITIONS.PR[m.S][m.PR];
  const ui = METRIC_DEFINITIONS.UI[m.UI];
  const c = METRIC_DEFINITIONS.C[m.C];
  const i = METRIC_DEFINITIONS.I[m.I];
  const a = METRIC_DEFINITIONS.A[m.A];

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);

  let impact;
  if (m.S === 'U') {
    impact = 6.42 * iss;
  } else {
    impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  }

  const exploitability = 8.22 * av * ac * pr * ui;

  let baseScore;
  if (impact <= 0) {
    baseScore = 0;
  } else if (m.S === 'U') {
    baseScore = roundUp(Math.min(impact + exploitability, 10));
  } else {
    baseScore = roundUp(Math.min(1.08 * (impact + exploitability), 10));
  }

  const vector = `CVSS:3.1/${REQUIRED_ORDER.map((k) => `${k}:${m[k]}`).join('/')}`;
  const severity = severityFromScore(baseScore);

  return {
    version: '3.1',
    vector,
    baseScore: Number(baseScore.toFixed(1)),
    severity,
    metrics: m,
    metricLabels: Object.fromEntries(REQUIRED_ORDER.map((k) => [k, METRIC_LABELS[k][m[k]]])),
    breakdown: {
      attackVectorWeight: av,
      attackComplexityWeight: ac,
      privilegesRequiredWeight: pr,
      userInteractionWeight: ui,
      impactSubScoreBase: Number(iss.toFixed(4)),
      impactSubScore: Number(Math.max(0, impact).toFixed(4)),
      exploitabilitySubScore: Number(exploitability.toFixed(4)),
      scopeMultiplier: m.S === 'C' ? 1.08 : 1.0,
      note:
        impact <= 0
          ? 'No Confidentiality, Integrity, or Availability impact selected; base score is 0.0.'
          : 'Calculated using the official FIRST CVSS v3.1 base equation and Roundup rule.',
    },
  };
}
