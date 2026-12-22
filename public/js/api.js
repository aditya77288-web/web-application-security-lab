export async function requestJson(url, options = {}) {
  const controller = new AbortController();
  const timeoutMs = options.timeoutMs ?? 15000;
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
        ...(options.headers || {}),
      },
    });

    let payload = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }

    if (!response.ok) {
      const message =
        (payload && typeof payload.error === 'string' && payload.error) ||
        `Request failed with HTTP ${response.status}`;
      const error = new Error(message);
      error.status = response.status;
      error.code = payload?.code || 'HTTP_ERROR';
      error.existingEvidenceId = payload?.existingEvidenceId || null;
      throw error;
    }

    return payload;
  } catch (err) {
    if (err.name === 'AbortError') {
      throw new Error('Request timed out. Please retry.');
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function buildQuery(params = {}) {
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && String(value).trim() !== '') {
      qs.set(key, String(value).trim());
    }
  }
  const encoded = qs.toString();
  return encoded ? `?${encoded}` : '';
}

function jsonBody(method, payload) {
  return {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  };
}

export function postSqlDemo(username) {
  return requestJson('/api/sql-demo', jsonBody('POST', { username }));
}

// Phase 2 — Dashboard & Reference
export function fetchDashboard() {
  return requestJson('/api/v1/dashboard');
}

export function fetchReference() {
  return requestJson('/api/v1/reference');
}

// Phase 2 — Assessments CRUD & History
export function fetchAssessments(params) {
  return requestJson(`/api/v1/assessments${buildQuery(params)}`);
}

export function fetchAssessment(id) {
  return requestJson(`/api/v1/assessments/${encodeURIComponent(id)}`);
}

export function fetchAssessmentHistory(id) {
  return requestJson(`/api/v1/assessments/${encodeURIComponent(id)}/history`);
}

export function createAssessment(payload) {
  return requestJson('/api/v1/assessments', jsonBody('POST', payload));
}

export function updateAssessment(id, payload) {
  return requestJson(`/api/v1/assessments/${encodeURIComponent(id)}`, jsonBody('PUT', payload));
}

export function deleteAssessment(id, { cascade = false } = {}) {
  const suffix = cascade ? '?cascade=true' : '';
  return requestJson(`/api/v1/assessments/${encodeURIComponent(id)}${suffix}`, {
    method: 'DELETE',
  });
}

// Phase 2 & 3 — Findings CRUD & Lifecycle
export function fetchFindings(params) {
  return requestJson(`/api/v1/findings${buildQuery(params)}`);
}

export function fetchFinding(id) {
  return requestJson(`/api/v1/findings/${encodeURIComponent(id)}`);
}

export function fetchFindingHistory(id) {
  return requestJson(`/api/v1/findings/${encodeURIComponent(id)}/history`);
}

export function transitionFindingStatus(id, payload) {
  return requestJson(`/api/v1/findings/${encodeURIComponent(id)}/transition`, jsonBody('POST', payload));
}

export function createFinding(payload) {
  return requestJson('/api/v1/findings', jsonBody('POST', payload));
}

export function updateFinding(id, payload) {
  return requestJson(`/api/v1/findings/${encodeURIComponent(id)}`, jsonBody('PUT', payload));
}

export function deleteFinding(id) {
  return requestJson(`/api/v1/findings/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

// Phase 2 — CVSS 3.1 Base Score Calculator
export function calculateCvss(input) {
  const body = typeof input === 'string' ? { vector: input } : { metrics: input };
  return requestJson('/api/v1/cvss/calculate', jsonBody('POST', body));
}

// Phase 3 — Evidence Vault
export function fetchVaultEvidence(params) {
  return requestJson(`/api/v1/evidence${buildQuery(params)}`);
}

export function fetchEvidenceDetail(id) {
  return requestJson(`/api/v1/evidence/${encodeURIComponent(id)}`);
}

export function uploadEvidence(formData) {
  return requestJson('/api/v1/evidence/upload', {
    method: 'POST',
    body: formData,
    timeoutMs: 30000,
  });
}

export function updateEvidenceMetadata(id, payload) {
  return requestJson(`/api/v1/evidence/${encodeURIComponent(id)}`, jsonBody('PUT', payload));
}

export function deleteEvidenceRecord(id) {
  return requestJson(`/api/v1/evidence/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function verifyEvidenceIntegrity(id) {
  return requestJson(`/api/v1/evidence/${encodeURIComponent(id)}/verify`);
}

export async function fetchEvidenceTextPreview(url, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      headers: { Accept: 'text/plain, application/json' },
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`Preview failed (HTTP ${res.status})`);
    return await res.text();
  } catch (err) {
    if (err.name === 'AbortError') {
      throw new Error('Preview timed out. Please retry.');
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

// Phase 3 — Retesting Center
export function fetchRetestDashboard() {
  return requestJson('/api/v1/retests/dashboard');
}

export function fetchRetests(params) {
  return requestJson(`/api/v1/retests${buildQuery(params)}`);
}

export function fetchRetestDetail(id) {
  return requestJson(`/api/v1/retests/${encodeURIComponent(id)}`);
}

export function createRetest(payload) {
  return requestJson('/api/v1/retests', jsonBody('POST', payload));
}

export function updateRetest(id, payload) {
  return requestJson(`/api/v1/retests/${encodeURIComponent(id)}`, jsonBody('PUT', payload));
}

export function transitionRetestStatus(id, payload) {
  return requestJson(`/api/v1/retests/${encodeURIComponent(id)}/transition`, jsonBody('POST', payload));
}

// Phase 5 — Professional Security Assessment Reports
export function fetchReports(params) {
  return requestJson(`/api/v1/reports${buildQuery(params)}`);
}

export function fetchReportDetail(id) {
  return requestJson(`/api/v1/reports/${encodeURIComponent(id)}`);
}

export function generateReport(payload) {
  return requestJson('/api/v1/reports/generate', {
    ...jsonBody('POST', payload),
    timeoutMs: 30000,
  });
}

export function verifyReportIntegrity(id) {
  return requestJson(`/api/v1/reports/${encodeURIComponent(id)}/verify`);
}

export function deleteReportRecord(id) {
  return requestJson(`/api/v1/reports/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export async function fetchReportPreviewHtml(urlOrPayload, timeoutMs = 25000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const isLive = typeof urlOrPayload === 'object' && urlOrPayload !== null;
    const url = isLive ? '/api/v1/reports/preview' : urlOrPayload;
    const opts = isLive
      ? {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'text/html' },
          body: JSON.stringify(urlOrPayload),
          signal: controller.signal,
        }
      : {
          headers: { Accept: 'text/html' },
          signal: controller.signal,
        };
    const res = await fetch(url, opts);
    if (!res.ok) {
      let message = `Preview failed (HTTP ${res.status})`;
      try {
        const errPayload = await res.json();
        if (errPayload?.error) message = errPayload.error;
      } catch {
        // Non-JSON error body
      }
      throw new Error(message);
    }
    return await res.text();
  } catch (err) {
    if (err.name === 'AbortError') {
      throw new Error('Report preview timed out. Please retry.');
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}
