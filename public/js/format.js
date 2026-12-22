export function severityClass(severity) {
  const key = String(severity || '').toLowerCase();
  if (key === 'critical') return 'sev-critical';
  if (key === 'high') return 'sev-high';
  if (key === 'medium') return 'sev-medium';
  if (key === 'low') return 'sev-low';
  return 'sev-info';
}

export function severityFillClass(severity) {
  const key = String(severity || '').toLowerCase();
  if (key === 'critical') return 'fill-critical';
  if (key === 'high') return 'fill-high';
  if (key === 'medium') return 'fill-medium';
  if (key === 'low') return 'fill-low';
  return 'fill-info';
}

export function assessmentStatusClass(status) {
  if (status === 'Completed') return 'state-ok';
  if (status === 'In Progress') return 'state-warn';
  if (status === 'Planned') return 'state-info';
  return '';
}

export function findingStatusClass(status) {
  if (status === 'Verified Fixed') return 'state-ok';
  if (status === 'In Remediation' || status === 'Retest Pending') return 'state-info';
  if (status === 'Open') return 'state-warn';
  return '';
}

export function confirmationStateClass(state) {
  if (state === 'Confirmed') return 'state-err';
  if (state === 'Provisional' || state === 'Suspected') return 'state-warn';
  return 'state-info';
}

export function formatShortDate(isoValue) {
  if (!isoValue) return '—';
  const parsed = new Date(isoValue);
  if (Number.isNaN(parsed.getTime())) return String(isoValue).slice(0, 10);
  return parsed.toISOString().slice(0, 10);
}

export function formatTimestamp(isoValue) {
  if (!isoValue) return '—';
  const parsed = new Date(isoValue);
  if (Number.isNaN(parsed.getTime())) return String(isoValue);
  return parsed.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

export function lookupOwaspLabel(reference, code) {
  if (!code || code === 'UNCLASSIFIED') return 'Unclassified';
  const match = reference?.owaspTop10?.find((entry) => entry.code === code);
  return match ? match.label : code;
}

export function lookupCweLabel(reference, id) {
  if (!id || id === 'UNCLASSIFIED') return 'Unclassified';
  const match = reference?.cweReferences?.find((entry) => entry.id === id);
  return match ? match.label : id;
}
