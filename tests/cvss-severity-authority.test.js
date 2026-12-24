import test from 'node:test';
import assert from 'node:assert/strict';
import { validateFindingPayload } from '../src/middleware/validate.js';

test('CVSS vector overrides a contradictory client-supplied severity', () => {
  const result = validateFindingPayload(
    {
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      severity: 'Low',
    },
    { partial: true }
  );

  assert.equal(result.cvssScore, 9.8);
  assert.equal(result.severity, 'Critical');
});

test('severity remains independently editable when no CVSS vector is supplied', () => {
  const result = validateFindingPayload(
    { severity: 'Low' },
    { partial: true }
  );

  assert.equal(result.severity, 'Low');
  assert.equal(result.cvssScore, undefined);
});
