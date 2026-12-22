import fs from 'node:fs/promises';
import path from 'node:path';
import {
  ORIGINAL_SQL_DEMO_FILENAME,
  ORIGINAL_SQL_DEMO_PATH,
  SCRIPTS_DIR,
} from '../config/paths.js';
import { DEMO_USERS } from '../data/seed.js';

const RESOLVED_SCRIPTS_BASE = path.resolve(SCRIPTS_DIR) + path.sep;

/**
 * Isolated simulation of scripts/secure_sql_demo.py unsafe string concatenation.
 * Never executes SQL or shell commands.
 */
export function simulateUnsafeSearch(rawUsername) {
  const query = `SELECT username FROM users WHERE username = '${rawUsername}'`;
  const normalized = rawUsername.trim();

  // Matches classic tautology predicates such as: ' OR '1'='1' -- or ' OR 1=1--
  const tautologyPattern =
    /'\s+or\s+(?:'([^']*)'\s*=\s*'\1'|(\d+)\s*=\s*\2)(?:\s*--|\s*$)/i;
  if (tautologyPattern.test(normalized)) {
    return {
      query,
      mode: 'concatenated',
      rows: DEMO_USERS.map((u) => u.username),
      error: null,
      note: 'Simulated logic manipulation: the injected predicate evaluated to true for every row, returning all demo users. (Note: Juice Shop returned an SQLite "incomplete input" error for a similar payload inside its LIKE query — see Evidence-01.)',
    };
  }

  const quoteCount = (rawUsername.match(/'/g) || []).length;
  if (quoteCount % 2 === 1) {
    return {
      query,
      mode: 'concatenated',
      rows: null,
      error: 'Database error: unrecognized token / incomplete input near unclosed single quote',
      note: 'Unescaped single quote broke out of the string literal and triggered a simulated SQL syntax error.',
    };
  }

  const matches = DEMO_USERS.filter((u) => u.username === rawUsername).map((u) => u.username);
  return {
    query,
    mode: 'concatenated',
    rows: matches,
    error: null,
    note:
      matches.length > 0
        ? 'Matched an exact username in the isolated demo table.'
        : 'No matching username found in the isolated demo table.',
  };
}

/**
 * Isolated simulation of scripts/secure_sql_demo.py parameterized query binding.
 */
export function simulateSafeSearch(rawUsername) {
  const query = 'SELECT username FROM users WHERE username = ?';
  const matches = DEMO_USERS.filter((u) => u.username === rawUsername).map((u) => u.username);

  return {
    query,
    parameter: rawUsername,
    mode: 'parameterized',
    rows: matches,
    error: null,
    note:
      matches.length > 0
        ? 'Parameter bound strictly as literal data and matched an exact username.'
        : 'Parameter bound strictly as literal data; SQL metacharacters could not alter query logic.',
  };
}

export function getBaselineDemoRun() {
  const normalInput = 'alice';
  const testInput = "' OR '1'='1' --";

  return {
    users: DEMO_USERS,
    runs: [
      {
        label: '1. Normal input',
        input: normalInput,
        unsafe: simulateUnsafeSearch(normalInput),
        safe: simulateSafeSearch(normalInput),
      },
      {
        label: '2. SQL-like test input',
        input: testInput,
        unsafe: simulateUnsafeSearch(testInput),
        safe: simulateSafeSearch(testInput),
      },
    ],
    conclusion:
      'Parameterized queries treat user input as data, rather than allowing it to change SQL query logic.',
  };
}

export async function getOriginalPythonSource() {
  const resolved = path.resolve(ORIGINAL_SQL_DEMO_PATH);
  if (!resolved.startsWith(RESOLVED_SCRIPTS_BASE)) {
    return { available: false, filename: ORIGINAL_SQL_DEMO_FILENAME, source: null };
  }
  try {
    const source = await fs.readFile(resolved, 'utf8');
    return {
      available: true,
      filename: `scripts/${ORIGINAL_SQL_DEMO_FILENAME}`,
      source,
    };
  } catch {
    return { available: false, filename: `scripts/${ORIGINAL_SQL_DEMO_FILENAME}`, source: null };
  }
}
