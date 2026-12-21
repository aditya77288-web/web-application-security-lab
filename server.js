import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

app.use(express.json({ limit: '16kb' }));

// In-memory demo table mirroring scripts/secure_sql_demo.py
const DEMO_USERS = [
  { id: 1, username: 'alice' },
  { id: 2, username: 'bob' },
  { id: 3, username: 'charlie' },
];

// Explicit allowlist of verified evidence files in /evidence
const EVIDENCE_ITEMS = [
  {
    id: 'baseline',
    filename: '03_Search_Endpoint_Baseline.png.png',
    displayName: '03_Search_Endpoint_Baseline.png',
    title: 'Search Endpoint Baseline (Non-Existent Term)',
    request: 'GET /rest/products/search?q=test123 HTTP/1.1',
    status: '200 OK',
    statusKind: 'ok',
    summary:
      'Baseline Burp Suite Repeater request using a non-existent search term (test123). Returned HTTP 200 OK with {"status":"success","data":[]}.',
    interpretation: 'Expected no-results behavior for the product-search endpoint.',
  },
  {
    id: 'banana',
    filename: 'SQL_Injection_Banana_Search_200_OK.png.png',
    displayName: 'SQL_Injection_Banana_Search_200_OK.png',
    title: 'Normal Product Search (banana)',
    request: 'GET /rest/products/search?q=banana HTTP/1.1',
    status: '200 OK',
    statusKind: 'ok',
    summary:
      'Normal product search for "banana" returned HTTP 200 OK with JSON product data including Banana Juice (1000ml).',
    interpretation: 'Baseline successful response returning matching catalog item.',
  },
  {
    id: 'single-quote',
    filename: '04_SQL_Injection_Single_Quote_Test.png.png',
    displayName: '04_SQL_Injection_Single_Quote_Test.png',
    title: 'Single Quote Input Test (%27)',
    request: 'GET /rest/products/search?q=%27 HTTP/1.1',
    status: '200 OK',
    statusKind: 'neutral',
    summary:
      'URL-encoded single quote (%27) sent via Burp Suite Repeater returned HTTP 200 OK with an empty data array.',
    interpretation: 'No SQL injection or database error was demonstrated by this input.',
  },
  {
    id: 'sql-error',
    filename: 'Evidence-01-Sql-Error.png.png',
    displayName: 'Evidence-01-SQL-Error.png',
    title: 'Crafted SQL-Like Input — SQLite Error Disclosure',
    request: "GET /rest/products/search?q=%27%20OR%201%3D1-- HTTP/1.1",
    status: '500 Internal Server Error',
    statusKind: 'error',
    summary:
      "Crafted SQL-like input triggered HTTP 500 Internal Server Error exposing SQLITE_ERROR: incomplete input, stack details, and the underlying SQL statement querying Products.",
    interpretation:
      'Demonstrates verbose database error disclosure and suggests a potential SQL injection risk. Exploitability was not conclusively confirmed by the recorded evidence.',
  },
  {
    id: 'prevention-demo',
    filename: 'Evidence-02-SQL-Injection-Prevention-Demo.png.png',
    displayName: 'Evidence-02-SQL-Injection-Prevention-Demo.png',
    title: 'Python SQL Injection Prevention Demo Output',
    request: 'python secure_sql_demo.py',
    status: 'Isolated Demo',
    statusKind: 'safe',
    summary:
      "Command-line run of the isolated Python/SQLite script. For normal input 'alice', both queries returned ['alice']. For \"' OR '1'='1' --\", the unsafe concatenated query returned ['alice', 'bob', 'charlie'] while the parameterized query returned [].",
    interpretation:
      'Demonstrates parameterized queries separating SQL structure from user data. Separate educational example — not a patch or retest of Juice Shop.',
  },
];

const EVIDENCE_MAP = new Map(EVIDENCE_ITEMS.map((item) => [item.filename, item]));

const REPORT_FILENAME = 'OWASP_Juice_Shop_Web_Application_Security_Assessment_Report_UPDATED.docx';
const REPORT_PATH = path.join(__dirname, 'reports', REPORT_FILENAME);

const ASSESSMENT_OVERVIEW = {
  title: 'Web Application Security Assessment & Hardening Lab',
  subtitle: 'OWASP Juice Shop Manual Assessment & Secure SQL Coding Demonstration',
  metadata: {
    preparedBy: 'Aditya Ola',
    assessmentDate: '23 October 2026',
    environment: 'Windows 11; Docker Desktop; OWASP Juice Shop; Python 3.13 (migrated demo to Node.js)',
    target: 'http://localhost:3000 (local lab only)',
    tools: 'Burp Suite Community Edition; browser; Docker; SQLite / in-memory JS simulation',
    status: 'Initial, limited assessment with a separate secure-coding demonstration',
  },
  authorizationNotice:
    'All testing was conducted against a deliberately vulnerable training application running locally (http://localhost:3000). Test only systems you own or have explicit authorization to assess.',
  executiveSummary: [
    'This project documents a limited manual security assessment of OWASP Juice Shop hosted locally, plus an isolated demonstration comparing unsafe SQL string concatenation with parameterized queries.',
    'Testing of the /rest/products/search endpoint produced an HTTP 500 response containing SQLite error details and SQL query structure after a crafted SQL-like input. This supports verbose database error disclosure and a potential SQL injection risk; exploitability was not conclusively confirmed.',
    'Two basic XSS payloads were tested through the product-search interface. Neither produced a JavaScript alert, and the page displayed "No results found." XSS was not demonstrated by these specific tests.',
    'The separate secure-coding demonstration (originally Python/SQLite, migrated here to Node.js in-memory execution) shows that parameterized queries treat SQL-like input as data rather than executable SQL logic. It is not a patch or retest of Juice Shop.',
  ],
  objectives: [
    'Set up a local, authorized web application security testing environment.',
    'Inspect HTTP requests and responses using Burp Suite Community Edition.',
    'Compare baseline and unusual product-search inputs.',
    'Document database error disclosure accurately without overstating exploitability.',
    'Test basic XSS payloads and record observed outcomes.',
    'Demonstrate SQL injection prevention using parameterized queries.',
    'Provide remediation recommendations and a retest plan.',
  ],
  toolsTable: [
    { tool: 'OWASP Juice Shop', purpose: 'Deliberately vulnerable local training application (loopback-only port 3000)' },
    { tool: 'Burp Suite Community Edition', purpose: 'HTTP request inspection, history, and Repeater replay' },
    { tool: 'Docker Desktop (WSL 2)', purpose: 'Isolated local container runtime for Juice Shop' },
    { tool: 'Node.js (migrated from Python 3.13)', purpose: 'Interactive SQL injection prevention demonstration' },
    { tool: 'In-memory store (was SQLite :memory:)', purpose: 'Isolated demo database with alice, bob, and charlie' },
    { tool: 'Windows 11', purpose: 'Host operating system used during the original assessment' },
  ],
  testMatrix: [
    {
      test: 'Normal search: banana',
      observedResponse: 'HTTP 200 OK; product JSON returned (Banana Juice)',
      interpretation: 'Baseline successful response',
    },
    {
      test: 'Non-existent term: test123 / zztest123',
      observedResponse: 'HTTP 200 OK; empty data array',
      interpretation: 'Expected no-results behavior',
    },
    {
      test: 'Single quote: %27',
      observedResponse: 'HTTP 200 OK; empty data array',
      interpretation: 'No injection demonstrated by this input',
    },
    {
      test: 'Crafted SQL-like string',
      observedResponse: 'HTTP 500; SQLite error ("incomplete input") and SQL query detail exposed',
      interpretation: 'Verbose error disclosure / potential SQL injection risk (not confirmed exploitable)',
    },
    {
      test: "XSS: <script>alert('XSS')</script>",
      observedResponse: '"No results found"; no alert observed',
      interpretation: 'XSS not demonstrated by this test',
    },
    {
      test: 'XSS: <img src=x onerror=alert(1)>',
      observedResponse: '"No results found"; no alert observed',
      interpretation: 'XSS not demonstrated by this test',
    },
  ],
  findings: [
    {
      id: 'F-01',
      title: 'Database Error Detail Disclosure / Potential SQL Injection',
      component: '/rest/products/search',
      evidence: 'HTTP 500 with SQLite error text ("incomplete input") and SQL query details after crafted input',
      severity: 'Medium (Provisional)',
      confidence: 'High for error disclosure; insufficient evidence to confirm exploitable SQL injection',
      status: 'Open — validate and retest',
      description:
        'A crafted search input caused an internal server error containing a SQLite error message and query details. Database error disclosure reveals implementation details and can help an attacker refine inputs. If SQL is constructed unsafely, SQL injection may also be possible; however, exploitability was not proven in the recorded test.',
      potentialImpact:
        'Disclosure of database implementation and query structure. Greater impact would be possible only if unsafe query construction and exploitability are confirmed.',
      remediation: [
        'Use prepared statements / parameterized queries for every user-supplied value; never concatenate input into SQL.',
        'Return generic error messages to clients and keep detailed exceptions in server-side logs.',
        'Use input validation as defense in depth, not as a replacement for parameterization.',
        'Add regression tests for malformed search input and SQL metacharacters.',
        'Repeat the original test after a real fix and record before/after evidence.',
      ],
    },
    {
      id: 'T-02',
      title: 'Basic Cross-Site Scripting (XSS) Checks',
      component: 'Product-search interface',
      evidence: "Payloads tested: <script>alert('XSS')</script> and <img src=x onerror=alert(1)>",
      severity: 'Not Demonstrated',
      confidence: 'Limited to the two tested payloads',
      status: 'Inconclusive beyond tested cases',
      description:
        'Two basic XSS payloads were submitted via the product-search interface. The interface displayed "No results found" and no JavaScript alert executed. This does not establish that all output contexts in the application are free from XSS.',
      potentialImpact:
        'No impact demonstrated in these tests. Other endpoints or rendering contexts were not comprehensively assessed.',
      remediation: [
        'Apply context-aware output encoding and safe DOM APIs across all templates.',
        'Use Content Security Policy (CSP) as defense in depth (not a substitute for proper encoding).',
        'Expand XSS checks across additional input/output contexts in authorized environments.',
      ],
    },
  ],
  retestPlan: [
    'Preserve the original HTTP request and response that exposed SQLite error details.',
    'Apply parameterized query fixes in a controlled target (Juice Shop itself is intentionally vulnerable and was not patched).',
    'Repeat the original crafted request against the remediated target and verify detailed SQL errors are no longer returned.',
    'Verify normal product search (banana) and no-results behavior (test123) still operate properly.',
    'Repeat XSS checks with exact input, output context, and screenshot evidence.',
    'Save after-fix evidence and update finding status only when supported by repeatable results.',
  ],
  limitations: [
    'Manual testing covered a limited set of inputs for one search endpoint.',
    'SQL injection exploitability in OWASP Juice Shop was not conclusively established.',
    'The two tested XSS payloads did not trigger JavaScript; other contexts were not comprehensively assessed.',
    'Comprehensive authentication, authorization, session handling, file-upload, and broad API testing were not completed.',
    'No full automated ZAP scan results are included or claimed.',
    'Juice Shop itself was not patched or retested after remediation.',
    'The SQL injection prevention demo is a separate educational example using an in-memory dataset.',
    'Risk ratings are provisional and should be updated after further validation.',
  ],
  preferredLanguage: [
    'A crafted input caused an HTTP 500 response with SQLite error details. This demonstrates verbose database error disclosure and suggests a potential SQL injection risk; exploitability was not confirmed.',
    'The tested XSS payloads did not trigger JavaScript; XSS was not demonstrated in these cases.',
    'A separate demonstration showed that parameterized queries treated the SQL-like input as data. This was not a patch or retest of Juice Shop.',
  ],
};

/**
 * Simulates the unsafe string-concatenated SQL query from scripts/secure_sql_demo.py
 * without executing real SQL or shell commands.
 *
 * Original Python:
 *   query = f"SELECT username FROM users WHERE username = '{username}'"
 */
function simulateUnsafeSearch(rawUsername) {
  const query = `SELECT username FROM users WHERE username = '${rawUsername}'`;
  const normalized = rawUsername.trim();

  // Check for classic tautology pattern like: ' OR '1'='1' -- or ' OR 1=1--
  const tautologyPattern = /'\s+or\s+(?:'([^']*)'\s*=\s*'\1'|(\d+)\s*=\s*\2)(?:\s*--|\s*$)/i;
  if (tautologyPattern.test(normalized)) {
    return {
      query,
      mode: 'concatenated',
      rows: DEMO_USERS.map((u) => u.username),
      error: null,
      note: 'Simulated logic manipulation: the injected predicate evaluated to true for every row, returning all demo users.',
    };
  }

  // Unescaped single quote breaks the SQL string literal (mirrors SQLite syntax error)
  const quoteCount = (rawUsername.match(/'/g) || []).length;
  if (quoteCount % 2 === 1) {
    return {
      query,
      mode: 'concatenated',
      rows: null,
      error: 'Database error: unrecognized token / incomplete input near unclosed single quote',
      note: 'Unescaped quote broke out of the string literal and caused a simulated SQL syntax error.',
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
        ? 'Matched exact username in the demo table.'
        : 'No matching username found in the demo table.',
  };
}

/**
 * Mirrors safe_search(username) from scripts/secure_sql_demo.py using bound parameter logic.
 */
function simulateSafeSearch(rawUsername) {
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
        ? 'Parameter bound strictly as data and matched an exact username.'
        : 'Parameter bound strictly as literal data; SQL metacharacters could not alter query logic.',
  };
}

app.get('/api/overview', (_req, res) => {
  res.json(ASSESSMENT_OVERVIEW);
});

app.get('/api/evidence', (_req, res) => {
  const items = EVIDENCE_ITEMS.map((item) => ({
    ...item,
    url: `/evidence/${encodeURIComponent(item.filename)}`,
    exists: fs.existsSync(path.join(__dirname, 'evidence', item.filename)),
  }));
  res.json({ items });
});

app.get('/evidence/:filename', (req, res) => {
  const { filename } = req.params;
  if (!EVIDENCE_MAP.has(filename)) {
    return res.status(404).json({ error: 'Evidence file not found' });
  }
  const safePath = path.join(__dirname, 'evidence', path.basename(filename));
  if (!fs.existsSync(safePath)) {
    return res.status(404).json({ error: 'Evidence file missing on disk' });
  }
  return res.sendFile(safePath);
});

app.get('/api/report', (_req, res) => {
  if (!fs.existsSync(REPORT_PATH)) {
    return res.status(404).json({ error: 'Report file not found' });
  }
  return res.download(REPORT_PATH, REPORT_FILENAME);
});

app.get('/api/sql-demo', (_req, res) => {
  const normalInput = 'alice';
  const testInput = "' OR '1'='1' --";
  res.json({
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
  });
});

app.post('/api/sql-demo', (req, res) => {
  const { username } = req.body ?? {};
  if (typeof username !== 'string') {
    return res.status(400).json({ error: 'username must be a string' });
  }
  if (username.length > 200) {
    return res.status(400).json({ error: 'username must be 200 characters or fewer' });
  }

  return res.json({
    input: username,
    unsafe: simulateUnsafeSearch(username),
    safe: simulateSafeSearch(username),
  });
});

app.use(express.static(path.join(__dirname, 'public')));

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, HOST, () => {
  console.log(`Web Application Security Lab running on http://${HOST}:${PORT}`);
});
