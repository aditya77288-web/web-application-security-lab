export const DEMO_USERS = Object.freeze([
  Object.freeze({ id: 1, username: 'alice' }),
  Object.freeze({ id: 2, username: 'bob' }),
  Object.freeze({ id: 3, username: 'charlie' }),
]);

export const EVIDENCE_ITEMS = Object.freeze([
  Object.freeze({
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
  }),
  Object.freeze({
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
  }),
  Object.freeze({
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
  }),
  Object.freeze({
    id: 'sql-error',
    filename: 'Evidence-01-Sql-Error.png.png',
    displayName: 'Evidence-01-SQL-Error.png',
    title: 'Crafted SQL-Like Input — SQLite Error Disclosure',
    request: 'GET /rest/products/search?q=%27%20OR%201%3D1-- HTTP/1.1',
    status: '500 Internal Server Error',
    statusKind: 'error',
    summary:
      'Crafted SQL-like input triggered HTTP 500 Internal Server Error exposing SQLITE_ERROR: incomplete input, stack details, and the underlying SQL statement querying Products.',
    interpretation:
      'Demonstrates verbose database error disclosure and suggests a potential SQL injection risk. Exploitability was not conclusively confirmed by the recorded evidence.',
  }),
  Object.freeze({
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
  }),
]);

export const ASSESSMENT_OVERVIEW = Object.freeze({
  title: 'Web Application Security Assessment & Hardening Lab',
  subtitle: 'OWASP Juice Shop Manual Assessment & Secure SQL Coding Demonstration',
  metadata: Object.freeze({
    preparedBy: 'Aditya Ola',
    assessmentDate: '23 October 2026',
    environment: 'Windows 11; Docker Desktop; OWASP Juice Shop; Python 3.13 (Node.js web interface)',
    target: 'http://localhost:3000 (local lab only)',
    tools: 'Burp Suite Community Edition; browser; Docker; Python sqlite3 / Node.js simulation',
    status: 'Initial, limited assessment with a separate secure-coding demonstration',
  }),
  authorizationNotice:
    'All testing was conducted against a deliberately vulnerable training application running locally (http://localhost:3000). Test only systems you own or have explicit authorization to assess.',
  executiveSummary: Object.freeze([
    'This project documents a limited manual security assessment of OWASP Juice Shop hosted locally, plus an isolated demonstration comparing unsafe SQL string concatenation with parameterized queries.',
    'Testing of the /rest/products/search endpoint produced an HTTP 500 response containing SQLite error details and SQL query structure after a crafted SQL-like input. This supports verbose database error disclosure and a potential SQL injection risk; exploitability was not conclusively confirmed.',
    'Two basic XSS payloads were tested through the product-search interface. Neither produced a JavaScript alert, and the page displayed "No results found." XSS was not demonstrated by these specific tests.',
    'The separate secure-coding demonstration (originally Python/SQLite, mirrored here as an interactive Node.js simulation with the original Python source preserved) shows that parameterized queries treat SQL-like input as data rather than executable SQL logic. It is not a patch or retest of Juice Shop.',
  ]),
  objectives: Object.freeze([
    'Set up a local, authorized web application security testing environment.',
    'Inspect HTTP requests and responses using Burp Suite Community Edition.',
    'Compare baseline and unusual product-search inputs.',
    'Document database error disclosure accurately without overstating exploitability.',
    'Test basic XSS payloads and record observed outcomes.',
    'Demonstrate SQL injection prevention using parameterized queries.',
    'Provide remediation recommendations and a retest plan.',
  ]),
  toolsTable: Object.freeze([
    { tool: 'OWASP Juice Shop', purpose: 'Deliberately vulnerable local training application (loopback-only port 3000)' },
    { tool: 'Burp Suite Community Edition', purpose: 'HTTP request inspection, history, and Repeater replay' },
    { tool: 'Docker Desktop (WSL 2)', purpose: 'Isolated local container runtime for Juice Shop' },
    { tool: 'Python 3.13 & Node.js', purpose: 'Original SQLite script preserved alongside interactive Node.js web simulation' },
    { tool: 'SQLite :memory: / JS table', purpose: 'Isolated demo dataset with alice, bob, and charlie' },
    { tool: 'Windows 11', purpose: 'Host operating system used during the original assessment' },
  ]),
  testMatrix: Object.freeze([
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
  ]),
  findings: Object.freeze([
    {
      id: 'F-01',
      title: 'Database Error Detail Disclosure / Potential SQL Injection',
      component: '/rest/products/search',
      evidence: 'HTTP 500 with SQLite error text ("incomplete input") and SQL query details after crafted input',
      severity: 'Medium (Provisional)',
      severityKey: 'medium',
      confidence: 'High for error disclosure; insufficient evidence to confirm exploitable SQL injection',
      status: 'Open — validate and retest',
      description:
        'A crafted search input caused an internal server error containing a SQLite error message and query details. Database error disclosure reveals implementation details and can help an attacker refine inputs. If SQL is constructed unsafely, SQL injection may also be possible; however, exploitability was not proven in the recorded test.',
      potentialImpact:
        'Disclosure of database implementation and query structure. Greater impact would be possible only if unsafe query construction and exploitability are confirmed.',
      remediation: Object.freeze([
        'Use prepared statements / parameterized queries for every user-supplied value; never concatenate input into SQL.',
        'Return generic error messages to clients and keep detailed exceptions in server-side logs.',
        'Use input validation as defense in depth, not as a replacement for parameterization.',
        'Add regression tests for malformed search input and SQL metacharacters.',
        'Repeat the original test after a real fix and record before/after evidence.',
      ]),
    },
    {
      id: 'T-02',
      title: 'Basic Cross-Site Scripting (XSS) Checks',
      component: 'Product-search interface',
      evidence: "Payloads tested: <script>alert('XSS')</script> and <img src=x onerror=alert(1)>",
      severity: 'Not Demonstrated',
      severityKey: 'info',
      confidence: 'Limited to the two tested payloads',
      status: 'Inconclusive beyond tested cases',
      description:
        'Two basic XSS payloads were submitted via the product-search interface. The interface displayed "No results found" and no JavaScript alert executed. This does not establish that all output contexts in the application are free from XSS.',
      potentialImpact:
        'No impact demonstrated in these tests. Other endpoints or rendering contexts were not comprehensively assessed.',
      remediation: Object.freeze([
        'Apply context-aware output encoding and safe DOM APIs across all templates.',
        'Use Content Security Policy (CSP) as defense in depth (not a substitute for proper encoding).',
        'Expand XSS checks across additional input/output contexts in authorized environments.',
      ]),
    },
  ]),
  retestPlan: Object.freeze([
    'Preserve the original HTTP request and response that exposed SQLite error details.',
    'Apply parameterized query fixes in a controlled target (Juice Shop itself is intentionally vulnerable and was not patched).',
    'Repeat the original crafted request against the remediated target and verify detailed SQL errors are no longer returned.',
    'Verify normal product search (banana) and no-results behavior (test123) still operate properly.',
    'Repeat XSS checks with exact input, output context, and screenshot evidence.',
    'Save after-fix evidence and update finding status only when supported by repeatable results.',
  ]),
  limitations: Object.freeze([
    'Manual testing covered a limited set of inputs for one search endpoint.',
    'SQL injection exploitability in OWASP Juice Shop was not conclusively established.',
    'The two tested XSS payloads did not trigger JavaScript; other contexts were not comprehensively assessed.',
    'Comprehensive authentication, authorization, session handling, file-upload, and broad API testing were not completed.',
    'No full automated ZAP scan results are included or claimed.',
    'Juice Shop itself was not patched or retested after remediation.',
    'The SQL injection prevention demo is a separate educational example using an isolated dataset.',
    'Risk ratings are provisional and should be updated after further validation.',
  ]),
  preferredLanguage: Object.freeze([
    'A crafted input caused an HTTP 500 response with SQLite error details. This demonstrates verbose database error disclosure and suggests a potential SQL injection risk; exploitability was not confirmed.',
    'The tested XSS payloads did not trigger JavaScript; XSS was not demonstrated in these cases.',
    'A separate demonstration showed that parameterized queries treated the SQL-like input as data. This was not a patch or retest of Juice Shop.',
  ]),
});
