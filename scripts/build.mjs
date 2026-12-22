import fs from 'node:fs';

const REQUIRED_FILES = [
  'server.js',
  'src/app.js',
  'src/data/classifications.js',
  'src/data/seed.js',
  'src/services/store.js',
  'src/services/reportDataBuilder.js',
  'src/services/reportHtmlGenerator.js',
  'src/services/reportPdfGenerator.js',
  'src/services/reportStorage.js',
  'src/routes/reports.js',
  'public/index.html',
  'public/js/app.js',
  'public/js/views/reports.js',
  'public/styles/tokens.css',
  'public/styles/layout.css',
  'public/styles/components.css',
  'scripts/secure_sql_demo.py',
  'reports/OWASP_Juice_Shop_Web_Application_Security_Assessment_Report_UPDATED.docx',
];

const missing = REQUIRED_FILES.filter((filePath) => !fs.existsSync(filePath));
if (missing.length > 0) {
  console.error('Missing required files:', missing);
  process.exit(1);
}

console.log(`SentinelX build check passed: ${REQUIRED_FILES.length} required files verified`);
