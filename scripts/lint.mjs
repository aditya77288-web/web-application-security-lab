import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

function collectJsFiles(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) return collectJsFiles(fullPath);
    return entry.name.endsWith('.js') || entry.name.endsWith('.mjs') ? [fullPath] : [];
  });
}

const files = [
  'server.js',
  ...collectJsFiles('src'),
  ...collectJsFiles('public/js'),
  ...collectJsFiles('scripts'),
  ...collectJsFiles('tests'),
];

for (const file of files) {
  execFileSync(process.execPath, ['--check', file], { stdio: 'inherit' });
}

console.log(`Checked ${files.length} JS files`);
