import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { ensureVaultDir } from '../src/services/fileVault.js';
import { writeGeneratedReportFile } from '../src/services/reportStorage.js';

async function assertPrivateDirectory(directory) {
  const stats = await fs.stat(directory);
  assert.equal(stats.isDirectory(), true);
  assert.equal(stats.mode & 0o077, 0, 'directory must not grant group/other permissions');
}

test('new evidence vault directories are private to the application user', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'sentinelx-vault-permissions-'));
  try {
    const vaultDir = path.join(root, 'vault');
    await ensureVaultDir(vaultDir);
    await assertPrivateDirectory(vaultDir);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test('new generated report directories are private to the application user', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'sentinelx-report-permissions-'));
  try {
    const reportsDir = path.join(root, 'reports');
    await writeGeneratedReportFile(reportsDir, 'html', Buffer.from('<p>test report</p>'));
    await assertPrivateDirectory(reportsDir);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
