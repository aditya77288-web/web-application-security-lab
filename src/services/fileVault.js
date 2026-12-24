import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { EVIDENCE_DIR, MAX_EVIDENCE_FILE_BYTES } from '../config/paths.js';
import { EVIDENCE_ITEMS } from '../data/seed.js';
import { AppError } from '../middleware/validate.js';

const ORIGINAL_ALLOWLIST = new Set(EVIDENCE_ITEMS.map((item) => item.filename));
const VAULT_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(png|jpg|webp|txt|json)$/i;

const FORMAT_SPECS = Object.freeze({
  'image/png': Object.freeze({
    ext: '.png',
    allowedExts: ['.png'],
    label: 'PNG Image',
  }),
  'image/jpeg': Object.freeze({
    ext: '.jpg',
    allowedExts: ['.jpg', '.jpeg'],
    label: 'JPEG Image',
  }),
  'image/webp': Object.freeze({
    ext: '.webp',
    allowedExts: ['.webp'],
    label: 'WebP Image',
  }),
  'text/plain': Object.freeze({
    ext: '.txt',
    allowedExts: ['.txt'],
    label: 'Plain Text',
  }),
  'application/json': Object.freeze({
    ext: '.json',
    allowedExts: ['.json'],
    label: 'JSON Document',
  }),
});

const FORBIDDEN_EXTENSIONS = new Set([
  '.html', '.htm', '.xhtml', '.svg', '.svgz', '.xml',
  '.js', '.mjs', '.cjs', '.ts', '.php', '.py', '.rb', '.pl',
  '.sh', '.bash', '.bat', '.cmd', '.ps1', '.exe', '.dll',
  '.so', '.dylib', '.bin', '.msi', '.jar', '.war', '.zip',
  '.tar', '.gz', '.7z', '.rar', '.pdf', '.doc', '.docx',
]);

const DANGEROUS_TEXT_PATTERNS = [
  /^\s*<!doctype\s+html/i,
  /^\s*<html[\s>]/i,
  /^\s*<svg[\s>]/i,
  /^\s*<\?xml/i,
  /<\s*script[\s>]/i,
  /<\s*svg[\s>]/i,
  /<\s*iframe[\s>]/i,
  /<\s*object[\s>]/i,
  /<\s*embed[\s>]/i,
];

function isPng(buf) {
  return (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  );
}

function isJpeg(buf) {
  return buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
}

function isWebp(buf) {
  return (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  );
}

function isExecutableBinary(buf) {
  if (buf.length < 2) return false;
  // Windows PE / DOS MZ
  if (buf[0] === 0x4d && buf[1] === 0x5a) return true;
  // ELF
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return true;
  }
  // Mach-O
  if (
    buf.length >= 4 &&
    ((buf[0] === 0xfe && buf[1] === 0xed && buf[2] === 0xfa && (buf[3] === 0xce || buf[3] === 0xcf)) ||
      (buf[0] === 0xcf && buf[1] === 0xfa && buf[2] === 0xed && buf[3] === 0xfe))
  ) {
    return true;
  }
  // Shebang script
  if (buf[0] === 0x23 && buf[1] === 0x21) return true;
  // PDF
  if (buf.length >= 4 && buf.subarray(0, 4).toString('ascii') === '%PDF') return true;
  // ZIP / Office Open XML / JAR
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    return true;
  }
  return false;
}

function isValidUtf8Text(buf) {
  // Reject null bytes and disallowed binary control characters
  for (let i = 0; i < buf.length; i += 1) {
    const b = buf[i];
    if (b === 0x00) return false;
    if (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) return false;
  }
  try {
    const decoder = new TextDecoder('utf-8', { fatal: true });
    decoder.decode(buf);
    return true;
  } catch {
    return false;
  }
}

export function sanitizeOriginalFilename(rawName) {
  const base = String(rawName || 'evidence')
    .replace(/\\/g, '/')
    .split('/')
    .pop()
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069"<>|:*?]/g, '')
    .trim();
  if (!base || base === '.' || base === '..') return 'evidence';
  return base.slice(0, 140);
}

export function sanitizeDownloadFilename(rawName, canonicalExt) {
  const clean = sanitizeOriginalFilename(rawName).replace(/[^a-zA-Z0-9._-]/g, '_');
  const stem = clean.replace(/\.[^.]*$/, '') || 'evidence';
  return `${stem.slice(0, 96)}${canonicalExt}`;
}

export function computeSha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

/**
 * Verifies uploaded bytes using magic-byte signatures, strict content rules,
 * extension checks, and anti-MIME-spoofing verification.
 */
export function verifyAndClassifyEvidence({ buffer, originalFilename, claimedMimeType }) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    throw new AppError(400, 'EMPTY_FILE', 'Evidence file cannot be empty');
  }
  if (buffer.length > MAX_EVIDENCE_FILE_BYTES) {
    throw new AppError(
      413,
      'FILE_TOO_LARGE',
      'Evidence file exceeds the maximum allowed size of 5 MB'
    );
  }

  const safeName = sanitizeOriginalFilename(originalFilename);
  const ext = path.extname(safeName).toLowerCase();

  if (FORBIDDEN_EXTENSIONS.has(ext)) {
    throw new AppError(
      415,
      'UNSUPPORTED_FILE_TYPE',
      `File type "${ext}" is blocked. Allowed formats: PNG, JPEG, WebP, TXT, JSON.`
    );
  }

  if (isExecutableBinary(buffer)) {
    throw new AppError(
      415,
      'BLOCKED_BINARY_SIGNATURE',
      'Executable, script, archive, or PDF signatures are strictly rejected.'
    );
  }

  let detectedMime = null;
  if (isPng(buffer)) detectedMime = 'image/png';
  else if (isJpeg(buffer)) detectedMime = 'image/jpeg';
  else if (isWebp(buffer)) detectedMime = 'image/webp';

  if (detectedMime) {
    const spec = FORMAT_SPECS[detectedMime];
    if (ext && !spec.allowedExts.includes(ext)) {
      throw new AppError(
        400,
        'MIME_SPOOF_DETECTED',
        `File signature (${detectedMime}) does not match extension "${ext}".`
      );
    }
    if (
      claimedMimeType &&
      claimedMimeType !== 'application/octet-stream' &&
      claimedMimeType !== detectedMime &&
      !(detectedMime === 'image/jpeg' && claimedMimeType === 'image/jpg')
    ) {
      throw new AppError(
        400,
        'MIME_SPOOF_DETECTED',
        `Claimed MIME type "${claimedMimeType}" does not match verified signature "${detectedMime}".`
      );
    }
    return {
      mimeType: detectedMime,
      extension: spec.ext,
      originalFilename: safeName,
      sizeBytes: buffer.length,
      sha256: computeSha256(buffer),
    };
  }

  // Non-image content must strictly be valid UTF-8 TXT or JSON
  if (!isValidUtf8Text(buffer)) {
    throw new AppError(
      415,
      'UNSUPPORTED_FILE_SIGNATURE',
      'File signature does not match PNG, JPEG, WebP, UTF-8 TXT, or JSON.'
    );
  }

  const text = buffer.toString('utf8');
  for (const pattern of DANGEROUS_TEXT_PATTERNS) {
    if (pattern.test(text)) {
      throw new AppError(
        415,
        'ACTIVE_CONTENT_REJECTED',
        'HTML, SVG, XML, and embedded script markup are rejected.'
      );
    }
  }

  const wantsJson = claimedMimeType === 'application/json' || ext === '.json';
  const wantsTxt = claimedMimeType === 'text/plain' || ext === '.txt';

  if (claimedMimeType && claimedMimeType.startsWith('image/')) {
    throw new AppError(
      400,
      'MIME_SPOOF_DETECTED',
      `Claimed image MIME type "${claimedMimeType}" does not match text content signature.`
    );
  }

  if (wantsJson) {
    if (ext && !FORMAT_SPECS['application/json'].allowedExts.includes(ext)) {
      throw new AppError(
        400,
        'MIME_SPOOF_DETECTED',
        `File content (application/json) does not match extension "${ext}".`
      );
    }
    try {
      JSON.parse(text);
    } catch {
      throw new AppError(400, 'INVALID_JSON_FILE', 'Uploaded JSON file failed strict JSON parsing.');
    }
    detectedMime = 'application/json';
  } else if (wantsTxt) {
    if (ext && !FORMAT_SPECS['text/plain'].allowedExts.includes(ext)) {
      throw new AppError(
        400,
        'MIME_SPOOF_DETECTED',
        `File content (text/plain) does not match extension "${ext}".`
      );
    }
    detectedMime = 'text/plain';
  } else {
    throw new AppError(
      415,
      'UNSUPPORTED_FILE_TYPE',
      'Unsupported file format. Allowed formats: PNG, JPEG, WebP, TXT, JSON.'
    );
  }

  const spec = FORMAT_SPECS[detectedMime];
  return {
    mimeType: detectedMime,
    extension: spec.ext,
    originalFilename: safeName,
    sizeBytes: buffer.length,
    sha256: computeSha256(buffer),
  };
}

export async function ensureVaultDir(vaultDir) {
  // Keep newly-created evidence storage private to the application user.
  await fs.mkdir(vaultDir, { recursive: true, mode: 0o700 });
}

export function resolveSafeStoragePath(record, vaultDir) {
  if (!record || typeof record.storageFilename !== 'string') {
    return null;
  }

  // Block traversal tokens unconditionally before path.resolve
  if (
    record.storageFilename.includes('..') ||
    record.storageFilename.includes('/') ||
    record.storageFilename.includes('\\') ||
    record.storageFilename.includes('\0')
  ) {
    return null;
  }

  if (record.storageSource === 'imported') {
    if (!ORIGINAL_ALLOWLIST.has(record.storageFilename)) {
      return null;
    }
    const baseDir = path.resolve(EVIDENCE_DIR);
    const fullPath = path.resolve(baseDir, record.storageFilename);
    if (!fullPath.startsWith(baseDir + path.sep)) return null;
    return fullPath;
  }

  if (record.storageSource === 'vault') {
    if (!VAULT_UUID_RE.test(record.storageFilename)) {
      return null;
    }
    const baseDir = path.resolve(vaultDir);
    const fullPath = path.resolve(baseDir, record.storageFilename);
    if (!fullPath.startsWith(baseDir + path.sep)) return null;
    return fullPath;
  }

  return null;
}

export async function writeVaultFile(vaultDir, extension, buffer) {
  await ensureVaultDir(vaultDir);
  const storageFilename = `${crypto.randomUUID()}${extension}`;
  const fullPath = path.resolve(vaultDir, storageFilename);
  const baseDir = path.resolve(vaultDir);
  if (!fullPath.startsWith(baseDir + path.sep)) {
    throw new AppError(500, 'STORAGE_PATH_ERROR', 'Refused unsafe storage destination');
  }
  await fs.writeFile(fullPath, buffer, { flag: 'wx', mode: 0o600 });
  return { storageFilename, fullPath };
}

export async function deleteVaultFileIfPresent(vaultDir, storageFilename) {
  if (!storageFilename || !VAULT_UUID_RE.test(storageFilename)) return;
  const baseDir = path.resolve(vaultDir);
  const fullPath = path.resolve(baseDir, storageFilename);
  if (!fullPath.startsWith(baseDir + path.sep)) return;
  try {
    await fs.unlink(fullPath);
  } catch (err) {
    if (err.code !== 'ENOENT') {
      console.error('Failed to unlink vault file:', err.message);
    }
  }
}

export async function computeFileSha256(filePath) {
  const bytes = await fs.readFile(filePath);
  return {
    sha256: computeSha256(bytes),
    sizeBytes: bytes.length,
  };
}
