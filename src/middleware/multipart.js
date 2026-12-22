import { AppError } from './validate.js';

const HEADER_DELIMITER = Buffer.from('\r\n\r\n');
const CRLF = Buffer.from('\r\n');
const MAX_METADATA_OVERHEAD = 128 * 1024; // 128 KB overhead for multipart boundaries & form fields
const MAX_FIELD_BYTES = 16 * 1024;
const MAX_PARTS = 25;
const SAFE_BOUNDARY_RE = /^[a-zA-Z0-9'()+_,\-./:=? ]{1,120}$/;

function extractBoundary(contentType) {
  if (typeof contentType !== 'string') return null;
  const match = contentType.match(/(?:^|;\s*)boundary=(?:"([^"]+)"|([^;\s]+))/i);
  const boundary = match ? (match[1] || match[2] || '').trim() : '';
  if (!boundary || !SAFE_BOUNDARY_RE.test(boundary)) return null;
  return boundary;
}

function parseHeaderParam(headerValue, paramName) {
  const re = new RegExp(`(?:^|;\\s*)${paramName}="([^"]*)"|(?:^|;\\s*)${paramName}=([^;\\s]+)`, 'i');
  const match = headerValue.match(re);
  return match ? (match[1] ?? match[2] ?? '') : '';
}

/**
 * Zero-dependency streaming multipart/form-data parser with strict total byte cap.
 * Accepts text fields plus a single uploaded file under field name "file".
 */
export function parseMultipartUpload(req, maxFileBytes) {
  return new Promise((resolve, reject) => {
    const contentType = req.headers['content-type'] || '';
    if (!contentType.toLowerCase().includes('multipart/form-data')) {
      return reject(
        new AppError(415, 'UNSUPPORTED_CONTENT_TYPE', 'Expected multipart/form-data upload')
      );
    }

    const boundary = extractBoundary(contentType);
    if (!boundary) {
      return reject(new AppError(400, 'INVALID_MULTIPART', 'Missing or invalid multipart boundary'));
    }

    const maxTotalBytes = maxFileBytes + MAX_METADATA_OVERHEAD;
    const declaredLength = Number(req.headers['content-length']);
    if (Number.isFinite(declaredLength) && declaredLength > maxTotalBytes) {
      return reject(
        new AppError(
          413,
          'FILE_TOO_LARGE',
          `Upload exceeds maximum allowed size (${Math.round(maxFileBytes / (1024 * 1024))} MB)`
        )
      );
    }

    const chunks = [];
    let totalBytes = 0;
    let aborted = false;

    const fail = (err) => {
      if (aborted) return;
      aborted = true;
      req.pause();
      reject(err);
    };

    req.on('data', (chunk) => {
      if (aborted) return;
      totalBytes += chunk.length;
      if (totalBytes > maxTotalBytes) {
        return fail(
          new AppError(
            413,
            'FILE_TOO_LARGE',
            `Upload exceeds maximum allowed size (${Math.round(maxFileBytes / (1024 * 1024))} MB)`
          )
        );
      }
      chunks.push(chunk);
    });

    req.on('error', () => {
      fail(new AppError(400, 'UPLOAD_STREAM_ERROR', 'Error reading uploaded payload'));
    });

    req.on('aborted', () => {
      fail(new AppError(400, 'UPLOAD_ABORTED', 'Upload was aborted before completion'));
    });

    req.on('close', () => {
      if (!aborted && !req.complete) {
        fail(new AppError(400, 'UPLOAD_INCOMPLETE', 'Upload connection closed before completion'));
      }
    });

    req.on('end', () => {
      if (aborted) return;
      try {
        const body = Buffer.concat(chunks);
        const delimiter = Buffer.from(`--${boundary}`);
        const fields = Object.create(null);
        let file = null;
        let partCount = 0;

        let cursor = body.indexOf(delimiter);
        if (cursor === -1) {
          throw new AppError(400, 'INVALID_MULTIPART', 'Malformed multipart body');
        }

        while (cursor !== -1) {
          const partStart = cursor + delimiter.length;
          // Final boundary marker "--"
          if (body[partStart] === 0x2d && body[partStart + 1] === 0x2d) {
            break;
          }

          if (body[partStart] !== 0x0d || body[partStart + 1] !== 0x0a) {
            throw new AppError(400, 'INVALID_MULTIPART', 'Malformed multipart boundary delimiter');
          }

          partCount += 1;
          if (partCount > MAX_PARTS) {
            throw new AppError(400, 'TOO_MANY_PARTS', `Upload exceeds maximum of ${MAX_PARTS} form parts`);
          }

          const headerStart = partStart + 2;

          const headerEnd = body.indexOf(HEADER_DELIMITER, headerStart);
          if (headerEnd === -1) {
            throw new AppError(400, 'INVALID_MULTIPART', 'Malformed multipart part headers');
          }

          const nextDelimiter = body.indexOf(delimiter, headerEnd + HEADER_DELIMITER.length);
          if (nextDelimiter === -1) {
            throw new AppError(400, 'INVALID_MULTIPART', 'Unterminated multipart section');
          }

          let contentEnd = nextDelimiter;
          if (contentEnd >= 2 && body.subarray(contentEnd - 2, contentEnd).equals(CRLF)) {
            contentEnd -= 2;
          }

          const headerText = body.subarray(headerStart, headerEnd).toString('utf8');
          const content = body.subarray(headerEnd + HEADER_DELIMITER.length, contentEnd);

          const headers = {};
          for (const line of headerText.split('\r\n')) {
            const sep = line.indexOf(':');
            if (sep > 0) {
              headers[line.slice(0, sep).trim().toLowerCase()] = line.slice(sep + 1).trim();
            }
          }

          const disposition = headers['content-disposition'] || '';
          const fieldName = parseHeaderParam(disposition, 'name');
          const filename = parseHeaderParam(disposition, 'filename');

          if (filename !== '' || (fieldName === 'file' && headers['content-type'])) {
            if (file) {
              throw new AppError(400, 'MULTIPLE_FILES', 'Upload one evidence file per request');
            }
            if (content.length === 0) {
              throw new AppError(400, 'EMPTY_FILE', 'Uploaded evidence file is empty');
            }
            if (content.length > maxFileBytes) {
              throw new AppError(
                413,
                'FILE_TOO_LARGE',
                `File exceeds maximum allowed size of ${Math.round(maxFileBytes / (1024 * 1024))} MB`
              );
            }
            file = {
              fieldName,
              originalFilename: filename || 'evidence',
              claimedMimeType: (headers['content-type'] || '').split(';')[0].trim().toLowerCase(),
              buffer: content,
            };
          } else if (fieldName) {
            if (fieldName === '__proto__' || fieldName === 'constructor' || fieldName === 'prototype') {
              throw new AppError(400, 'INVALID_FIELD_NAME', 'Disallowed multipart field name');
            }
            if (content.length > MAX_FIELD_BYTES) {
              throw new AppError(400, 'FIELD_TOO_LONG', `Field "${fieldName}" is too large`);
            }
            fields[fieldName] = content.toString('utf8');
          }

          cursor = nextDelimiter;
        }

        if (!file) {
          throw new AppError(400, 'MISSING_FILE', 'No evidence file found in multipart upload');
        }

        resolve({ fields, file });
      } catch (err) {
        reject(err instanceof AppError ? err : new AppError(400, 'INVALID_MULTIPART', 'Invalid upload payload'));
      }
    });
  });
}
