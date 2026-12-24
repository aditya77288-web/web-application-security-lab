import { AppError } from './validate.js';

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** Reject browser-originated cross-site state changes before they reach API handlers. */
export function sameOriginMutationGuard(req, _res, next) {
  if (!STATE_CHANGING_METHODS.has(req.method)) return next();

  if (req.get('sec-fetch-site')?.toLowerCase() === 'cross-site') {
    return next(new AppError(403, 'CROSS_SITE_REQUEST_BLOCKED', 'Cross-site state-changing requests are not allowed.'));
  }

  const origin = req.get('origin');
  const referer = req.get('referer');
  const source = origin || referer;
  if (!source) return next(); // Non-browser clients may legitimately omit both headers.

  try {
    const parsed = new URL(source);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.host.toLowerCase() !== req.get('host')?.toLowerCase()) {
      return next(new AppError(403, 'CROSS_ORIGIN_REQUEST_BLOCKED', 'State-changing requests must originate from this application.'));
    }
  } catch {
    return next(new AppError(403, 'INVALID_REQUEST_ORIGIN', 'The request origin could not be validated.'));
  }

  return next();
}

/** Small in-process API rate limiter; appropriate only for the documented single-process local app. */
export function createApiRateLimiter({ windowMs = 60_000, max = 300, now = Date.now } = {}) {
  if (!Number.isInteger(windowMs) || windowMs < 1 || !Number.isInteger(max) || max < 1) {
    throw new TypeError('Rate-limit windowMs and max must be positive integers.');
  }
  const buckets = new Map();

  return function apiRateLimiter(req, res, next) {
    if (!req.path.startsWith('/api')) return next();
    const timestamp = now();
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    let bucket = buckets.get(key);
    if (!bucket || timestamp >= bucket.resetAt) {
      bucket = { count: 0, resetAt: timestamp + windowMs };
      buckets.set(key, bucket);
    }
    bucket.count += 1;

    // Opportunistically remove expired entries without a background timer.
    if (buckets.size > 1000) {
      for (const [entryKey, entry] of buckets) {
        if (timestamp >= entry.resetAt) buckets.delete(entryKey);
      }
    }
    while (buckets.size > 10_000) {
      buckets.delete(buckets.keys().next().value);
    }

    res.setHeader('RateLimit-Limit', String(max));
    res.setHeader('RateLimit-Remaining', String(Math.max(0, max - bucket.count)));
    res.setHeader('RateLimit-Reset', String(Math.ceil(bucket.resetAt / 1000)));
    if (bucket.count > max) {
      res.setHeader('Retry-After', String(Math.max(1, Math.ceil((bucket.resetAt - timestamp) / 1000))));
      return res.status(429).json({ error: 'Too many requests. Please retry later.', code: 'RATE_LIMITED' });
    }
    return next();
  };
}
