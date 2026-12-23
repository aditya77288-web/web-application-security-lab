export function notFoundApiHandler(_req, res) {
  res.status(404).json({
    error: 'API endpoint not found',
    code: 'NOT_FOUND',
  });
}

export function errorHandler(err, req, res, next) {
  if (res.headersSent) {
    return next(err);
  }

  if (err?.type === 'entity.parse.failed') {
    return res.status(400).json({
      error: 'Invalid JSON request body',
      code: 'INVALID_JSON',
    });
  }

  if (err?.type === 'entity.too.large') {
    return res.status(413).json({
      error: 'Request body too large',
      code: 'PAYLOAD_TOO_LARGE',
    });
  }

  if (err?.statusCode && Number.isInteger(err.statusCode) && err.expose) {
    if (err.closeConnection === true) {
      res.setHeader('Connection', 'close');
    }
    return res.status(err.statusCode).json({
      error: err.message,
      code: err.code || 'REQUEST_ERROR',
    });
  }

  console.error('Unhandled request error:', err?.message || err);

  if (req.path === '/api' || req.path.startsWith('/api/')) {
    return res.status(500).json({
      error: 'Internal server error',
      code: 'INTERNAL_ERROR',
    });
  }

  return res.status(500).type('text/plain').send('Internal server error');
}
