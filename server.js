import { createApp } from './src/app.js';

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

const app = createApp();
const store = app.locals.store;

const server = app.listen(PORT, HOST, () => {
  console.log(`SentinelX Web Lab running on http://localhost:${PORT} (bound to ${HOST}:${PORT})`);
});

server.on('error', (error) => {
  console.error('Failed to start server:', error);
  try {
    store?.close();
  } catch {
    // Ignore close errors on exit
  }
  process.exit(1);
});

for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => {
    server.close(() => {
      try {
        store?.close();
      } catch {
        // Ignore close errors on exit
      }
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 2000).unref();
  });
}
