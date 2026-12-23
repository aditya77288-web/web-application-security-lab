import { createApp } from './src/app.js';

const rawPort = process.env.PORT;
const parsedPort = rawPort !== undefined && rawPort !== '' ? Number(rawPort) : NaN;
const PORT = Number.isInteger(parsedPort) && parsedPort >= 0 && parsedPort <= 65535 ? parsedPort : 3000;
const HOST = process.env.HOST || '127.0.0.1';

const app = createApp();
const store = app.locals.store;

const server = app.listen(PORT, HOST, () => {
  const addr = server.address();
  const boundHost = typeof addr === 'object' && addr ? addr.address : HOST;
  const boundPort = typeof addr === 'object' && addr ? addr.port : PORT;
  const displayHost = boundHost.includes(':') ? `[${boundHost}]` : boundHost;
  console.log(`SentinelX Web Lab running on http://${displayHost}:${boundPort} (bound to ${boundHost}:${boundPort})`);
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
