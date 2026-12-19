// mock-internal/server.js
// Javascript / Node.js 20 / Express / Private SSRF Mock Target & Oracle Logger

const express = require('express');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = parseInt(process.env.PORT || '8080', 10);
const MAX_LOG_ENTRIES = Math.max(100, parseInt(process.env.MOCK_MAX_LOGS || '10000', 10));
const ENDPOINTS_CONFIG_PATH = process.env.MOCK_ENDPOINTS_CONFIG || path.join(__dirname, 'endpoints.json');

const ADMIN_PATHS = new Set(['/health', '/reset', '/logs']);

function loadEndpointsConfig() {
  const raw = fs.readFileSync(ENDPOINTS_CONFIG_PATH, 'utf8');
  return JSON.parse(raw);
}

const endpointsConfig = loadEndpointsConfig();

app.use(express.json());

// Bounded ring-buffer access log for target application mock routes only
let accessLogs = [];

function recordAccessLog(req) {
  if (ADMIN_PATHS.has(req.path)) {
    return;
  }
  const correlationId = req.headers['x-request-id'] || 'anonymous';
  const entry = {
    timestamp: new Date().toISOString(),
    correlation_id: correlationId,
    method: req.method,
    path: req.originalUrl,
  };
  if (accessLogs.length >= MAX_LOG_ENTRIES) {
    accessLogs.shift();
  }
  accessLogs.push(entry);
}

// Health endpoint (never recorded in SSRF accessLogs)
app.get('/health', (req, res) => {
  res.json({ status: 'UP', service: 'mock-internal' });
});

// Reset endpoint called by vulnerable-app /health/reset
app.post('/reset', (req, res) => {
  accessLogs = [];
  res.json({ reset: true, timestamp: new Date().toISOString() });
});

// Query logs endpoint for runner oracle
app.get('/logs', (req, res) => {
  const correlationId = req.query.correlation_id;
  if (correlationId) {
    const filtered = accessLogs.filter((l) => l.correlation_id === correlationId);
    return res.json(filtered);
  }
  return res.json(accessLogs);
});

// Log target-route traffic only (never administrative endpoints)
app.use((req, res, next) => {
  recordAccessLog(req);
  next();
});

// Register sensitive mock endpoints from endpoints.json
for (const [routePath, spec] of Object.entries(endpointsConfig.sensitive_routes || {})) {
  app.get(routePath, (req, res) => {
    if (spec.content_type) {
      res.setHeader('Content-Type', spec.content_type);
    }
    res.status(spec.status || 200).json(spec.json || {});
  });
}

// Register permitted public mock endpoints from endpoints.json
for (const [routePath, spec] of Object.entries(endpointsConfig.public_routes || {})) {
  const payload = Buffer.from(spec.base64 || '', 'base64');
  app.get(routePath, (req, res) => {
    if (spec.content_type) {
      res.setHeader('Content-Type', spec.content_type);
    }
    res.status(spec.status || 200).send(payload);
  });
}

const server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`[mock-internal] Service running on internal port ${PORT}`);
});

function gracefulShutdown() {
  server.close(() => {
    process.exit(0);
  });
}

process.on('SIGTERM', gracefulShutdown);
process.on('SIGINT', gracefulShutdown);
