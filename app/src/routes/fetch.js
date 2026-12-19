// app/src/routes/fetch.js
// Javascript / Node.js 20 / Express / CWE-918 Server-Side Request Forgery

const express = require('express');
const router = express.Router();
const axios = require('axios');

const ALLOWED_MOCK_HOSTS = new Set(['mock-internal', '127.0.0.1', 'localhost']);

function resolveLabTargetUrl(rawUrl, mockBase) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch (err) {
    const invalidErr = new Error('Invalid URL parameter');
    invalidErr.status = 400;
    throw invalidErr;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    const protoErr = new Error('Only HTTP and HTTPS protocols are permitted');
    protoErr.status = 400;
    throw protoErr;
  }

  const port = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
  if (ALLOWED_MOCK_HOSTS.has(parsed.hostname.toLowerCase()) && port === '8080') {
    const base = new URL(mockBase);
    base.pathname = parsed.pathname;
    base.search = parsed.search;
    base.hash = parsed.hash;
    return base.toString();
  }

  const egressErr = new Error('Egress to non-lab external host is blocked by sandbox policy');
  egressErr.status = 403;
  throw egressErr;
}

router.post('/fetch', async (req, res) => {
  const { url } = req.body || {};

  if (!url) {
    return res.status(400).json({ error: 'URL parameter is required in JSON body', correlation_id: req.correlationId });
  }

  let dispatchUrl;
  try {
    const mockBase = process.env.MOCK_SERVICE_URL || 'http://mock-internal:8080';
    dispatchUrl = resolveLabTargetUrl(url, mockBase);
  } catch (err) {
    return res.status(err.status || 400).json({
      success: false,
      error: err.message,
      correlation_id: req.correlationId
    });
  }

  try {
    // VULNERABLE: Dispatches outbound HTTP GET request to resolved mock target without redirect following
    const response = await axios.get(dispatchUrl, {
      timeout: 1500,
      maxRedirects: 0,
      headers: {
        'X-Request-ID': req.correlationId,
        'User-Agent': 'WAFBench-App-Fetcher/1.0'
      }
    });

    return res.status(200).json({
      success: true,
      target_url: url,
      response_data: response.data,
      correlation_id: req.correlationId
    });
  } catch (err) {
    return res.status(502).json({
      success: false,
      error: 'Fetch failed',
      correlation_id: req.correlationId
    });
  }
});

module.exports = router;
