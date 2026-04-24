const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');

const HTTP_PORT = process.env.PORT || 3000;
const MTLS_PORT = process.env.MTLS_PORT || 8443;

// ── Public HTTP server ────────────────────────────────────────────────────────

const indexHtml = path.join(__dirname, 'public', 'index.html');

const httpServer = http.createServer((req, res) => {
  fs.readFile(indexHtml, (err, data) => {
    if (err) { res.writeHead(500); res.end('Server error'); return; }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(data);
  });
});

httpServer.listen(HTTP_PORT, '0.0.0.0', () => {
  console.log(`HTTP server listening on port ${HTTP_PORT}`);
});

// ── mTLS HTTPS server ─────────────────────────────────────────────────────────

const CA_CERT = process.env.TLS_CA_CERT;
const SERVER_CERT = process.env.TLS_SERVER_CERT;
const SERVER_KEY = process.env.TLS_SERVER_KEY;

// Seeded from REVOKED_SERIALS secret (comma-separated uppercase hex serials).
// In-memory only — use the persist command in the /revoke response to make it durable.
const revokedSerials = new Set(
  (process.env.REVOKED_SERIALS || '').split(',').map(s => s.trim().toUpperCase()).filter(Boolean)
);

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => resolve(body));
    req.on('error', reject);
  });
}

if (!CA_CERT || !SERVER_CERT || !SERVER_KEY) {
  console.warn('TLS secrets not set — mTLS server disabled');
} else {
  const mtlsServer = https.createServer({
    ca: CA_CERT,
    cert: SERVER_CERT,
    key: SERVER_KEY,
    requestCert: true,
    rejectUnauthorized: false,
  }, async (req, res) => {
    res.setHeader('Content-Type', 'application/json');

    if (!req.socket.authorized) {
      res.writeHead(401);
      res.end(JSON.stringify({ error: 'Client certificate required', reason: req.socket.authorizationError }));
      return;
    }

    const cert = req.socket.getPeerCertificate(true);
    const serial = cert.serialNumber.toUpperCase();

    if (revokedSerials.has(serial)) {
      res.writeHead(401);
      res.end(JSON.stringify({ error: 'Certificate has been revoked', serial }));
      return;
    }

    if (req.method === 'POST' && req.url === '/revoke') {
      let target;
      try {
        const body = await readBody(req);
        ({ serial: target } = JSON.parse(body));
      } catch {
        res.writeHead(400);
        res.end(JSON.stringify({ error: 'Invalid JSON body' }));
        return;
      }
      if (!target) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: 'Missing serial' }));
        return;
      }
      const normalized = target.toUpperCase();
      revokedSerials.add(normalized);
      const list = [...revokedSerials].join(',');
      res.writeHead(200);
      res.end(JSON.stringify({
        revoked: normalized,
        total_revoked: revokedSerials.size,
        persist: `flyctl secrets set REVOKED_SERIALS="${list}" -a proxy-sgummalla-net`,
      }, null, 2));
      return;
    }

    res.writeHead(200);
    res.end(JSON.stringify({
      subject:        cert.subject,
      issuer:         cert.issuer,
      valid_from:     cert.valid_from,
      valid_to:       cert.valid_to,
      serial_number:  serial,
      fingerprint:    cert.fingerprint,
      fingerprint256: cert.fingerprint256,
    }, null, 2));
  });

  mtlsServer.listen(MTLS_PORT, '0.0.0.0', () => {
    console.log(`mTLS server listening on port ${MTLS_PORT}`);
  });
}
