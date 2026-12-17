#!/usr/bin/env node
// Lantern Chat local server — zero npm dependencies.
// Serves the static app over HTTPS (self-signed for the LAN) and relays tiny JSON
// presence + WebRTC signaling messages over a minimal RFC 6455 WebSocket endpoint.
// Chat messages are never proxied: once connected, peers talk directly via WebRTC.

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DEFAULT_PORT = 8787;
const DEFAULT_HOST = '0.0.0.0';
const PUBLIC_DIR = path.join(__dirname, 'public');
const CERT_DIR = path.join(__dirname, '.cert');
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_WS_PAYLOAD = 150_000;
const USERNAME_RE = /^[A-Za-z0-9_.-]{2,24}$/;
const CLIENT_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
};

const SECURITY_HEADERS = {
  'Content-Security-Policy': [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    "connect-src 'self' ws: wss:",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; '),
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(self), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cache-Control': 'no-store',
};

function sendJson(res, status, body, extraHeaders = {}) {
  if (res.writableEnded) return;
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    ...SECURITY_HEADERS,
    ...extraHeaders,
  });
  res.end(payload);
}

// ---- Certificate helpers --------------------------------------------------

export function lanAddresses() {
  const result = [];
  const interfaces = os.networkInterfaces();
  for (const entries of Object.values(interfaces)) {
    for (const entry of entries || []) {
      if (!entry || entry.internal || entry.family !== 'IPv4' || entry.address.startsWith('169.254.')) continue;
      if (!result.includes(entry.address)) result.push(entry.address);
    }
  }
  return result;
}

function certCovers(certPath, keyPath, hosts, ips) {
  try {
    const certPem = fs.readFileSync(certPath);
    const keyStat = fs.statSync(keyPath);
    if (keyStat.size < 100) return false;
    const cert = new crypto.X509Certificate(certPem);
    const expires = new Date(cert.validTo).getTime();
    if (!Number.isFinite(expires) || expires - Date.now() < 7 * 24 * 3600 * 1000) return false;
    for (const ip of ips) if (!cert.checkIP(ip)) return false;
    for (const host of hosts) if (!cert.checkHost(host)) return false;
    return true;
  } catch {
    return false;
  }
}

function generateCertificate(certDir, hosts, ips) {
  fs.mkdirSync(certDir, { recursive: true });
  const keyPath = path.join(certDir, 'lantern-key.pem');
  const certPath = path.join(certDir, 'lantern-cert.pem');
  const san = [
    ...hosts.map((host) => `DNS:${host}`),
    ...ips.map((ip) => `IP:${ip}`),
  ].join(',');
  const tmpKey = `${keyPath}.tmp`;
  const tmpCert = `${certPath}.tmp`;
  try {
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '825',
      '-keyout', tmpKey, '-out', tmpCert,
      '-subj', '/CN=Lantern Chat Local',
      '-addext', `subjectAltName=${san}`,
      '-addext', 'basicConstraints=critical,CA:FALSE',
      '-addext', 'keyUsage=critical,digitalSignature,keyEncipherment',
      '-addext', 'extendedKeyUsage=serverAuth',
    ], { stdio: 'pipe', timeout: 20_000 });
    fs.renameSync(tmpKey, keyPath);
    fs.renameSync(tmpCert, certPath);
    return { keyPath, certPath, created: true };
  } catch (error) {
    for (const tmp of [tmpKey, tmpCert]) {
      try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
    }
    throw new Error(`openssl could not create a local certificate: ${String(error.stderr || error.message).trim().split('\n')[0]}`);
  }
}

export function ensureCertificate(certDir = CERT_DIR) {
  const hostname = os.hostname();
  const hosts = [...new Set(['localhost', hostname, `${hostname}.local`].filter(Boolean))];
  const ips = [...new Set(['127.0.0.1', '::1', ...lanAddresses()])];
  const keyPath = path.join(certDir, 'lantern-key.pem');
  const certPath = path.join(certDir, 'lantern-cert.pem');
  if (certCovers(certPath, keyPath, hosts, ips)) return { keyPath, certPath, created: false };
  return generateCertificate(certDir, hosts, ips);
}

// ---- Minimal WebSocket (RFC 6455) server ----------------------------------

function wsAccept(key) {
  return crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
}

function encodeFrame(opcode, payload = Buffer.alloc(0)) {
  const length = payload.length;
  let header;
  if (length < 126) {
    header = Buffer.from([0x80 | opcode, length]);
  } else if (length < 65_536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(length), 2);
  }
  return Buffer.concat([header, payload]);
}

function wsSendRaw(socket, opcode, payload) {
  if (!socket || socket.destroyed || !socket.writable) return false;
  try {
    socket.write(encodeFrame(opcode, payload));
    return true;
  } catch {
    return false;
  }
}

function wsSendJson(socket, value) {
  return wsSendRaw(socket, 0x1, Buffer.from(JSON.stringify(value), 'utf8'));
}

function wsClose(socket, code = 1000, reason = '') {
  if (!socket || socket.destroyed) return;
  const reasonBuf = Buffer.from(reason, 'utf8').subarray(0, 120);
  const payload = Buffer.alloc(2 + reasonBuf.length);
  payload.writeUInt16BE(code, 0);
  reasonBuf.copy(payload, 2);
  wsSendRaw(socket, 0x8, payload);
  socket.end();
}

// ---- Server ---------------------------------------------------------------

export async function createLanternServer(options = {}) {
  const {
    port = DEFAULT_PORT,
    host = DEFAULT_HOST,
    secure = true,
    publicDir = PUBLIC_DIR,
    certDir = CERT_DIR,
    log = console.log,
    errorLog = console.error,
  } = options;

  const clients = new Map(); // lowercase username -> peer record
  const sockets = new Set();
  let tls = null;
  let tlsNote = '';

  if (secure) {
    try {
      tls = ensureCertificate(certDir);
      if (tls.created) log('Generated a self-signed certificate for this LAN in .cert/');
    } catch (error) {
      tlsNote = error.message;
      errorLog(`TLS unavailable: ${error.message}`);
      errorLog('Falling back to HTTP. Browsers only expose Web Crypto on HTTPS or localhost.');
    }
  }

  function presenceFor(viewerKey) {
    return [...clients.values()]
      .filter((peer) => peer.key !== viewerKey)
      .sort((a, b) => a.key.localeCompare(b.key))
      .map((peer) => ({ username: peer.username, key: peer.key, fingerprint: peer.fingerprint }));
  }

  function broadcastPresence() {
    for (const peer of clients.values()) {
      wsSendJson(peer.socket, { type: 'presence', peers: presenceFor(peer.key) });
    }
  }

  function unregisterSocket(socket) {
    const state = socket._lantern;
    if (!state) return;
    sockets.delete(socket);
    if (!state.key) return;
    const peer = clients.get(state.key);
    if (peer && peer.socket === socket) {
      clients.delete(state.key);
      log(`left: ${peer.username} (${clients.size} online)`);
      broadcastPresence();
    }
  }

  function handleClientMessage(socket, text) {
    const state = socket._lantern;
    if (!state) return;
    let message;
    try {
      message = JSON.parse(text);
    } catch {
      wsSendJson(socket, { type: 'error', code: 'BAD_JSON', message: 'Invalid JSON.' });
      return;
    }
    if (!message || typeof message !== 'object' || Array.isArray(message)) return;

    if (message.type === 'register') {
      if (state.key) {
        wsSendJson(socket, { type: 'error', code: 'ALREADY_REGISTERED', message: 'This connection is already registered.' });
        return;
      }
      const username = typeof message.username === 'string' ? message.username.trim() : '';
      const fingerprint = typeof message.fingerprint === 'string' ? message.fingerprint.trim().slice(0, 80) : '';
      const clientId = typeof message.clientId === 'string' ? message.clientId : '';
      if (!USERNAME_RE.test(username) || !CLIENT_ID_RE.test(clientId)) {
        wsSendJson(socket, { type: 'error', code: 'BAD_REGISTER', message: 'Invalid username or client id.' });
        return;
      }
      const key = username.toLowerCase();
      const existing = clients.get(key);
      if (existing && existing.socket !== socket) {
        if (existing.clientId === clientId) {
          // Same tab reconnecting before the old socket timed out: replace it.
          const oldSocket = existing.socket;
          if (oldSocket && oldSocket._lantern) {
            oldSocket._lantern.key = null;
            clients.delete(key);
            wsClose(oldSocket, 4001, 'replaced');
          }
        } else {
          wsSendJson(socket, { type: 'error', code: 'USERNAME_TAKEN', message: `@${username} is already online on this network.` });
          wsClose(socket, 4003, 'username taken');
          return;
        }
      }
      const peer = { key, username, fingerprint, clientId, socket, alive: true, joinedAt: Date.now() };
      state.key = key;
      clients.set(key, peer);
      wsSendJson(socket, { type: 'welcome', username, fingerprint });
      log(`joined: ${username} (${clients.size} online)`);
      broadcastPresence();
      return;
    }

    if (!state.key) {
      wsSendJson(socket, { type: 'error', code: 'NOT_REGISTERED', message: 'Register before sending messages.' });
      return;
    }
    const sender = clients.get(state.key);
    if (!sender || sender.socket !== socket) return;

    if (message.type === 'signal') {
      const targetKey = typeof message.to === 'string' ? message.to.trim().toLowerCase() : '';
      const data = message.data;
      if (!targetKey || !data || typeof data !== 'object' || Array.isArray(data)) {
        wsSendJson(socket, { type: 'error', code: 'BAD_SIGNAL', message: 'Invalid signal payload.' });
        return;
      }
      if (Buffer.byteLength(JSON.stringify(data), 'utf8') > 120_000) {
        wsSendJson(socket, { type: 'error', code: 'SIGNAL_TOO_LARGE', message: 'Signal payload is too large.' });
        return;
      }
      const target = clients.get(targetKey);
      if (!target) {
        wsSendJson(socket, { type: 'error', code: 'PEER_OFFLINE', to: targetKey, message: 'That peer is no longer online.' });
        return;
      }
      if (sender.key === targetKey) return;
      wsSendJson(target.socket, { type: 'signal', from: sender.username, fromKey: sender.key, data });
      return;
    }

    if (message.type === 'ping') {
      wsSendJson(socket, { type: 'pong', t: typeof message.t === 'number' ? message.t : Date.now() });
    }
  }

  function processFrames(socket, chunk) {
    const state = socket._lantern;
    if (!state) return;
    state.buffer = state.buffer.length ? Buffer.concat([state.buffer, chunk]) : chunk;
    for (;;) {
      const buffer = state.buffer;
      if (buffer.length < 2) return;
      const first = buffer[0];
      const second = buffer[1];
      const fin = (first & 0x80) !== 0;
      const rsv = first & 0x70;
      const opcode = first & 0x0f;
      const masked = (second & 0x80) !== 0;
      let length = second & 0x7f;
      let offset = 2;
      if (rsv !== 0 || !masked) {
        wsClose(socket, 1002, 'protocol error');
        return;
      }
      if (length === 126) {
        if (buffer.length < 4) return;
        length = buffer.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (buffer.length < 10) return;
        const big = buffer.readBigUInt64BE(2);
        if (big > BigInt(MAX_WS_PAYLOAD)) {
          wsClose(socket, 1009, 'message too large');
          return;
        }
        length = Number(big);
        offset = 10;
      }
      if (length > MAX_WS_PAYLOAD || state.fragmentBytes + length > MAX_WS_PAYLOAD) {
        wsClose(socket, 1009, 'message too large');
        return;
      }
      if (buffer.length < offset + 4 + length) return;
      const mask = buffer.subarray(offset, offset + 4);
      offset += 4;
      const payload = Buffer.allocUnsafe(length);
      for (let i = 0; i < length; i += 1) payload[i] = buffer[offset + i] ^ mask[i & 3];
      state.buffer = buffer.subarray(offset + length);

      if (opcode === 0x8) {
        wsClose(socket, 1000, 'bye');
        return;
      }
      if (opcode === 0x9) {
        wsSendRaw(socket, 0xa, payload);
        continue;
      }
      if (opcode === 0xa) {
        state.alive = true;
        continue;
      }
      if (opcode === 0x1 || opcode === 0x2) {
        if (state.fragments.length) {
          wsClose(socket, 1002, 'protocol error');
          return;
        }
        if (fin) {
          if (opcode === 0x1) handleClientMessage(socket, payload.toString('utf8'));
        } else {
          state.fragmentOpcode = opcode;
          state.fragments = [payload];
          state.fragmentBytes = length;
        }
        continue;
      }
      if (opcode === 0x0) {
        if (!state.fragments.length) {
          wsClose(socket, 1002, 'protocol error');
          return;
        }
        state.fragments.push(payload);
        state.fragmentBytes += length;
        if (fin) {
          const complete = Buffer.concat(state.fragments);
          const fragmentOpcode = state.fragmentOpcode;
          state.fragments = [];
          state.fragmentBytes = 0;
          if (fragmentOpcode === 0x1) handleClientMessage(socket, complete.toString('utf8'));
        }
        continue;
      }
      wsClose(socket, 1002, 'protocol error');
      return;
    }
  }

  function handleUpgrade(req, socket) {
    let url;
    try {
      url = new URL(req.url, 'http://localhost');
    } catch {
      socket.destroy();
      return;
    }
    if (url.pathname !== '/ws' || req.method !== 'GET') {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    const origin = req.headers.origin;
    if (origin) {
      try {
        if (new URL(origin).host !== req.headers.host) {
          socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
          socket.destroy();
          return;
        }
      } catch {
        socket.destroy();
        return;
      }
    }
    const key = req.headers['sec-websocket-key'];
    const upgrade = String(req.headers.upgrade || '').toLowerCase();
    if (upgrade !== 'websocket' || typeof key !== 'string' || req.headers['sec-websocket-version'] !== '13') {
      socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    socket.write([
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${wsAccept(key)}`,
      '',
      '',
    ].join('\r\n'));
    socket.setNoDelay(true);
    socket._lantern = {
      buffer: Buffer.alloc(0), fragments: [], fragmentOpcode: 0, fragmentBytes: 0,
      key: null, alive: true,
    };
    sockets.add(socket);
    socket.on('data', (chunk) => processFrames(socket, chunk));
    socket.on('close', () => unregisterSocket(socket));
    socket.on('error', () => unregisterSocket(socket));
  }

  async function handleHttp(req, res) {
    let url;
    try {
      url = new URL(req.url, 'http://localhost');
    } catch {
      sendJson(res, 400, { error: 'Bad request' });
      return;
    }
    if (url.pathname === '/api/health') {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        sendJson(res, 405, { error: 'Method not allowed' }, { Allow: 'GET, HEAD' });
        return;
      }
      sendJson(res, 200, {
        ok: true,
        service: 'lantern-chat',
        secure: Boolean(tls),
        peersOnline: clients.size,
        time: Date.now(),
      });
      return;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { error: 'Method not allowed' }, { Allow: 'GET, HEAD' });
      return;
    }
    let pathname;
    try {
      pathname = decodeURIComponent(url.pathname);
    } catch {
      sendJson(res, 400, { error: 'Bad request' });
      return;
    }
    if (pathname.includes('\0')) {
      sendJson(res, 400, { error: 'Bad request' });
      return;
    }
    const relative = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    const root = path.resolve(publicDir);
    const filePath = path.resolve(root, relative);
    if (filePath !== root && !filePath.startsWith(root + path.sep)) {
      sendJson(res, 403, { error: 'Forbidden' });
      return;
    }
    let stat;
    try {
      stat = await fs.promises.stat(filePath);
    } catch {
      stat = null;
    }
    if (!stat || !stat.isFile()) {
      const body = Buffer.from('Not found\n', 'utf8');
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': body.length, ...SECURITY_HEADERS });
      res.end(req.method === 'HEAD' ? undefined : body);
      return;
    }
    const type = MIME[path.extname(filePath).toLowerCase()] || 'application/octet-stream';
    res.writeHead(200, {
      'Content-Type': type,
      'Content-Length': stat.size,
      ...SECURITY_HEADERS,
    });
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(filePath).on('error', () => res.destroy()).pipe(res);
  }

  const listener = (req, res) => {
    handleHttp(req, res).catch((error) => {
      errorLog('HTTP handler error:', error);
      if (!res.headersSent) sendJson(res, 500, { error: 'Internal server error' });
      else res.destroy();
    });
  };
  const server = tls ? https.createServer({ key: fs.readFileSync(tls.keyPath), cert: fs.readFileSync(tls.certPath) }, listener) : http.createServer(listener);
  server.on('upgrade', handleUpgrade);
  server.on('clientError', (_error, socket) => {
    try { socket.destroy(); } catch { /* ignore */ }
  });

  const heartbeat = setInterval(() => {
    for (const socket of [...sockets]) {
      const state = socket._lantern;
      if (!state) continue;
      if (state.alive === false) {
        socket.destroy();
        continue;
      }
      state.alive = false;
      wsSendRaw(socket, 0x9, Buffer.alloc(0));
    }
  }, 25_000);
  heartbeat.unref?.();

  await new Promise((resolve, reject) => {
    const onError = (error) => {
      server.off('listening', onListening);
      reject(error);
    };
    const onListening = () => {
      server.off('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, host);
  });

  const address = server.address();
  const actualPort = typeof address === 'object' && address ? address.port : port;

  async function close() {
    clearInterval(heartbeat);
    for (const socket of [...sockets]) {
      try { socket.destroy(); } catch { /* ignore */ }
    }
    sockets.clear();
    clients.clear();
    await new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, port: actualPort, secure: Boolean(tls), tlsNote, clients, close };
}

// ---- CLI ------------------------------------------------------------------

function parseArgs(argv) {
  const out = { secure: process.env.HTTP === '1' ? false : true, port: Number(process.env.PORT || DEFAULT_PORT), host: process.env.HOST || DEFAULT_HOST };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--http' || arg === '--no-tls') out.secure = false;
    else if (arg === '--port') out.port = Number(argv[++i]);
    else if (arg === '--host') out.host = argv[++i];
    else if (arg === '--help' || arg === '-h') out.help = true;
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(`Lantern Chat local server

Usage: node server.js [options]

Options:
  --port <number>   Port to listen on (default ${DEFAULT_PORT}, or PORT env)
  --host <address>  Interface to bind (default ${DEFAULT_HOST}, or HOST env)
  --http            Serve plain HTTP (Web Crypto then only works on localhost)
  --help            Show this help

By default the server uses HTTPS with an auto-generated self-signed certificate
stored in .cert/, so phones and other Wi-Fi devices get a secure context.`);
    return;
  }
  if (!Number.isInteger(args.port) || args.port < 0 || args.port > 65535) {
    console.error('Invalid port. Use a number between 0 and 65535.');
    process.exitCode = 1;
    return;
  }
  let instance;
  try {
    instance = await createLanternServer({ port: args.port, host: args.host, secure: args.secure });
  } catch (error) {
    if (error && error.code === 'EADDRINUSE') {
      console.error(`Port ${args.port} is already in use. Try: node server.js --port ${args.port + 1}`);
    } else {
      console.error(`Could not start Lantern Chat: ${error.message}`);
    }
    process.exitCode = 1;
    return;
  }
  const scheme = instance.secure ? 'https' : 'http';
  const ips = lanAddresses();
  console.log('');
  console.log('  Lantern Chat is running');
  console.log(`  This device:   ${scheme}://localhost:${instance.port}`);
  for (const ip of ips) console.log(`  On your Wi-Fi: ${scheme}://${ip}:${instance.port}`);
  if (instance.secure) {
    console.log('');
    console.log('  The certificate is self-signed. On each other device, open the address,');
    console.log('  choose "Advanced" / "Show Details", then continue to the site once.');
    console.log('  This gives the browser the secure context Web Crypto requires.');
  } else {
    console.log('');
    console.log('  HTTP mode: Web Crypto only works on localhost. Use HTTPS for other devices.');
  }
  console.log('');

  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    await instance.close().catch(() => {});
    process.exit(0);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) main().catch((error) => {
  console.error(error);
  process.exit(1);
});
