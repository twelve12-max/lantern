// Compact, self-contained invite/reply codes for serverless (copy-paste or QR) signaling.
// Format: LC1Z.<deflate-raw + base64url> (preferred) or LC1J.<JSON + base64url> (fallback).

import {
  b64UrlToBytes,
  bytesToB64Url,
  canonicalPublicJwk,
  fingerprint,
  isSafeId,
  isValidUsername,
  normalizeUsername,
  utf8Decode,
  utf8Encode,
} from './crypto.js';

export const MANUAL_PREFIX = 'LC1';
const MAX_CODE_CHARS = 24_000;
const MAX_JSON_BYTES = 96_000;
const MAX_DECOMPRESSED_BYTES = 128_000;

export class ManualCodeError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ManualCodeError';
    this.code = 'BAD_MANUAL_CODE';
  }
}

async function collectWithLimit(stream, limit) {
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel().catch(() => {});
      throw new ManualCodeError('That code expands to more data than expected.');
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function deflateRaw(bytes) {
  const stream = new CompressionStream('deflate-raw');
  const writer = stream.writable.getWriter();
  const writing = (async () => {
    await writer.write(bytes);
    await writer.close();
  })();
  const [output] = await Promise.all([collectWithLimit(stream.readable, MAX_DECOMPRESSED_BYTES), writing]);
  return output;
}

async function inflateRaw(bytes) {
  const stream = new DecompressionStream('deflate-raw');
  const writer = stream.writable.getWriter();
  const writing = (async () => {
    await writer.write(bytes);
    await writer.close();
  })();
  const [output] = await Promise.all([collectWithLimit(stream.readable, MAX_DECOMPRESSED_BYTES), writing]);
  return output;
}

function validateSdp(kind, sdp) {
  if (!sdp || typeof sdp !== 'object' || sdp.type !== kind || typeof sdp.sdp !== 'string') {
    throw new ManualCodeError('The connection description is missing or incomplete.');
  }
  if (!sdp.sdp.startsWith('v=0') || sdp.sdp.length > 64_000) {
    throw new ManualCodeError('The connection description is not valid WebRTC SDP.');
  }
}

export async function buildManualPacket(kind, sdp, identity, sessionId) {
  if (kind !== 'offer' && kind !== 'answer') throw new ManualCodeError('Unknown connection packet type.');
  if (!isSafeId(sessionId)) throw new ManualCodeError('Invalid session id.');
  if (!identity || !isValidUsername(identity.username)) throw new ManualCodeError('Invalid local identity.');
  validateSdp(kind, sdp);
  const publicKeyJwk = canonicalPublicJwk(identity.publicKeyJwk);
  const derived = await fingerprint(publicKeyJwk);
  return {
    v: 1,
    kind,
    sessionId,
    sdp: { type: kind, sdp: sdp.sdp },
    identity: {
      username: identity.username.trim(),
      usernameKey: normalizeUsername(identity.username),
      publicKeyJwk,
      fingerprint: derived,
    },
  };
}

export function assertManualPacket(packet) {
  if (!packet || typeof packet !== 'object' || Array.isArray(packet)) throw new ManualCodeError('That is not a Lantern connect code.');
  if (packet.v !== 1) throw new ManualCodeError('This connect code uses an unsupported version.');
  if (packet.kind !== 'offer' && packet.kind !== 'answer') throw new ManualCodeError('Unknown connect code type.');
  if (!isSafeId(packet.sessionId)) throw new ManualCodeError('The connect code has an invalid session id.');
  validateSdp(packet.kind, packet.sdp);
  const identity = packet.identity;
  if (!identity || typeof identity !== 'object' || !isValidUsername(identity.username)) {
    throw new ManualCodeError('The connect code has an invalid username.');
  }
  if (identity.usernameKey !== normalizeUsername(identity.username)) throw new ManualCodeError('The connect code identity is inconsistent.');
  canonicalPublicJwk(identity.publicKeyJwk);
  if (typeof identity.fingerprint !== 'string' || identity.fingerprint.length > 64) throw new ManualCodeError('The connect code fingerprint is missing.');
  return packet;
}

export async function encodeManualPacket(kind, sdp, identity, sessionId) {
  const packet = await buildManualPacket(kind, sdp, identity, sessionId);
  const json = JSON.stringify(packet);
  if (typeof CompressionStream === 'function') {
    try {
      const compressed = await deflateRaw(utf8Encode(json));
      return `${MANUAL_PREFIX}Z.${bytesToB64Url(compressed)}`;
    } catch {
      // Fall through to the uncompressed form when deflate-raw is unavailable.
    }
  }
  return `${MANUAL_PREFIX}J.${bytesToB64Url(utf8Encode(json))}`;
}

export async function decodeManualPacket(input) {
  const compact = String(input ?? '').replace(/\s+/g, '');
  if (!compact) throw new ManualCodeError('Paste a connect code or scan its QR code first.');
  if (compact.length > MAX_CODE_CHARS) throw new ManualCodeError('That connect code is too long.');
  const match = /^LC1([ZJ])\.([A-Za-z0-9_-]+)$/.exec(compact);
  if (!match) throw new ManualCodeError('That is not a valid Lantern connect code. It should start with LC1Z. or LC1J.');
  const [, encoding, payload] = match;
  let bytes;
  try {
    bytes = b64UrlToBytes(payload);
  } catch {
    throw new ManualCodeError('The connect code is corrupted or incomplete.');
  }
  if (bytes.length > MAX_JSON_BYTES) throw new ManualCodeError('That connect code is too large.');
  let jsonBytes;
  if (encoding === 'Z') {
    if (typeof DecompressionStream !== 'function') {
      throw new ManualCodeError('This browser cannot read compressed connect codes. Ask for an uncompressed code or use an up-to-date browser.');
    }
    try {
      jsonBytes = await inflateRaw(bytes);
    } catch (error) {
      if (error instanceof ManualCodeError) throw error;
      throw new ManualCodeError('The connect code is corrupted or incomplete.');
    }
  } else {
    jsonBytes = bytes;
  }
  if (jsonBytes.length > MAX_JSON_BYTES) throw new ManualCodeError('That connect code expands to too much data.');
  let packet;
  try {
    packet = JSON.parse(utf8Decode(jsonBytes));
  } catch {
    throw new ManualCodeError('The connect code is corrupted or incomplete.');
  }
  assertManualPacket(packet);
  const derived = await fingerprint(packet.identity.publicKeyJwk);
  if (derived !== packet.identity.fingerprint) throw new ManualCodeError('The identity fingerprint in this code does not match its key.');
  packet.identity.publicKeyJwk = canonicalPublicJwk(packet.identity.publicKeyJwk);
  return packet;
}
