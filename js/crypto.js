// Web Crypto primitives for Lantern Chat. No dependencies; browser + Node 20+.

const subtle = globalThis.crypto.subtle;
export const enc = new TextEncoder();
export const dec = new TextDecoder('utf-8', { fatal: true });

export const PBKDF2_ITERATIONS = 600_000;
export const PBKDF2_MIN_ITERATIONS = 10_000;
export const PBKDF2_MAX_ITERATIONS = 5_000_000;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
export const MAX_MESSAGE_LENGTH = 4000;
export const USERNAME_RE = /^[A-Za-z0-9_.-]{2,24}$/;
export const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

export class CryptoError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CryptoError';
    this.code = code;
  }
}

export function isValidUsername(value) {
  return typeof value === 'string' && USERNAME_RE.test(value.trim());
}

export function normalizeUsername(value) {
  return String(value ?? '').trim().toLowerCase();
}

export function isSafeId(value) {
  return typeof value === 'string' && ID_RE.test(value);
}

export function randomBytes(length) {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export function randomId() {
  if (typeof globalThis.crypto.randomUUID === 'function') return globalThis.crypto.randomUUID();
  return [...randomBytes(16)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function concatBytes(...parts) {
  const total = parts.reduce((sum, part) => sum + part.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

export function bytesToB64(bytes) {
  let binary = '';
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const chunk = 0x8000;
  for (let i = 0; i < view.length; i += chunk) {
    binary += String.fromCharCode(...view.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function b64ToBytes(value) {
  if (typeof value !== 'string') throw new CryptoError('BAD_ENCODING', 'Expected base64 text.');
  let binary;
  try {
    binary = atob(value);
  } catch {
    throw new CryptoError('BAD_ENCODING', 'Invalid base64 data.');
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

export function bytesToB64Url(bytes) {
  return bytesToB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function b64UrlToBytes(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value)) {
    throw new CryptoError('BAD_ENCODING', 'Invalid base64url data.');
  }
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
  return b64ToBytes(padded);
}

export function utf8Encode(value) {
  return enc.encode(String(value));
}

export function utf8Decode(bytes) {
  return dec.decode(bytes);
}

export function timingSafeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function sha256(...parts) {
  return new Uint8Array(await subtle.digest('SHA-256', concatBytes(...parts)));
}

/** Validate and reduce a public JWK to the fields that are actually part of the key. */
export function canonicalPublicJwk(jwk) {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) {
    throw new CryptoError('BAD_KEY', 'A public key is required.');
  }
  const { kty, crv, x, y } = jwk;
  if (kty !== 'EC' || crv !== 'P-256' || typeof x !== 'string' || typeof y !== 'string') {
    throw new CryptoError('BAD_KEY', 'Only ECDH P-256 public keys are supported.');
  }
  let xb;
  let yb;
  try {
    xb = b64UrlToBytes(x);
    yb = b64UrlToBytes(y);
  } catch {
    throw new CryptoError('BAD_KEY', 'The public key is malformed.');
  }
  if (xb.length !== 32 || yb.length !== 32) throw new CryptoError('BAD_KEY', 'The public key has the wrong length.');
  return { kty: 'EC', crv: 'P-256', x, y };
}

export function canonicalPublicJwkString(jwk) {
  const clean = canonicalPublicJwk(jwk);
  return JSON.stringify(clean);
}

/** Short human-comparable fingerprint: 80 bits, shown as five groups of four hex digits. */
export async function fingerprint(jwk) {
  const digest = await sha256(utf8Encode(canonicalPublicJwkString(jwk)));
  const hex = [...digest.subarray(0, 10)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  return hex.match(/.{1,4}/g).join(' ');
}

function compareStrings(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function peerEntry(peer) {
  if (!peer || typeof peer !== 'object') throw new CryptoError('BAD_PEER', 'A peer identity is required.');
  const username = normalizeUsername(peer.username);
  if (!isValidUsername(username)) throw new CryptoError('BAD_PEER', 'The peer username is invalid.');
  return { u: username, k: canonicalPublicJwk(peer.publicKeyJwk) };
}

function sortedPeers(a, b) {
  return [peerEntry(a), peerEntry(b)].sort((left, right) => {
    return compareStrings(left.u, right.u) || compareStrings(JSON.stringify(left.k), JSON.stringify(right.k));
  });
}

/** Generate a fresh ECDH P-256 identity. Private JWK is only ever persisted encrypted. */
export async function createIdentity() {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const privateKeyJwk = await subtle.exportKey('jwk', pair.privateKey);
  const publicKeyJwk = canonicalPublicJwk(await subtle.exportKey('jwk', pair.publicKey));
  return { privateKeyJwk, publicKeyJwk, fingerprint: await fingerprint(publicKeyJwk) };
}

export async function importPrivateKey(jwk) {
  return subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
}

export async function importPublicKey(jwk) {
  return subtle.importKey('jwk', canonicalPublicJwk(jwk), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
}

/**
 * PBKDF2-SHA256 (600k rounds) -> HKDF -> two domain-separated AES-256-GCM keys:
 * one for the identity vault and one for all at-rest chat records.
 */
export async function deriveVaultKeys(password, salt, iterations = PBKDF2_ITERATIONS) {
  if (typeof password !== 'string' || password.length === 0) throw new CryptoError('BAD_PASSWORD', 'A password is required.');
  if (!(salt instanceof Uint8Array) || salt.length < 16) throw new CryptoError('BAD_SALT', 'Invalid salt.');
  if (!Number.isInteger(iterations) || iterations < PBKDF2_MIN_ITERATIONS || iterations > PBKDF2_MAX_ITERATIONS) {
    throw new CryptoError('BAD_KDF', 'Unsupported key derivation parameters.');
  }
  const material = await subtle.importKey('raw', utf8Encode(password), 'PBKDF2', false, ['deriveBits']);
  const rootBits = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, material, 256));
  const root = await subtle.importKey('raw', rootBits, 'HKDF', false, ['deriveKey']);
  rootBits.fill(0);
  const derive = (info) => subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: utf8Encode('lantern-chat/local/v1'), info: utf8Encode(info) },
    root,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  return {
    vaultKey: await derive('lantern-chat/vault/v1'),
    storageKey: await derive('lantern-chat/storage/v1'),
  };
}

/** AES-256-GCM encrypt a JSON value with a fresh 12-byte IV and optional authenticated context. */
export async function sealJson(key, value, aad) {
  if (typeof aad !== 'string' || aad.length === 0) throw new CryptoError('BAD_AAD', 'Authenticated context is required.');
  const iv = randomBytes(IV_BYTES);
  const plaintext = utf8Encode(JSON.stringify(value));
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8Encode(aad), tagLength: 128 }, key, plaintext);
  return { v: 1, iv: bytesToB64(iv), ct: bytesToB64(ciphertext) };
}

export async function openJson(key, box, aad) {
  if (typeof aad !== 'string' || aad.length === 0) throw new CryptoError('BAD_AAD', 'Authenticated context is required.');
  if (!box || box.v !== 1 || typeof box.iv !== 'string' || typeof box.ct !== 'string') {
    throw new CryptoError('BAD_BOX', 'Encrypted record is malformed.');
  }
  const iv = b64ToBytes(box.iv);
  const ciphertext = b64ToBytes(box.ct);
  if (iv.length !== IV_BYTES || ciphertext.length < 16) throw new CryptoError('BAD_BOX', 'Encrypted record is malformed.');
  const plaintext = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: utf8Encode(aad), tagLength: 128 }, key, ciphertext);
  return JSON.parse(utf8Decode(plaintext));
}

/** Transcript is identical on both sides: sorted by username, then by canonical key. */
export function buildSessionTranscript(local, remote) {
  const peers = sortedPeers(local, remote);
  return JSON.stringify({ v: 1, p: 'lantern-chat/session', peers });
}

/**
 * Static ECDH (P-256) + HKDF-SHA256 bound to both usernames and public keys.
 * Returns a non-extractable AES-GCM message key, an HMAC key, and a key-confirmation tag.
 */
export async function deriveSessionKeys(identity, peer) {
  if (!identity?.privateKey) throw new CryptoError('BAD_IDENTITY', 'Unlocked identity is required.');
  const remoteEntry = peerEntry(peer);
  const localEntry = peerEntry(identity);
  if (localEntry.u === remoteEntry.u && canonicalPublicJwkString(identity.publicKeyJwk) === JSON.stringify(remoteEntry.k)) {
    throw new CryptoError('SELF', 'Cannot create a session with yourself.');
  }
  const transcript = buildSessionTranscript(identity, peer);
  const transcriptHash = await sha256(utf8Encode(transcript));
  const peerPublicKey = await importPublicKey(remoteEntry.k);
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: peerPublicKey }, identity.privateKey, 256));
  const root = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  shared.fill(0);
  const params = (info) => ({ name: 'HKDF', hash: 'SHA-256', salt: transcriptHash, info: utf8Encode(info) });
  const key = await subtle.deriveKey(params('lantern-chat/session/v1/aes-gcm-256'), root, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const confirmKey = await subtle.deriveKey(params('lantern-chat/session/v1/confirm'), root, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign', 'verify']);
  const tag = new Uint8Array(await subtle.sign('HMAC', confirmKey, utf8Encode(confirmInput(transcript))));
  return { key, confirmKey, transcript, transcriptHash: bytesToB64Url(transcriptHash), confirmation: bytesToB64Url(tag) };
}

function confirmInput(transcript) {
  return `lantern-chat/confirm/v1\n${transcript}`;
}

export async function verifySessionConfirmation(confirmKey, transcript, tag) {
  let bytes;
  try {
    bytes = b64UrlToBytes(tag);
  } catch {
    return false;
  }
  if (bytes.length !== 32) return false;
  return subtle.verify('HMAC', confirmKey, bytes, utf8Encode(confirmInput(transcript)));
}

/** AAD for each chat message; authenticates sender, recipient, message id, and envelope timestamp. */
export function buildMessageAad({ from, to, id, ts }) {
  const fromKey = normalizeUsername(from);
  const toKey = normalizeUsername(to);
  if (!isValidUsername(fromKey) || !isValidUsername(toKey)) throw new CryptoError('BAD_AAD', 'Invalid message participants.');
  if (!isSafeId(id)) throw new CryptoError('BAD_AAD', 'Invalid message id.');
  if (!Number.isSafeInteger(ts) || ts <= 0) throw new CryptoError('BAD_AAD', 'Invalid message timestamp.');
  return `lantern-chat/msg/v1|${fromKey}|${toKey}|${id}|${ts}`;
}

export async function encryptMessage(key, text, aad) {
  if (typeof text !== 'string') throw new CryptoError('BAD_MESSAGE', 'Message text is required.');
  const iv = randomBytes(IV_BYTES);
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8Encode(aad), tagLength: 128 }, key, utf8Encode(text));
  return { iv: bytesToB64(iv), ct: bytesToB64(ciphertext) };
}

export async function decryptMessage(key, packet, aad) {
  if (!packet || typeof packet.iv !== 'string' || typeof packet.ct !== 'string') {
    throw new CryptoError('BAD_PACKET', 'Encrypted message is malformed.');
  }
  const iv = b64ToBytes(packet.iv);
  const ciphertext = b64ToBytes(packet.ct);
  if (iv.length !== IV_BYTES || ciphertext.length < 16) throw new CryptoError('BAD_PACKET', 'Encrypted message is malformed.');
  const plaintext = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: utf8Encode(aad), tagLength: 128 }, key, ciphertext);
  return utf8Decode(plaintext);
}

/**
 * Order-independent 30-digit safety number for a pair of identities.
 * Both peers compute the same value; compare it in person or over a trusted channel.
 */
export async function computeSafetyNumber(peerA, peerB) {
  const peers = sortedPeers(peerA, peerB);
  let digest = await sha256(utf8Encode(`lantern-chat/safety-number/v1\n${JSON.stringify(peers)}`));
  const groups = [];
  for (let i = 0; i < 6; i += 1) {
    if (i > 0) digest = await sha256(digest);
    const word = new DataView(digest.buffer, digest.byteOffset, digest.byteLength).getUint32(0);
    groups.push(String(word % 100000).padStart(5, '0'));
  }
  return groups.join(' ');
}
