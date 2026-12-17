import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PBKDF2_ITERATIONS,
  b64ToBytes,
  b64UrlToBytes,
  buildMessageAad,
  bytesToB64,
  bytesToB64Url,
  canonicalPublicJwk,
  computeSafetyNumber,
  createIdentity,
  decryptMessage,
  deriveSessionKeys,
  deriveVaultKeys,
  encryptMessage,
  fingerprint,
  importPrivateKey,
  normalizeUsername,
  openJson,
  randomBytes,
  sealJson,
  verifySessionConfirmation,
} from '../public/js/crypto.js';
import {
  ManualCodeError,
  decodeManualPacket,
  encodeManualPacket,
} from '../public/js/manual-code.js';

const FAST = 10_000; // KDF rounds for tests; production default is asserted separately.

async function makePeer(username) {
  const created = await createIdentity();
  return {
    username,
    usernameKey: normalizeUsername(username),
    publicKeyJwk: created.publicKeyJwk,
    fingerprint: created.fingerprint,
    privateKeyJwk: created.privateKeyJwk,
    privateKey: await importPrivateKey(created.privateKeyJwk),
  };
}

test('production KDF default is 600,000 PBKDF2 rounds', () => {
  assert.equal(PBKDF2_ITERATIONS, 600_000);
});

test('base64 and base64url helpers round-trip random bytes', () => {
  const bytes = randomBytes(257);
  assert.deepEqual(b64ToBytes(bytesToB64(bytes)), bytes);
  assert.deepEqual(b64UrlToBytes(bytesToB64Url(bytes)), bytes);
  assert.throws(() => b64ToBytes('***not-base64***'));
});

test('identity generation creates canonical P-256 ECDH keys and stable fingerprints', async () => {
  const identity = await createIdentity();
  assert.deepEqual(Object.keys(identity.publicKeyJwk).sort(), ['crv', 'kty', 'x', 'y']);
  assert.equal(identity.publicKeyJwk.kty, 'EC');
  assert.equal(identity.publicKeyJwk.crv, 'P-256');
  assert.equal(identity.privateKeyJwk.d.length > 20, true);
  const fp = await fingerprint(identity.publicKeyJwk);
  assert.equal(fp, identity.fingerprint);
  assert.match(fp, /^[0-9A-F]{4}( [0-9A-F]{4}){4}$/);
  assert.deepEqual(canonicalPublicJwk({ ...identity.publicKeyJwk, key_ops: [], ext: true }), identity.publicKeyJwk);
});

test('PBKDF2 + HKDF vault keys are deterministic, domain-separated, and password-bound', async () => {
  const salt = randomBytes(16);
  const a = await deriveVaultKeys('correct horse battery staple', salt, FAST);
  const b = await deriveVaultKeys('correct horse battery staple', salt, FAST);
  const wrong = await deriveVaultKeys('correct horse battery stapler', salt, FAST);
  const payload = { secret: 'hello', nested: [1, 2, 3] };
  const sealed = await sealJson(a.vaultKey, payload, 'aad:vault');
  assert.deepEqual(await openJson(b.vaultKey, sealed, 'aad:vault'), payload);
  await assert.rejects(() => openJson(a.storageKey, sealed, 'aad:vault'), 'vault key and storage key must differ');
  await assert.rejects(() => openJson(b.vaultKey, sealed, 'aad:other'), 'AAD must be authenticated');
  await assert.rejects(() => openJson(wrong.vaultKey, sealed, 'aad:vault'), 'wrong password must fail');
  await assert.rejects(() => deriveVaultKeys('x', new Uint8Array(8), FAST));
  await assert.rejects(() => deriveVaultKeys('x', salt, 1));
});

test('AES-GCM sealJson uses a fresh 12-byte IV and detects tampering', async () => {
  const salt = randomBytes(16);
  const { storageKey } = await deriveVaultKeys('password-12345', salt, FAST);
  const one = await sealJson(storageKey, { same: true }, 'ctx');
  const two = await sealJson(storageKey, { same: true }, 'ctx');
  assert.equal(b64ToBytes(one.iv).length, 12);
  assert.notEqual(one.iv, two.iv);
  await assert.rejects(() => openJson(storageKey, { ...one, v: 2 }, 'ctx'));
  const ct = b64ToBytes(one.ct);
  ct[0] ^= 1;
  await assert.rejects(() => openJson(storageKey, { ...one, ct: bytesToB64(ct) }, 'ctx'));
});

test('ECDH session keys agree on both sides, bind usernames, and confirm key possession', async () => {
  const alice = await makePeer('Alice');
  const bob = await makePeer('bob');
  const aKeys = await deriveSessionKeys(alice, bob);
  const bKeys = await deriveSessionKeys(bob, alice);
  assert.equal(aKeys.transcript, bKeys.transcript);
  assert.equal(aKeys.transcriptHash, bKeys.transcriptHash);
  assert.equal(aKeys.confirmation, bKeys.confirmation, 'both sides prove possession with the same transcript-bound tag');
  assert.equal(await verifySessionConfirmation(bKeys.confirmKey, bKeys.transcript, aKeys.confirmation), true);
  assert.equal(await verifySessionConfirmation(aKeys.confirmKey, aKeys.transcript, bKeys.confirmation), true);
  assert.equal(await verifySessionConfirmation(bKeys.confirmKey, bKeys.transcript, `${aKeys.confirmation.slice(0, -1)}A`), false);

  const aad = buildMessageAad({ from: 'Alice', to: 'bob', id: 'msg_12345678', ts: 1700000000000 });
  const bAad = buildMessageAad({ from: 'ALICE', to: 'BOB', id: 'msg_12345678', ts: 1700000000000 });
  assert.equal(aad, bAad);
  const packet = await encryptMessage(aKeys.key, 'hello bob 👋', aad);
  assert.equal(b64ToBytes(packet.iv).length, 12);
  assert.equal(await decryptMessage(bKeys.key, packet, bAad), 'hello bob 👋');
  const packet2 = await encryptMessage(aKeys.key, 'hello bob 👋', aad);
  assert.notEqual(packet.iv, packet2.iv, 'each message needs a unique IV');
  await assert.rejects(() => decryptMessage(bKeys.key, packet, buildMessageAad({ from: 'mallory', to: 'bob', id: 'msg_12345678', ts: 1700000000000 })));
  await assert.rejects(() => decryptMessage(bKeys.key, { ...packet, ct: packet2.ct }, bAad));
});

test('session key differs if a username is substituted (transcript binding)', async () => {
  const alice = await makePeer('alice');
  const bob = await makePeer('bob');
  const bobAsMallory = { ...bob, username: 'mallory' };
  const aKeys = await deriveSessionKeys(alice, bob);
  const mKeys = await deriveSessionKeys(alice, bobAsMallory);
  const aad = buildMessageAad({ from: 'alice', to: 'bob', id: 'msg_12345678', ts: 1700000000000 });
  const packet = await encryptMessage(aKeys.key, 'secret', aad);
  await assert.rejects(() => decryptMessage(mKeys.key, packet, aad));
});

test('safety number is deterministic, order-independent, and well formatted', async () => {
  const a = await makePeer('alice');
  const b = await makePeer('bob');
  const ab = await computeSafetyNumber(a, b);
  const ba = await computeSafetyNumber({ username: 'BOB', publicKeyJwk: b.publicKeyJwk }, a);
  assert.equal(ab, ba);
  assert.match(ab, /^\d{5}( \d{5}){5}$/);
  const c = await makePeer('carol');
  assert.notEqual(await computeSafetyNumber(a, c), ab);
});

test('manual invite codes compress, decode, reject tampering, and keep identity bound', async () => {
  const alice = await makePeer('Alice');
  const sdp = {
    type: 'offer',
    sdp: 'v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n' + 'a=candidate:1 1 udp 2122260223 192.168.1.20 54321 typ host\r\n'.repeat(8),
  };
  const code = await encodeManualPacket('offer', sdp, alice, 'session_12345678');
  assert.match(code, /^LC1Z\./);
  assert.ok(code.length < JSON.stringify(sdp).length, 'compressed code should be shorter than raw SDP JSON');
  const packet = await decodeManualPacket(code);
  assert.equal(packet.kind, 'offer');
  assert.equal(packet.sdp.sdp, sdp.sdp);
  assert.equal(packet.identity.username, 'Alice');
  assert.equal(packet.identity.fingerprint, alice.fingerprint);
  assert.equal(packet.sessionId, 'session_12345678');

  // Uncompressed fallback decodes even if compression support disappears.
  const raw = `LC1J.${bytesToB64Url(new TextEncoder().encode(JSON.stringify({ ...packet, kind: 'offer', sdp })))}`;
  assert.equal((await decodeManualPacket(raw)).sessionId, 'session_12345678');

  await assert.rejects(() => decodeManualPacket('nonsense'), ManualCodeError);
  await assert.rejects(() => decodeManualPacket(`${code.slice(0, -4)}AAAA`), ManualCodeError);
  const tampered = JSON.parse(JSON.stringify(packet));
  tampered.identity.usernameKey = 'mallory';
  const tamperedCode = `LC1J.${bytesToB64Url(new TextEncoder().encode(JSON.stringify(tampered)))}`;
  await assert.rejects(() => decodeManualPacket(tamperedCode), /identity is inconsistent/);
  const badFingerprint = JSON.parse(JSON.stringify(packet));
  badFingerprint.identity.fingerprint = '0000 0000 0000 0000 0000';
  await assert.rejects(() => decodeManualPacket(`LC1J.${bytesToB64Url(new TextEncoder().encode(JSON.stringify(badFingerprint)))}`), /does not match/);
});
