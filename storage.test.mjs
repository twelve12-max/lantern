import 'fake-indexeddb/auto';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DB_NAME,
  InvalidPasswordError,
  ProfileExistsError,
  STORES,
  SecureStore,
} from '../public/js/storage.js';
import { computeSafetyNumber, randomId } from '../public/js/crypto.js';

const FAST = 10_000;

async function freshDb(name) {
  await new Promise((resolve) => {
    const req = indexedDB.deleteDatabase(name);
    req.onsuccess = req.onerror = req.onblocked = () => resolve();
  });
}

async function createProfile(store) {
  return store.createVault({ username: 'Alice', password: 'correct horse battery', iterations: FAST });
}

async function rawRows(dbName, storeName) {
  const db = await new Promise((resolve, reject) => {
    const req = indexedDB.open(dbName);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  const tx = db.transaction(storeName, 'readonly');
  const rows = await new Promise((resolve, reject) => {
    const req = tx.objectStore(storeName).getAll();
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  db.close();
  return rows;
}

test('vault creation derives keys, encrypts identity, and never stores the password or username in plaintext', async () => {
  const name = `lantern-test-${randomId()}`;
  await freshDb(name);
  const store = new SecureStore({ dbName: name });
  await store.open();
  assert.deepEqual(await store.getVaultInfo(), { exists: false });

  const identity = await store.createVault({ username: 'Alice', password: 'correct horse battery', iterations: FAST });
  assert.equal(identity.username, 'Alice');
  assert.equal(identity.usernameKey, 'alice');
  assert.match(identity.fingerprint, /^[0-9A-F]{4}( [0-9A-F]{4}){4}$/);
  assert.equal(identity.privateKey.extractable, false);
  assert.equal((await store.getVaultInfo()).exists, true);
  assert.equal((await store.getVaultInfo()).iterations, FAST);

  await assert.rejects(() => store.createVault({ username: 'Bob', password: 'another password', iterations: FAST }), ProfileExistsError);

  const vaultRows = await rawRows(name, STORES.vault);
  assert.equal(vaultRows.length, 1);
  const rawText = JSON.stringify(vaultRows);
  assert.equal(rawText.includes('correct horse battery'), false);
  assert.equal(rawText.includes('Alice'), false);
  assert.equal(/"(privateKeyJwk|publicKeyJwk|username|fingerprint|d)"/.test(rawText), false);
  assert.equal(/"(ct|iv)"/.test(rawText), true);
  assert.equal(vaultRows[0].kdf.name, 'PBKDF2');
  assert.equal(vaultRows[0].kdf.hash, 'SHA-256');

  await store.close();
  await freshDb(name);
});

test('unlock accepts the right password, rejects the wrong one, and relocks cleanly', async () => {
  const name = `lantern-test-${randomId()}`;
  await freshDb(name);
  const store = new SecureStore({ dbName: name });
  await store.open();
  const created = await createProfile(store, name);
  await store.close();

  const reopened = new SecureStore({ dbName: name });
  await reopened.open();
  await assert.rejects(() => reopened.unlock('wrong password'), InvalidPasswordError);
  assert.equal(reopened.unlocked, false);
  const unlocked = await reopened.unlock('correct horse battery');
  assert.equal(unlocked.username, created.username);
  assert.equal(unlocked.fingerprint, created.fingerprint);
  assert.equal(unlocked.publicKeyJwk.x, created.publicKeyJwk.x);
  assert.equal(reopened.unlocked, true);
  assert.equal(await computeSafetyNumber(unlocked, { username: 'bob', publicKeyJwk: created.publicKeyJwk }), await computeSafetyNumber(created, { username: 'BOB', publicKeyJwk: unlocked.publicKeyJwk }));

  reopened.lock();
  assert.equal(reopened.unlocked, false);
  await assert.rejects(() => reopened.getConversations(), /locked/i);
  await reopened.close();
  await freshDb(name);
});

test('conversations, contacts, and messages persist encrypted and survive a reload', async () => {
  const name = `lantern-test-${randomId()}`;
  await freshDb(name);
  const store = new SecureStore({ dbName: name });
  await store.open();
  await createProfile(store, name);

  const contact = {
    id: randomId(),
    username: 'Bob',
    usernameKey: 'bob',
    publicKeyJwk: null,
    fingerprint: 'AAAA BBBB CCCC DDDD EEEE',
    verified: false,
    createdAt: Date.now(),
    lastSeenAt: Date.now(),
  };
  const conversation = {
    id: randomId(),
    contactId: contact.id,
    peer: { username: 'Bob', usernameKey: 'bob', publicKeyJwk: null, fingerprint: contact.fingerprint },
    createdAt: Date.now(),
    lastMessageAt: 0,
    lastMessagePreview: '',
    lastMessageFrom: null,
    lastMessageId: null,
    unread: 0,
  };
  const message = {
    id: randomId(),
    conversationId: conversation.id,
    from: 'me',
    text: 'Top secret lunch plans at 12:30',
    ts: Date.now(),
    status: 'sent',
  };
  await store.putContact(contact);
  await store.putConversation(conversation);
  await store.putMessage(message);

  // Raw records must not contain any plaintext content or usernames.
  for (const table of [STORES.contacts, STORES.conversations, STORES.messages]) {
    const rows = await rawRows(name, table);
    assert.equal(rows.length, 1);
    const text = JSON.stringify(rows);
    assert.equal(text.includes('Top secret'), false);
    assert.equal(text.includes('Bob'), false);
    assert.equal(text.includes('bob'), false);
    assert.equal(typeof rows[0].box.ct, 'string');
    assert.equal(typeof rows[0].box.iv, 'string');
  }

  await store.close();
  const reloaded = new SecureStore({ dbName: name });
  await reloaded.open();
  await reloaded.unlock('correct horse battery');
  assert.deepEqual(await reloaded.getContacts(), [contact]);
  assert.deepEqual(await reloaded.getConversations(), [conversation]);
  assert.deepEqual(await reloaded.getMessages(conversation.id), [message]);

  // A second message sorts after the first and can be deleted without touching the other.
  const second = { ...message, id: randomId(), text: 'Second message', ts: message.ts + 1000 };
  await reloaded.putMessage(second);
  assert.deepEqual((await reloaded.getMessages(conversation.id)).map((m) => m.text), [message.text, second.text]);
  await reloaded.deleteMessage(message.id);
  assert.deepEqual((await reloaded.getMessages(conversation.id)).map((m) => m.id), [second.id]);

  await reloaded.close();
  await freshDb(name);
});

test('deleting a conversation permanently removes its conversation, messages, and contact records', async () => {
  const name = `lantern-test-${randomId()}`;
  await freshDb(name);
  const store = new SecureStore({ dbName: name });
  await store.open();
  await createProfile(store, name);
  const conversationId = randomId();
  const contactId = randomId();
  const otherConversation = randomId();
  await store.putContact({ id: contactId, username: 'Bob' });
  const conv = {
    id: conversationId,
    contactId,
    peer: { username: 'Bob', usernameKey: 'bob', publicKeyJwk: null, fingerprint: null },
    createdAt: Date.now(),
    lastMessageAt: 0,
    lastMessagePreview: '',
    lastMessageFrom: null,
    lastMessageId: null,
    unread: 0,
  };
  await store.putConversation(conv);
  await store.putConversation({ ...conv, id: otherConversation, contactId: null, peer: { ...conv.peer, username: 'Carol', usernameKey: 'carol' } });
  for (let i = 0; i < 3; i += 1) {
    await store.putMessage({ id: randomId(), conversationId, from: 'me', text: `msg ${i}`, ts: Date.now() + i, status: 'sent' });
  }
  await store.putMessage({ id: randomId(), conversationId: otherConversation, from: 'them', text: 'keep me', ts: Date.now(), status: 'received' });

  await store.deleteConversation(conversationId, contactId);
  assert.deepEqual((await store.getConversations()).map((c) => c.id), [otherConversation]);
  assert.deepEqual(await store.getContacts(), []);
  assert.deepEqual(await store.getMessages(conversationId), []);
  assert.equal((await store.getMessages(otherConversation)).length, 1);
  assert.equal((await rawRows(name, STORES.messages)).length, 1);

  await store.close();
  await freshDb(name);
});

test('erasing all data deletes the IndexedDB vault and chat records', async () => {
  const name = `lantern-test-${randomId()}`;
  await freshDb(name);
  const store = new SecureStore({ dbName: name });
  await store.open();
  await createProfile(store, name);
  await store.eraseAll();
  assert.deepEqual(await store.getVaultInfo(), { exists: false });
  assert.equal(await store.unlock('correct horse battery').then(() => 'unlocked', () => 'no-profile'), 'no-profile');
  await store.close();
  await freshDb(name);
});
