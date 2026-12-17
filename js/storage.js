// Encrypted local persistence. Every user-visible field lives inside an AES-GCM box;
// IndexedDB only sees random record ids, random conversation ids, and ciphertext.

import {
  PBKDF2_ITERATIONS,
  SALT_BYTES,
  b64ToBytes,
  bytesToB64,
  createIdentity,
  deriveVaultKeys,
  fingerprint,
  importPrivateKey,
  isSafeId,
  isValidUsername,
  normalizeUsername,
  openJson,
  randomBytes,
  randomId,
  sealJson,
} from './crypto.js';

export const DB_NAME = 'lantern-chat';
export const DB_VERSION = 2;
export const STORES = Object.freeze({
  vault: 'vault',
  conversations: 'conversations',
  messages: 'messages',
  contacts: 'contacts',
});

const VAULT_ID = 'primary';
const VAULT_AAD = 'lantern-chat/vault/v1|primary';
const recordAad = (store, id) => `lantern-chat/store/v1|${store}|${id}`;

export class InvalidPasswordError extends Error {
  constructor() {
    super('Incorrect password.');
    this.name = 'InvalidPasswordError';
    this.code = 'INVALID_PASSWORD';
  }
}

export class ProfileExistsError extends Error {
  constructor() {
    super('A local profile already exists in this browser.');
    this.name = 'ProfileExistsError';
    this.code = 'PROFILE_EXISTS';
  }
}

function requestResult(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('IndexedDB request failed.'));
  });
}

function transactionDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error('IndexedDB transaction failed.'));
    tx.onabort = () => reject(tx.error || new Error('IndexedDB transaction was aborted.'));
  });
}

function normalizeIterations(value) {
  return value === undefined ? PBKDF2_ITERATIONS : value;
}

function assertPassword(password, { forCreation = false } = {}) {
  if (typeof password !== 'string' || password.length === 0) throw new Error('Enter your password.');
  if (forCreation && (password.length < 8 || password.length > 1024)) {
    throw new Error('Password must be between 8 and 1024 characters.');
  }
}

export class SecureStore {
  #db = null;
  #key = null;
  #dbName;
  #version;
  #idb;

  constructor({ dbName = DB_NAME, version = DB_VERSION, indexedDBImpl = globalThis.indexedDB } = {}) {
    this.#dbName = dbName;
    this.#version = version;
    this.#idb = indexedDBImpl;
  }

  get unlocked() {
    return Boolean(this.#db && this.#key);
  }

  async open() {
    if (this.#db) return this;
    if (!this.#idb) throw new Error('This browser does not support IndexedDB.');
    this.#db = await new Promise((resolve, reject) => {
      const request = this.#idb.open(this.#dbName, this.#version);
      request.onupgradeneeded = () => {
        const db = request.result;
        // Clean up the prototype schema from earlier builds, if present.
        if (db.objectStoreNames.contains('records')) db.deleteObjectStore('records');
        if (!db.objectStoreNames.contains(STORES.vault)) db.createObjectStore(STORES.vault, { keyPath: 'id' });
        if (!db.objectStoreNames.contains(STORES.contacts)) db.createObjectStore(STORES.contacts, { keyPath: 'id' });
        if (!db.objectStoreNames.contains(STORES.conversations)) db.createObjectStore(STORES.conversations, { keyPath: 'id' });
        if (!db.objectStoreNames.contains(STORES.messages)) {
          const messages = db.createObjectStore(STORES.messages, { keyPath: 'id' });
          messages.createIndex('conversationId', 'conversationId', { unique: false });
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error || new Error('Could not open local storage.'));
      request.onblocked = () => reject(new Error('Local storage is blocked by another open tab.'));
    });
    return this;
  }

  lock() {
    this.#key = null;
  }

  async close() {
    this.#key = null;
    if (this.#db) {
      this.#db.close();
      this.#db = null;
    }
  }

  async eraseAll() {
    await this.close();
    await new Promise((resolve, reject) => {
      const request = this.#idb.deleteDatabase(this.#dbName);
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error || new Error('Could not erase local data.'));
      request.onblocked = () => reject(new Error('Close other Lantern tabs, then try erasing again.'));
    });
    await this.open();
  }

  #requireDb() {
    if (!this.#db) throw new Error('Local storage is not open.');
    return this.#db;
  }

  #requireKey() {
    if (!this.#key) throw new Error('Profile is locked.');
    return this.#key;
  }

  async #rawGet(store, id) {
    const db = this.#requireDb();
    const tx = db.transaction(store, 'readonly');
    const result = await requestResult(tx.objectStore(store).get(id));
    await transactionDone(tx);
    return result;
  }

  async #rawGetAll(store) {
    const db = this.#requireDb();
    const tx = db.transaction(store, 'readonly');
    const result = await requestResult(tx.objectStore(store).getAll());
    await transactionDone(tx);
    return result;
  }

  async #rawPut(store, record) {
    const db = this.#requireDb();
    const tx = db.transaction(store, 'readwrite');
    tx.objectStore(store).put(record);
    await transactionDone(tx);
  }

  async #rawDelete(store, id) {
    const db = this.#requireDb();
    const tx = db.transaction(store, 'readwrite');
    tx.objectStore(store).delete(id);
    await transactionDone(tx);
  }

  async #importVaultPayload(payload) {
    if (!payload || payload.v !== 1 || !payload.identity) throw new Error('The local identity record is damaged.');
    if (!isValidUsername(payload.username)) throw new Error('The local identity record is damaged.');
    const usernameKey = normalizeUsername(payload.username);
    if (payload.usernameKey && payload.usernameKey !== usernameKey) throw new Error('The local identity record is damaged.');
    const expectedFingerprint = await fingerprint(payload.identity.publicKeyJwk);
    if (expectedFingerprint !== payload.identity.fingerprint) throw new Error('The local identity fingerprint does not match its key.');
    const privateKey = await importPrivateKey(payload.identity.privateKeyJwk);
    return {
      username: payload.username,
      usernameKey,
      createdAt: payload.createdAt,
      publicKeyJwk: payload.identity.publicKeyJwk,
      fingerprint: expectedFingerprint,
      privateKey,
    };
  }

  /** Public metadata needed by the unlock screen. Contains no username or secrets. */
  async getVaultInfo() {
    const record = await this.#rawGet(STORES.vault, VAULT_ID);
    if (!record) return { exists: false };
    return {
      exists: true,
      iterations: record.kdf?.iterations ?? null,
      updatedAt: record.updatedAt ?? null,
    };
  }

  async createVault({ username, password, iterations = PBKDF2_ITERATIONS }) {
    await this.open();
    if (await this.#rawGet(STORES.vault, VAULT_ID)) throw new ProfileExistsError();
    if (!isValidUsername(username)) throw new Error('Username must be 2–24 characters: letters, numbers, dot, underscore, or dash.');
    assertPassword(password, { forCreation: true });
    const rounds = normalizeIterations(iterations);
    const cleanUsername = username.trim();
    const identity = await createIdentity();
    const salt = randomBytes(SALT_BYTES);
    const { vaultKey, storageKey } = await deriveVaultKeys(password, salt, rounds);
    const payload = {
      v: 1,
      username: cleanUsername,
      usernameKey: normalizeUsername(cleanUsername),
      createdAt: Date.now(),
      identity: {
        privateKeyJwk: identity.privateKeyJwk,
        publicKeyJwk: identity.publicKeyJwk,
        fingerprint: identity.fingerprint,
      },
    };
    const wrapped = await sealJson(vaultKey, payload, VAULT_AAD);
    await this.#rawPut(STORES.vault, {
      id: VAULT_ID,
      v: 1,
      kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: rounds, salt: bytesToB64(salt) },
      wrapped,
      updatedAt: Date.now(),
    });
    this.#key = storageKey;
    return this.#importVaultPayload(payload);
  }

  async unlock(password) {
    await this.open();
    const record = await this.#rawGet(STORES.vault, VAULT_ID);
    if (!record) throw new Error('No local profile exists yet.');
    assertPassword(password);
    const kdf = record.kdf;
    if (!kdf || kdf.name !== 'PBKDF2' || kdf.hash !== 'SHA-256' || typeof kdf.salt !== 'string') {
      throw new Error('The local profile record is damaged.');
    }
    const salt = b64ToBytes(kdf.salt);
    if (salt.length !== SALT_BYTES) throw new Error('The local profile record is damaged.');
    const { vaultKey, storageKey } = await deriveVaultKeys(password, salt, kdf.iterations);
    let payload;
    try {
      payload = await openJson(vaultKey, record.wrapped, VAULT_AAD);
    } catch {
      throw new InvalidPasswordError();
    }
    const identity = await this.#importVaultPayload(payload);
    this.#key = storageKey;
    return identity;
  }

  async #sealFor(store, id, value) {
    if (!isSafeId(id)) throw new Error('Invalid record id.');
    const box = await sealJson(this.#requireKey(), value, recordAad(store, id));
    return box;
  }

  async #openFor(store, id, box) {
    const value = await openJson(this.#requireKey(), box, recordAad(store, id));
    if (!value || value.id !== id) throw new Error('Encrypted record failed its integrity check.');
    return value;
  }

  // ---- Conversations -------------------------------------------------------

  async putConversation(conversation) {
    if (!conversation || !isSafeId(conversation.id)) throw new Error('Invalid conversation.');
    const box = await this.#sealFor(STORES.conversations, conversation.id, conversation);
    await this.#rawPut(STORES.conversations, { id: conversation.id, box });
  }

  async getConversations() {
    this.#requireKey();
    const rows = await this.#rawGetAll(STORES.conversations);
    const out = [];
    for (const row of rows) out.push(await this.#openFor(STORES.conversations, row.id, row.box));
    return out;
  }

  async deleteConversation(conversationId, contactId = null) {
    this.#requireKey();
    const db = this.#requireDb();
    if (!isSafeId(conversationId)) throw new Error('Invalid conversation id.');
    if (contactId !== null && contactId !== undefined && !isSafeId(contactId)) throw new Error('Invalid contact id.');
    const messages = await this.getMessages(conversationId);
    const stores = [STORES.conversations, STORES.messages];
    if (contactId) stores.push(STORES.contacts);
    const tx = db.transaction(stores, 'readwrite');
    tx.objectStore(STORES.conversations).delete(conversationId);
    const messageStore = tx.objectStore(STORES.messages);
    for (const message of messages) messageStore.delete(message.id);
    if (contactId) tx.objectStore(STORES.contacts).delete(contactId);
    await transactionDone(tx);
  }

  // ---- Messages ------------------------------------------------------------

  async putMessage(message) {
    if (!message || !isSafeId(message.id) || !isSafeId(message.conversationId)) throw new Error('Invalid message.');
    const box = await this.#sealFor(STORES.messages, message.id, message);
    await this.#rawPut(STORES.messages, { id: message.id, conversationId: message.conversationId, box });
  }

  async getMessages(conversationId) {
    this.#requireKey();
    if (!isSafeId(conversationId)) throw new Error('Invalid conversation id.');
    const db = this.#requireDb();
    const range = globalThis.IDBKeyRange.only(conversationId);
    const tx = db.transaction(STORES.messages, 'readonly');
    const rows = await requestResult(tx.objectStore(STORES.messages).index('conversationId').getAll(range));
    await transactionDone(tx);
    const out = [];
    for (const row of rows) {
      if (row.conversationId !== conversationId) throw new Error('Encrypted record failed its integrity check.');
      const value = await this.#openFor(STORES.messages, row.id, row.box);
      if (value.conversationId !== conversationId) throw new Error('Encrypted record failed its integrity check.');
      out.push(value);
    }
    out.sort((a, b) => (a.ts - b.ts) || String(a.id).localeCompare(String(b.id)));
    return out;
  }

  async deleteMessage(messageId) {
    this.#requireKey();
    if (!isSafeId(messageId)) throw new Error('Invalid message id.');
    await this.#rawDelete(STORES.messages, messageId);
  }

  // ---- Contacts ------------------------------------------------------------

  async putContact(contact) {
    if (!contact || !isSafeId(contact.id)) throw new Error('Invalid contact.');
    const box = await this.#sealFor(STORES.contacts, contact.id, contact);
    await this.#rawPut(STORES.contacts, { id: contact.id, box });
  }

  async getContacts() {
    this.#requireKey();
    const rows = await this.#rawGetAll(STORES.contacts);
    const out = [];
    for (const row of rows) out.push(await this.#openFor(STORES.contacts, row.id, row.box));
    return out;
  }

  async deleteContact(contactId) {
    this.#requireKey();
    if (!isSafeId(contactId)) throw new Error('Invalid contact id.');
    await this.#rawDelete(STORES.contacts, contactId);
  }
}

export { randomId };
