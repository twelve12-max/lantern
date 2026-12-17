// Lantern Chat UI controller: auth/unlock, encrypted local state, conversations,
// discovery presence, direct WebRTC chats, manual/QR invites, and safety verification.

import {
  MAX_MESSAGE_LENGTH,
  canonicalPublicJwkString,
  computeSafetyNumber,
  isValidUsername,
  normalizeUsername,
  randomId,
} from './crypto.js';
import { InvalidPasswordError, SecureStore } from './storage.js';
import { LocalSignaling } from './signaling.js';
import { RTCManager } from './rtc.js';
import { makeQrDataUrl, startVideoQrScanner } from './qr.js';
import {
  $, avatarColor, confirmDialog, copyToClipboard, formatDayLabel, formatSidebarTime, formatTime,
  h, icon, isSameDay, previewText, setAvatar, setButtonBusy, shortFingerprint, toast,
} from './ui.js';

// Lazy element lookup: els.registerSubmit -> #register-submit, els.manualTabHost -> #manual-tab-host.
const elementCache = new Map();
const els = new Proxy({}, {
  get(_target, prop) {
    if (typeof prop !== 'string') return undefined;
    if (!elementCache.has(prop)) {
      elementCache.set(prop, document.getElementById(prop.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`)));
    }
    return elementCache.get(prop);
  },
});

const SIGNALING_URL = `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/ws`;
const CLIENT_ID_KEY = 'lantern-client-id';
const STATUS_LABELS = { connected: 'Connected', connecting: 'Connecting', online: 'Online', offline: 'Offline' };
const EMOJI_ONLY_RE = /^(?:\p{Extended_Pictographic}|\p{Emoji_Component}|\u200d|\ufe0f|\s)+$/u;
const AUTO_RETRY_MS = 7_000;
const MOBILE_QUERY = '(max-width: 760px)';
const DIALOG_IDS = ['newChatDialog', 'manualDialog', 'scanDialog', 'verifyDialog', 'confirmDialog'];

function freshManual() {
  return { tab: 'host', offerCode: null, answerCode: null, joinPeerKey: null, busy: false };
}

const state = {
  store: null,
  identity: null,
  signaling: null,
  rtc: null,
  signalingStatus: 'idle',
  conflict: false,
  onlinePeers: new Map(),
  conversations: new Map(),
  messages: new Map(),
  contacts: new Map(),
  contactByPeer: new Map(),
  messageById: new Map(),
  pendingDeliveries: new Set(),
  activeConvId: null,
  autoTimer: null,
  autoAttempts: new Map(),
  autoFailures: new Map(),
  safetyCache: new Map(),
  verifyConvId: null,
  manual: freshManual(),
  scan: { stop: null, stream: null, onCode: null },
  sendPending: false,
  lastError: new Map(),
};

// ── Small helpers ─────────────────────────────────────────────────────────

function getActiveConv() {
  return state.activeConvId ? state.conversations.get(state.activeConvId) || null : null;
}

function findConversationByPeer(peerKey) {
  for (const conv of state.conversations.values()) if (conv.peerKey === peerKey) return conv;
  return null;
}

function sortMessages(a, b) {
  return (a.ts - b.ts) || String(a.id).localeCompare(String(b.id));
}

function isMobileLayout() {
  return window.matchMedia(MOBILE_QUERY).matches;
}

function isChatVisible(convId) {
  if (document.visibilityState !== 'visible') return false;
  if (state.activeConvId !== convId) return false;
  if (!els.appView || els.appView.hidden) return false;
  return !isMobileLayout() || els.appView.classList.contains('has-chat');
}

function makeAvatar(username, extraClass = '') {
  const node = document.createElement('div');
  setAvatar(node, username);
  if (extraClass) node.classList.add(...extraClass.split(/\s+/).filter(Boolean));
  node.setAttribute('aria-hidden', 'true');
  return node;
}

function isEmojiOnly(text) {
  const trimmed = String(text || '').trim();
  if (!trimmed || [...trimmed].length > 12) return false;
  return /\p{Extended_Pictographic}/u.test(trimmed) && EMOJI_ONLY_RE.test(trimmed);
}

function keysEqual(a, b) {
  if (!a || !b) return false;
  try {
    return canonicalPublicJwkString(a) === canonicalPublicJwkString(b);
  } catch {
    return false;
  }
}

function peerStatus(peerKey) {
  const rtcState = state.rtc?.getPeerState(peerKey) || 'offline';
  if (rtcState === 'connected' || rtcState === 'connecting') return rtcState;
  return state.onlinePeers.has(peerKey) ? 'online' : 'offline';
}

function getClientId() {
  try {
    const existing = sessionStorage.getItem(CLIENT_ID_KEY);
    if (existing && /^[A-Za-z0-9_-]{8,64}$/.test(existing)) return existing;
    const id = randomId();
    sessionStorage.setItem(CLIENT_ID_KEY, id);
    return id;
  } catch {
    return randomId();
  }
}

// ── Authentication screens ────────────────────────────────────────────────

function showAuthPanel(which) {
  els.authView.hidden = false;
  els.appView.hidden = true;
  els.authRegister.hidden = which !== 'register';
  els.authUnlock.hidden = which !== 'unlock';
  els.authFatal.hidden = which !== 'fatal';
  if (which === 'register') setTimeout(() => els.regUsername?.focus(), 30);
  if (which === 'unlock') setTimeout(() => els.unlockPassword?.focus(), 30);
}

function showFatal(message) {
  if (message) els.authFatalText.textContent = message;
  showAuthPanel('fatal');
}

function setFormError(element, message) {
  if (!element) return;
  element.textContent = message || '';
  element.hidden = !message;
}

function describeAuthError(error) {
  if (error instanceof InvalidPasswordError) return 'Incorrect password. Try again.';
  return error?.message || 'Something went wrong. Please try again.';
}

async function onRegisterSubmit(event) {
  event.preventDefault();
  setFormError(els.registerError, '');
  const username = els.regUsername.value.trim();
  const password = els.regPassword.value;
  const confirm = els.regConfirm.value;
  if (!isValidUsername(username)) {
    setFormError(els.registerError, 'Username must be 2–24 characters: letters, numbers, dot, underscore, or dash.');
    els.regUsername.focus();
    return;
  }
  if (password.length < 8) {
    setFormError(els.registerError, 'Password must be at least 8 characters.');
    els.regPassword.focus();
    return;
  }
  if (password !== confirm) {
    setFormError(els.registerError, 'Passwords do not match.');
    els.regConfirm.focus();
    return;
  }
  setButtonBusy(els.registerSubmit, true, 'Creating encrypted profile…');
  try {
    const identity = await state.store.createVault({ username, password });
    els.registerForm.reset();
    await enterApp(identity);
  } catch (error) {
    setFormError(els.registerError, describeAuthError(error));
  } finally {
    setButtonBusy(els.registerSubmit, false);
  }
}

async function onUnlockSubmit(event) {
  event.preventDefault();
  setFormError(els.unlockError, '');
  const password = els.unlockPassword.value;
  if (!password) {
    setFormError(els.unlockError, 'Enter your password.');
    els.unlockPassword.focus();
    return;
  }
  setButtonBusy(els.unlockSubmit, true, 'Unlocking…');
  try {
    const identity = await state.store.unlock(password);
    els.unlockForm.reset();
    await enterApp(identity);
  } catch (error) {
    setFormError(els.unlockError, describeAuthError(error));
    els.unlockPassword.select();
  } finally {
    setButtonBusy(els.unlockSubmit, false);
  }
}

async function onEraseProfile() {
  const ok = await confirmDialog({
    title: 'Erase local profile?',
    message: 'This permanently deletes your identity, contacts, and every encrypted message stored in this browser. It cannot be undone.',
    confirmLabel: 'Erase everything',
    cancelLabel: 'Keep my profile',
    danger: true,
  });
  if (!ok) return;
  try {
    await state.store.eraseAll();
    setFormError(els.unlockError, '');
    els.unlockForm.reset();
    showAuthPanel('register');
    toast('Local profile erased.', 'success');
  } catch (error) {
    setFormError(els.unlockError, error?.message || 'Could not erase local data.');
  }
}

// ── Session lifecycle ─────────────────────────────────────────────────────

function clearDataMaps() {
  state.conversations.clear();
  state.messages.clear();
  state.contacts.clear();
  state.contactByPeer.clear();
  state.messageById.clear();
  state.pendingDeliveries.clear();
  state.activeConvId = null;
  state.onlinePeers.clear();
  state.autoAttempts.clear();
  state.autoFailures.clear();
  state.safetyCache.clear();
  state.lastError.clear();
  state.verifyConvId = null;
  state.sendPending = false;
  state.manual = freshManual();
  state.verifyConvId = null;
}

async function loadLocalData() {
  clearDataMaps();
  const store = state.store;
  const [rawContacts, rawConversations] = await Promise.all([store.getContacts(), store.getConversations()]);
  const now = Date.now();

  for (const raw of rawContacts) {
    if (!raw || typeof raw !== 'object') continue;
    const peerKey = normalizeUsername(raw.peerKey || raw.username);
    if (!isValidUsername(peerKey)) continue;
    const contact = {
      id: raw.id,
      peerKey,
      username: typeof raw.username === 'string' && raw.username.trim() ? raw.username.trim() : peerKey,
      publicKeyJwk: raw.publicKeyJwk || null,
      fingerprint: typeof raw.fingerprint === 'string' ? raw.fingerprint : '',
      verified: Boolean(raw.verified),
      verifiedAt: raw.verifiedAt || null,
      verifiedSafetyNumber: raw.verifiedSafetyNumber || null,
      createdAt: raw.createdAt || now,
      updatedAt: raw.updatedAt || raw.createdAt || now,
    };
    state.contacts.set(contact.id, contact);
    state.contactByPeer.set(peerKey, contact);
  }

  for (const raw of rawConversations) {
    if (!raw || typeof raw !== 'object' || !raw.id) continue;
    const peerKey = normalizeUsername(raw.peerKey || raw.peerUsername);
    if (!isValidUsername(peerKey)) continue;
    const conversation = {
      ...raw,
      contactId: raw.contactId || null,
      peerKey,
      peerUsername: typeof raw.peerUsername === 'string' && raw.peerUsername.trim() ? raw.peerUsername.trim() : peerKey,
      peerPublicKeyJwk: raw.peerPublicKeyJwk || null,
      peerFingerprint: typeof raw.peerFingerprint === 'string' ? raw.peerFingerprint : '',
      createdAt: raw.createdAt || now,
      updatedAt: raw.updatedAt || raw.createdAt || now,
      lastMessageAt: Number.isFinite(raw.lastMessageAt) ? raw.lastMessageAt : 0,
      lastMessageText: typeof raw.lastMessageText === 'string' ? raw.lastMessageText : '',
      lastMessageFrom: raw.lastMessageFrom === 'me' || raw.lastMessageFrom === 'them' ? raw.lastMessageFrom : null,
      lastMessageId: raw.lastMessageId || null,
      unreadCount: Number.isFinite(raw.unreadCount) && raw.unreadCount > 0 ? raw.unreadCount : 0,
    };
    let contact = state.contactByPeer.get(peerKey) || state.contacts.get(conversation.contactId) || null;
    if (!contact) {
      // Heal a conversation whose contact record is missing.
      contact = {
        id: randomId(),
        peerKey,
        username: conversation.peerUsername,
        publicKeyJwk: conversation.peerPublicKeyJwk || null,
        fingerprint: conversation.peerFingerprint || '',
        verified: false,
        verifiedAt: null,
        verifiedSafetyNumber: null,
        createdAt: conversation.createdAt,
        updatedAt: now,
      };
      await store.putContact(contact);
      state.contacts.set(contact.id, contact);
      state.contactByPeer.set(peerKey, contact);
    }
    let changed = false;
    if (conversation.contactId !== contact.id) { conversation.contactId = contact.id; changed = true; }
    if (!conversation.peerFingerprint && contact.fingerprint) { conversation.peerFingerprint = contact.fingerprint; changed = true; }
    if (!conversation.peerPublicKeyJwk && contact.publicKeyJwk) { conversation.peerPublicKeyJwk = contact.publicKeyJwk; changed = true; }
    if (changed) {
      conversation.updatedAt = now;
      await store.putConversation(conversation);
    }
    state.conversations.set(conversation.id, conversation);
  }

  for (const conversation of state.conversations.values()) {
    const rawMessages = await store.getMessages(conversation.id);
    const list = [];
    for (const raw of rawMessages) {
      if (!raw || typeof raw !== 'object' || !raw.id) continue;
      const message = {
        id: raw.id,
        conversationId: conversation.id,
        from: raw.from === 'me' ? 'me' : 'them',
        text: typeof raw.text === 'string' ? raw.text : '',
        ts: Number.isFinite(raw.ts) ? raw.ts : now,
        status: raw.status === 'delivered' ? 'delivered' : 'sent',
      };
      list.push(message);
      state.messageById.set(message.id, message);
    }
    list.sort(sortMessages);
    state.messages.set(conversation.id, list);
    const last = list[list.length - 1] || null;
    let changed = false;
    if (last) {
      if (conversation.lastMessageId !== last.id || conversation.lastMessageText !== last.text || conversation.lastMessageFrom !== last.from || conversation.lastMessageAt !== last.ts) {
        conversation.lastMessageId = last.id;
        conversation.lastMessageText = last.text;
        conversation.lastMessageFrom = last.from;
        conversation.lastMessageAt = last.ts;
        changed = true;
      }
    } else if (conversation.lastMessageId || conversation.lastMessageText || conversation.lastMessageAt) {
      conversation.lastMessageId = null;
      conversation.lastMessageText = '';
      conversation.lastMessageFrom = null;
      conversation.lastMessageAt = 0;
      changed = true;
    }
    if (changed) {
      conversation.updatedAt = now;
      await store.putConversation(conversation);
    }
  }

  // Drop contacts that are no longer attached to any conversation.
  const usedContactIds = new Set([...state.conversations.values()].map((conv) => conv.contactId));
  for (const [id, contact] of [...state.contacts]) {
    if (usedContactIds.has(id)) continue;
    try { await store.deleteContact(id); } catch { /* Orphan cleanup is best-effort. */ }
    state.contacts.delete(id);
    if (state.contactByPeer.get(contact.peerKey)?.id === id) state.contactByPeer.delete(contact.peerKey);
  }
}

async function enterApp(identity) {
  state.identity = identity;
  els.authView.hidden = true;
  els.appView.hidden = false;
  state.activeConvId = null;
  els.appView.classList.remove('has-chat');
  els.meName.textContent = identity.username;
  els.meName.title = `@${identity.username} · ${identity.fingerprint}`;
  setAvatar(els.meAvatar, identity.username);
  els.meAvatar.classList.add('avatar-md');

  try {
    await loadLocalData();
    initializeRealtime();
    renderDiscovery();
    renderSidebar();
    renderChat();
    updateTitle();
  } catch (error) {
    teardownRealtime();
    resetSessionState();
    showAuthPanel('unlock');
    toast(`Could not open your local chats: ${error?.message || 'unknown error'}`, 'error', 6500);
  }
}

function teardownRealtime() {
  clearTimeout(state.autoTimer);
  state.autoTimer = null;
  if (state.rtc) {
    state.rtc.destroy();
    state.rtc = null;
  }
  if (state.signaling) {
    state.signaling.stop();
    state.signaling = null;
  }
  state.onlinePeers.clear();
}

function closeAllDialogs() {
  for (const name of DIALOG_IDS) {
    const dialog = els[name];
    if (dialog?.open) dialog.close();
  }
}

function resetSessionState() {
  closeAllDialogs();
  state.store?.lock();
  state.identity = null;
  state.signaling = null;
  state.rtc = null;
  state.signalingStatus = 'idle';
  state.conflict = false;
  clearDataMaps();
  stopScanner();
  state.scan.onCode = null;

  els.appView.classList.remove('has-chat');
  els.appView.hidden = true;
  els.authView.hidden = false;
  els.convList.replaceChildren();
  els.messages.replaceChildren();
  els.chatBanner.replaceChildren();
  els.chatBanner.hidden = true;
  els.chatEmpty.hidden = false;
  els.chatView.hidden = true;
  els.composer.classList.remove('is-disabled');
  els.messageInput.value = '';
  els.messageInput.style.height = '';
  els.messageInput.style.overflowY = '';
  els.messageInput.placeholder = 'Message';
  els.sendBtn.disabled = true;
  els.convSearch.value = '';
  els.meName.textContent = '…';
  els.meName.removeAttribute('title');
  setAvatar(els.meAvatar, '?');
  els.meAvatar.classList.add('avatar-md');
  setAvatar(els.chatAvatar, '??');
  els.chatAvatar.classList.add('avatar-md');
  els.manualStatus.hidden = true;
  els.manualStatus.removeAttribute('data-type');
  document.title = 'Lantern';
}

function lockApp() {
  closeAllDialogs();
  teardownRealtime();
  resetSessionState();
  showAuthPanel('unlock');
  toast('Profile locked.', 'success', 2400);
}

// ── Realtime wiring ───────────────────────────────────────────────────────

function initializeRealtime() {
  if (typeof globalThis.RTCPeerConnection !== 'function') {
    toast('WebRTC is not available in this browser, so chats cannot connect here.', 'error', 6500);
  }
  const signaling = new LocalSignaling({
    url: SIGNALING_URL,
    identity: state.identity,
    clientId: getClientId(),
  });
  state.signaling = signaling;
  state.signalingStatus = 'idle';
  state.conflict = false;
  wireSignaling(signaling);

  state.rtc = new RTCManager({
    identity: state.identity,
    signaling,
    verifyIdentity: verifyPeerIdentity,
    isKnownPeer: async (peerKey) => state.contactByPeer.has(peerKey),
  });
  wireRtc(state.rtc);
  signaling.start();
}

function refreshFromNetworkChange() {
  if (!state.identity) return;
  renderDiscovery();
  renderSidebar();
  renderChatChrome();
  updateTitle();
  if (els.newChatDialog?.open) renderPeerList();
}

function wireSignaling(signaling) {
  signaling.on('status', (status) => {
    state.signalingStatus = status;
    if (status === 'online') state.conflict = false;
    if (status !== 'online') state.onlinePeers.clear();
    refreshFromNetworkChange();
  });
  signaling.on('registered', () => {
    state.conflict = false;
    refreshFromNetworkChange();
  });
  signaling.on('presence', (peers) => {
    const next = new Map();
    for (const peer of Array.isArray(peers) ? peers : []) {
      if (peer?.key) next.set(peer.key, peer);
    }
    for (const key of next.keys()) {
      if (!state.onlinePeers.has(key)) {
        state.autoFailures.delete(key);
        state.autoAttempts.delete(key);
      }
    }
    for (const key of [...state.autoFailures.keys()]) {
      if (!next.has(key)) state.autoFailures.delete(key);
    }
    state.onlinePeers = next;
    refreshFromNetworkChange();
    scheduleAutoConnect();
  });
  signaling.on('conflict', () => {
    if (!state.identity) return;
    state.conflict = true;
    state.onlinePeers.clear();
    toast(`@${state.identity.username} is already active in another tab or window. Close the other one, or click the status pill to take over here.`, 'error', 7000);
    refreshFromNetworkChange();
  });
  signaling.on('error', (message) => {
    if (!state.identity) return;
    if (message?.code === 'USERNAME_TAKEN') return;
    toast(message?.message || 'Local discovery reported an error.', 'error', 5200);
  });
}

function verifyPeerIdentity(peer) {
  const peerKey = normalizeUsername(peer?.usernameKey || peer?.username);
  const contact = state.contactByPeer.get(peerKey);
  if (!contact) return true; // Trust on first use; the connected handler stores the key.
  if (contact.fingerprint && peer.fingerprint && contact.fingerprint !== peer.fingerprint) return false;
  if (contact.publicKeyJwk) return keysEqual(contact.publicKeyJwk, peer.publicKeyJwk);
  return true; // We only knew the presence fingerprint until now.
}

async function ensureContactAndConversation(peer, peerKey) {
  const key = normalizeUsername(peerKey || peer?.username);
  const username = String(peer?.username || key).trim();
  const now = Date.now();
  const incomingKey = peer?.publicKeyJwk || null;
  const incomingFingerprint = typeof peer?.fingerprint === 'string' ? peer.fingerprint : '';

  let contact = state.contactByPeer.get(key) || null;
  if (!contact) {
    contact = {
      id: randomId(),
      peerKey: key,
      username,
      publicKeyJwk: incomingKey,
      fingerprint: incomingFingerprint,
      verified: false,
      verifiedAt: null,
      verifiedSafetyNumber: null,
      createdAt: now,
      updatedAt: now,
    };
    await state.store.putContact(contact);
    state.contacts.set(contact.id, contact);
    state.contactByPeer.set(key, contact);
  } else {
    let changed = false;
    if (incomingKey) {
      if (!contact.publicKeyJwk) {
        contact.publicKeyJwk = incomingKey;
        changed = true;
      } else if (!keysEqual(contact.publicKeyJwk, incomingKey)) {
        contact.publicKeyJwk = incomingKey;
        contact.verified = false;
        contact.verifiedAt = null;
        contact.verifiedSafetyNumber = null;
        changed = true;
      }
      if (incomingFingerprint && contact.fingerprint !== incomingFingerprint) {
        contact.fingerprint = incomingFingerprint;
        changed = true;
      }
    } else if (!contact.fingerprint && incomingFingerprint) {
      contact.fingerprint = incomingFingerprint;
      changed = true;
    }
    if (contact.username !== username) {
      contact.username = username;
      changed = true;
    }
    if (changed) {
      contact.updatedAt = now;
      await state.store.putContact(contact);
    }
  }

  let conversation = findConversationByPeer(key);
  if (!conversation) {
    conversation = {
      id: randomId(),
      contactId: contact.id,
      peerKey: key,
      peerUsername: username,
      peerPublicKeyJwk: incomingKey,
      peerFingerprint: contact.fingerprint || incomingFingerprint,
      createdAt: now,
      updatedAt: now,
      lastMessageAt: 0,
      lastMessageText: '',
      lastMessageFrom: null,
      lastMessageId: null,
      unreadCount: 0,
    };
    await state.store.putConversation(conversation);
    state.conversations.set(conversation.id, conversation);
    state.messages.set(conversation.id, []);
  } else {
    let changed = false;
    if (conversation.contactId !== contact.id) { conversation.contactId = contact.id; changed = true; }
    if (conversation.peerUsername !== username) { conversation.peerUsername = username; changed = true; }
    if (incomingKey && !keysEqual(conversation.peerPublicKeyJwk, incomingKey)) {
      conversation.peerPublicKeyJwk = incomingKey;
      changed = true;
    }
    if (contact.fingerprint && conversation.peerFingerprint !== contact.fingerprint) {
      conversation.peerFingerprint = contact.fingerprint;
      changed = true;
    }
    if (changed) {
      conversation.updatedAt = now;
      await state.store.putConversation(conversation);
    }
  }
  return { contact, conversation };
}

function wireRtc(rtc) {
  rtc.on('state', ({ peerKey, state: linkState }) => {
    if (!state.identity) return;
    const active = getActiveConv();
    if (active?.peerKey === peerKey) renderChatChrome();
    renderSidebar();
    if (linkState === 'offline' && state.signaling?.online) scheduleAutoConnect(1200);
  });
  rtc.on('connected', async (detail) => {
    if (!state.identity) return;
    await handleConnected(detail);
  });
  rtc.on('message', async (detail) => {
    if (!state.identity) return;
    await handleIncomingMessage(detail);
  });
  rtc.on('delivery', async (detail) => {
    if (!state.identity) return;
    await handleDelivery(detail);
  });
  rtc.on('disconnected', ({ peerKey }) => {
    if (!state.identity) return;
    const active = getActiveConv();
    if (active?.peerKey === peerKey) renderChatChrome();
    renderSidebar();
  });
  rtc.on('error', (detail) => {
    handleRtcError(detail);
  });
}

async function handleConnected({ peerKey, peer, manual }) {
  const { conversation } = await ensureContactAndConversation(peer, peerKey);
  state.autoAttempts.delete(peerKey);
  state.autoFailures.delete(peerKey);
  state.lastError.clear();
  if (manual || !state.activeConvId) {
    await selectConversation(conversation.id);
  } else {
    renderSidebar();
    if (state.activeConvId === conversation.id) renderChatChrome();
  }
  if (els.manualDialog?.open) {
    setManualStatus('success', `Connected to @${peer.username}. Opening your chat…`);
    setTimeout(() => {
      if (els.manualDialog?.open) els.manualDialog.close();
    }, 900);
  }
  toast(`Connected to @${peer.username}.`, 'success', 2800);
}

async function handleIncomingMessage({ peerKey, peer, id, text }) {
  if (state.messageById.has(id)) return;
  const { conversation } = await ensureContactAndConversation(peer, peerKey);
  const now = Date.now();
  const message = {
    id,
    conversationId: conversation.id,
    from: 'them',
    text,
    ts: now,
    status: 'delivered',
  };
  const visible = isChatVisible(conversation.id);
  const nextUnread = visible ? 0 : (conversation.unreadCount || 0) + 1;

  await state.store.putMessage(message);
  const list = state.messages.get(conversation.id) || [];
  list.push(message);
  list.sort(sortMessages);
  state.messages.set(conversation.id, list);
  state.messageById.set(message.id, message);

  conversation.lastMessageId = message.id;
  conversation.lastMessageText = text;
  conversation.lastMessageFrom = 'them';
  conversation.lastMessageAt = now;
  conversation.unreadCount = nextUnread;
  conversation.updatedAt = now;
  await state.store.putConversation(conversation);

  renderSidebar();
  if (state.activeConvId === conversation.id) renderMessages();
  updateTitle();
}

async function handleDelivery({ id }) {
  const message = state.messageById.get(id);
  if (!message) {
    // The acknowledgment can beat local persistence of the outgoing message. Remember it
    // briefly; sendCurrentMessage applies it as soon as the message has been stored.
    if (state.pendingDeliveries.size < 1000) state.pendingDeliveries.add(id);
    return;
  }
  if (message.from !== 'me' || message.status === 'delivered') return;
  const updated = { ...message, status: 'delivered' };
  await state.store.putMessage(updated);
  message.status = 'delivered';
  updateMessageStatusDom(message);
}

function handleRtcError(detail) {
  if (!state.identity) return;
  const message = detail?.message || 'The connection failed.';
  const key = `${detail?.code || 'ERROR'}|${message}`;
  const now = Date.now();
  const last = state.lastError.get(key) || 0;
  if (now - last > 5000) {
    state.lastError.set(key, now);
    toast(message, 'error', 5600);
  }
  if (detail?.peerKey) {
    const active = getActiveConv();
    if (active?.peerKey === detail.peerKey) renderChatChrome();
    renderSidebar();
  }
}

// ── Automatic reconnects for existing chats ───────────────────────────────

function scheduleAutoConnect(delay = 200) {
  clearTimeout(state.autoTimer);
  state.autoTimer = setTimeout(() => {
    state.autoTimer = null;
    runAutoConnect();
  }, Math.max(0, delay));
}

function runAutoConnect() {
  if (!state.identity || !state.rtc || !state.signaling?.online) return;
  const now = Date.now();
  let nextAt = Infinity;
  for (const conv of state.conversations.values()) {
    const peerKey = conv.peerKey;
    // Protocol rule: only the lexicographically smaller username creates offers.
    if (state.identity.usernameKey >= peerKey) continue;
    if (!state.onlinePeers.has(peerKey)) continue;
    if (state.rtc.isBlocked(peerKey)) continue;
    if (state.rtc.getPeerState(peerKey) !== 'offline') continue;
    const failures = state.autoFailures.get(peerKey) || 0;
    if (failures >= 3) continue;
    const wait = AUTO_RETRY_MS * (failures + 1);
    const last = state.autoAttempts.get(peerKey) || 0;
    if (now - last < wait) {
      nextAt = Math.min(nextAt, last + wait);
      continue;
    }
    state.autoAttempts.set(peerKey, now);
    state.autoFailures.set(peerKey, failures + 1);
    state.rtc.requestConnection({ key: peerKey, username: conv.peerUsername }, { fresh: false }).catch(() => {});
  }
  if (nextAt !== Infinity) scheduleAutoConnect(Math.max(250, nextAt - Date.now() + 120));
}

// ── Conversation actions ──────────────────────────────────────────────────

async function selectConversation(id, { focusComposer = false } = {}) {
  const conv = state.conversations.get(id);
  if (!conv || !state.identity) return;
  if (state.activeConvId === id && els.appView.classList.contains('has-chat')) {
    if (focusComposer && peerStatus(conv.peerKey) === 'connected') els.messageInput.focus();
    return;
  }
  state.activeConvId = id;
  els.appView.classList.add('has-chat');
  if (conv.unreadCount > 0) {
    const previous = conv.unreadCount;
    conv.unreadCount = 0;
    conv.updatedAt = Date.now();
    try {
      await state.store.putConversation(conv);
    } catch {
      conv.unreadCount = previous;
      toast('Could not save the read state.', 'error');
    }
  }
  renderSidebar();
  renderChat();
  updateTitle();
  if (focusComposer && peerStatus(conv.peerKey) === 'connected') els.messageInput.focus();
}

function markActiveRead() {
  const conv = getActiveConv();
  if (!conv || conv.unreadCount <= 0 || !isChatVisible(conv.id)) return;
  const previous = conv.unreadCount;
  conv.unreadCount = 0;
  conv.updatedAt = Date.now();
  renderSidebar();
  updateTitle();
  state.store.putConversation(conv).catch(() => {
    conv.unreadCount = previous;
    renderSidebar();
    updateTitle();
    toast('Could not save the read state.', 'error');
  });
}

function goBackToList() {
  els.appView.classList.remove('has-chat');
  renderSidebar();
  updateTitle();
}

async function connectToConversation(conv, { fresh = false, announce = true } = {}) {
  if (!state.rtc || !conv) return false;
  if (!state.onlinePeers.has(conv.peerKey) && state.rtc.getPeerState(conv.peerKey) === 'offline') {
    if (announce) toast(`@${conv.peerUsername} is not online on this Wi-Fi. Use a manual or QR invite instead.`, 'info', 4400);
    return false;
  }
  state.autoAttempts.delete(conv.peerKey);
  state.autoFailures.delete(conv.peerKey);
  const peer = state.onlinePeers.get(conv.peerKey) || { key: conv.peerKey, username: conv.peerUsername };
  try {
    await state.rtc.requestConnection(peer, { fresh });
    return true;
  } catch (error) {
    toast(error?.message || 'Could not start the connection.', 'error');
    return false;
  }
}

async function startChatWithPeer(peer) {
  if (!peer?.key || !state.identity) return;
  if (state.rtc?.isBlocked(peer.key)) {
    toast(`Connection to @${peer.username} is blocked because the safety number changed. Delete that chat to reset trust.`, 'error', 5600);
    return;
  }
  const existing = findConversationByPeer(peer.key);
  if (existing) {
    if (els.newChatDialog.open) els.newChatDialog.close();
    await selectConversation(existing.id, { focusComposer: true });
    await connectToConversation(existing, { fresh: true, announce: false });
    return;
  }

  const now = Date.now();
  const contact = {
    id: randomId(),
    peerKey: peer.key,
    username: peer.username,
    publicKeyJwk: null,
    fingerprint: peer.fingerprint || '',
    verified: false,
    verifiedAt: null,
    verifiedSafetyNumber: null,
    createdAt: now,
    updatedAt: now,
  };
  const conversation = {
    id: randomId(),
    contactId: contact.id,
    peerKey: peer.key,
    peerUsername: peer.username,
    peerPublicKeyJwk: null,
    peerFingerprint: peer.fingerprint || '',
    createdAt: now,
    updatedAt: now,
    lastMessageAt: 0,
    lastMessageText: '',
    lastMessageFrom: null,
    lastMessageId: null,
    unreadCount: 0,
  };
  let contactSaved = false;
  try {
    await state.store.putContact(contact);
    contactSaved = true;
    await state.store.putConversation(conversation);
  } catch (error) {
    if (contactSaved) {
      try { await state.store.deleteContact(contact.id); } catch { /* best-effort rollback */ }
    }
    toast(`Could not start a chat with @${peer.username}: ${error?.message || 'storage error'}`, 'error', 5600);
    return;
  }
  state.contacts.set(contact.id, contact);
  state.contactByPeer.set(peer.key, contact);
  state.conversations.set(conversation.id, conversation);
  state.messages.set(conversation.id, []);
  if (els.newChatDialog.open) els.newChatDialog.close();
  await selectConversation(conversation.id, { focusComposer: true });
  await connectToConversation(conversation, { fresh: true, announce: false });
}

async function sendCurrentMessage() {
  if (state.sendPending) return;
  const conv = getActiveConv();
  if (!conv || !state.rtc) return;
  const input = els.messageInput;
  const text = input.value.trim();
  if (!text) return;
  const blocked = state.rtc.isBlocked(conv.peerKey);
  if (peerStatus(conv.peerKey) !== 'connected' || blocked) {
    toast(blocked ? 'Connection blocked because the safety number changed.' : `Not connected to @${conv.peerUsername}.`, 'error');
    return;
  }
  if (text.length > MAX_MESSAGE_LENGTH) {
    toast(`Messages are limited to ${MAX_MESSAGE_LENGTH} characters.`, 'error');
    return;
  }
  state.sendPending = true;
  updateComposer(conv, peerStatus(conv.peerKey), blocked);
  let sentOk = false;
  try {
    const sent = await state.rtc.sendMessage(conv.peerKey, text);
    sentOk = true;
    if (!state.conversations.has(conv.id)) return;
    const message = {
      id: sent.id,
      conversationId: conv.id,
      from: 'me',
      text,
      ts: sent.ts,
      status: sent.status === 'delivered' ? 'delivered' : 'sent',
    };
    await state.store.putMessage(message);
    state.messageById.set(message.id, message);
    if (state.pendingDeliveries.has(message.id)) {
      state.pendingDeliveries.delete(message.id);
      try {
        const delivered = { ...message, status: 'delivered' };
        await state.store.putMessage(delivered);
        message.status = 'delivered';
      } catch { /* The next status update will reconcile if storage recovers. */ }
    }
    const list = state.messages.get(conv.id) || [];
    list.push(message);
    list.sort(sortMessages);
    state.messages.set(conv.id, list);
    conv.lastMessageId = message.id;
    conv.lastMessageText = text;
    conv.lastMessageFrom = 'me';
    conv.lastMessageAt = message.ts;
    conv.updatedAt = Date.now();
    await state.store.putConversation(conv);
    if (state.activeConvId === conv.id) {
      input.value = '';
      autoResizeComposer();
      renderMessages();
    }
    renderSidebar();
    updateTitle();
  } catch (error) {
    if (sentOk) toast('Message was sent, but it could not be saved on this device.', 'error', 5400);
    else toast(error?.message || 'Message could not be sent. Keep it and try again when connected.', 'error', 5400);
  } finally {
    state.sendPending = false;
    const active = getActiveConv();
    if (active) updateComposer(active, peerStatus(active.peerKey), Boolean(state.rtc?.isBlocked(active.peerKey)));
    if (state.activeConvId === conv.id) input.focus();
  }
}

async function deleteMessageById(messageId) {
  const conv = getActiveConv();
  if (!conv) return;
  const list = state.messages.get(conv.id);
  if (!list) return;
  const index = list.findIndex((message) => message.id === messageId);
  if (index < 0) return;
  const [removed] = list.splice(index, 1);
  state.messageById.delete(removed.id);
  try {
    await state.store.deleteMessage(removed.id);
  } catch {
    list.splice(index, 0, removed);
    state.messageById.set(removed.id, removed);
    toast('Could not delete the message.', 'error');
    return;
  }
  if (conv.lastMessageId === removed.id) {
    const last = list[list.length - 1] || null;
    conv.lastMessageId = last?.id || null;
    conv.lastMessageText = last?.text || '';
    conv.lastMessageFrom = last?.from || null;
    conv.lastMessageAt = last?.ts || 0;
    conv.updatedAt = Date.now();
    try {
      await state.store.putConversation(conv);
    } catch {
      toast('Message deleted, but the chat preview could not be saved.', 'error');
    }
  }
  renderMessages();
  renderSidebar();
  updateTitle();
  toast('Message deleted.', 'success', 2600);
}

async function requestDeleteConversation(convId) {
  const conv = state.conversations.get(convId);
  if (!conv) return;
  const ok = await confirmDialog({
    title: `Delete chat with ${conv.peerUsername}?`,
    message: 'This permanently deletes every message in this chat and removes the contact from this device. The other person is not notified. This cannot be undone.',
    confirmLabel: 'Delete permanently',
    cancelLabel: 'Keep chat',
    danger: true,
  });
  if (!ok) return;
  try {
    state.rtc?.disconnect(conv.peerKey, { clearBlocked: true });
    await state.store.deleteConversation(conv.id, conv.contactId);
  } catch (error) {
    toast(`Could not delete the chat: ${error?.message || 'storage error'}`, 'error', 5600);
    return;
  }
  const list = state.messages.get(conv.id) || [];
  for (const message of list) state.messageById.delete(message.id);
  state.messages.delete(conv.id);
  state.conversations.delete(conv.id);
  if (conv.contactId) {
    state.contacts.delete(conv.contactId);
    if (state.contactByPeer.get(conv.peerKey)?.id === conv.contactId) state.contactByPeer.delete(conv.peerKey);
  }
  state.autoAttempts.delete(conv.peerKey);
  state.autoFailures.delete(conv.peerKey);
  for (const key of [...state.safetyCache.keys()]) {
    if (key.startsWith(`${conv.peerKey}|`)) state.safetyCache.delete(key);
  }
  if (state.activeConvId === conv.id) {
    state.activeConvId = null;
    els.appView.classList.remove('has-chat');
    els.messageInput.value = '';
    autoResizeComposer();
  }
  renderSidebar();
  renderChat();
  updateTitle();
  toast(`Deleted chat with @${conv.peerUsername}.`, 'success', 3000);
}

function updateTitle() {
  if (!state.identity) {
    document.title = 'Lantern';
    return;
  }
  let unread = 0;
  for (const conv of state.conversations.values()) unread += conv.unreadCount || 0;
  const active = getActiveConv();
  const inChat = Boolean(active) && !els.appView.hidden && (!isMobileLayout() || els.appView.classList.contains('has-chat'));
  const base = inChat ? `${active.peerUsername} — Lantern` : 'Lantern';
  document.title = unread > 0 ? `(${unread}) ${base}` : base;
}

// ── Rendering: discovery, sidebar, people ─────────────────────────────────

function renderDiscovery() {
  const pill = els.discoveryPill;
  if (!pill) return;
  const status = state.signalingStatus;
  let label = 'Discovery idle';
  let visual = status;
  let title = 'Local discovery is idle.';
  if (state.conflict) {
    label = 'Open in another tab';
    visual = 'offline';
    title = 'This username is active in another tab. Click to take over discovery here.';
  } else if (status === 'online') {
    const count = state.onlinePeers.size;
    label = count > 0 ? `${count} online` : 'Discovering';
    title = `Local discovery is online. ${count} other ${count === 1 ? 'person is' : 'people are'} visible on this Wi-Fi. Click to refresh.`;
  } else if (status === 'connecting') {
    label = 'Connecting…';
    title = 'Connecting to local discovery…';
  } else if (status === 'offline') {
    label = 'Discovery offline';
    title = 'Local discovery is offline. Click to reconnect. Manual / QR invites still work.';
  }
  pill.dataset.status = visual;
  els.discoveryLabel.textContent = label;
  pill.title = title;
}

function renderSidebar() {
  if (!state.identity) return;
  const list = els.convList;
  const scrollTop = list.scrollTop;
  const rawQuery = els.convSearch.value.trim();
  const query = rawQuery.toLowerCase();
  const all = [...state.conversations.values()].sort((a, b) => {
    const at = a.lastMessageAt || a.createdAt || 0;
    const bt = b.lastMessageAt || b.createdAt || 0;
    return (bt - at) || a.peerUsername.localeCompare(b.peerUsername);
  });
  const visible = query
    ? all.filter((conv) => conv.peerUsername.toLowerCase().includes(query) || String(conv.lastMessageText || '').toLowerCase().includes(query))
    : all;

  list.replaceChildren();
  if (visible.length === 0) {
    if (all.length === 0) {
      list.append(h('div', { class: 'conv-empty' },
        h('span', { class: 'empty-badge' }, icon('chat')),
        h('strong', { text: 'No chats yet' }),
        h('p', { text: 'Find someone on your Wi-Fi to start your first encrypted chat.' }),
        h('button', { class: 'btn btn-primary btn-sm', type: 'button', dataset: { action: 'new-chat' } },
          icon('plus'), h('span', { text: 'Find someone online' })),
      ));
    } else {
      list.append(h('div', { class: 'conv-empty' },
        h('span', { class: 'empty-badge' }, icon('search')),
        h('strong', { text: 'No matching chats' }),
        h('p', { text: `Nothing matches “${rawQuery}”.` }),
        h('button', { class: 'btn btn-secondary btn-sm', type: 'button', dataset: { action: 'clear-search' } }, h('span', { text: 'Clear search' })),
      ));
    }
    list.scrollTop = 0;
    return;
  }

  for (const conv of visible) {
    const status = peerStatus(conv.peerKey);
    const isActive = conv.id === state.activeConvId;
    const unread = conv.unreadCount || 0;
    const hasPreview = Boolean(conv.lastMessageText);
    const time = formatSidebarTime(conv.lastMessageAt || conv.createdAt);
    const label = `Chat with ${conv.peerUsername}, ${STATUS_LABELS[status]}${unread ? `, ${unread} unread` : ''}`;

    const top = h('span', { class: 'conv-top' },
      h('span', { class: 'conv-name', text: conv.peerUsername }),
      status !== 'offline'
        ? h('span', { class: 'conv-status', dataset: { status } }, h('i'), STATUS_LABELS[status])
        : null,
      h('span', { class: 'conv-time', text: time }),
    );
    const bottom = h('span', { class: 'conv-bottom' },
      h('span', { class: 'conv-preview' },
        hasPreview && conv.lastMessageFrom === 'me' ? h('span', { class: 'you', text: 'You: ' }) : null,
        previewText(hasPreview ? conv.lastMessageText : 'No messages yet'),
      ),
      unread > 0 ? h('span', { class: 'unread-badge', text: unread > 99 ? '99+' : String(unread), attrs: { 'aria-hidden': 'true' } }) : null,
    );

    const item = h('button', {
      class: `conv-item${isActive ? ' is-active' : ''}${unread > 0 ? ' has-unread' : ''}`,
      type: 'button',
      dataset: { id: conv.id },
      attrs: { 'aria-label': label, 'aria-current': isActive ? 'true' : null, title: `@${conv.peerUsername}` },
    },
      h('span', { class: 'conv-avatar-wrap' },
        makeAvatar(conv.peerUsername),
        h('span', { class: 'avatar-presence', dataset: { status }, attrs: { 'aria-hidden': 'true' } }),
      ),
      h('span', { class: 'conv-body' }, top, bottom),
    );
    list.append(item);
  }
  list.scrollTop = scrollTop;
}

function openNewChat() {
  if (!state.identity) return;
  els.peerSearch.value = '';
  renderPeerList();
  if (!els.newChatDialog.open) els.newChatDialog.showModal();
  setTimeout(() => els.peerSearch?.focus(), 40);
}

function renderPeerList() {
  const list = els.peerList;
  if (!list) return;
  const rawQuery = els.peerSearch.value.trim();
  const query = rawQuery.toLowerCase();
  const online = [...state.onlinePeers.values()].sort((a, b) => a.username.localeCompare(b.username));
  const shown = query
    ? online.filter((peer) => peer.username.toLowerCase().includes(query) || peer.key.includes(query))
    : online;

  list.replaceChildren();
  if (shown.length === 0) {
    let title;
    let body;
    if (online.length === 0) {
      if (state.signalingStatus === 'online') {
        title = 'No one else is online';
        body = 'Ask them to open this same address on the same Wi-Fi, or connect with a manual / QR invite.';
      } else if (state.conflict) {
        title = 'Discovery is paused';
        body = 'This username is active in another tab. Close this dialog and click the discovery pill to take over, or use a manual invite.';
      } else {
        title = 'Local discovery is unavailable';
        body = 'Still connecting, or the discovery server cannot be reached. You can connect with a manual / QR invite instead.';
      }
    } else {
      title = 'No matching usernames';
      body = `No one online matches “${rawQuery}”.`;
    }
    list.append(h('div', { class: 'peer-empty' },
      h('span', { class: 'empty-badge' }, icon('users')),
      h('strong', { text: title }),
      h('p', { text: body }),
    ));
  } else {
    for (const peer of shown) {
      const conv = findConversationByPeer(peer.key);
      const status = peerStatus(peer.key);
      const item = h('button', {
        class: 'peer-item',
        type: 'button',
        dataset: { peerKey: peer.key },
        attrs: { 'aria-label': conv ? `Open chat with ${peer.username}` : `Start a chat with ${peer.username}` },
      },
        makeAvatar(peer.username, 'avatar-md'),
        h('span', { class: 'peer-info' },
          h('strong', {}, peer.username,
            status === 'online' || status === 'connected'
              ? h('span', { class: 'peer-online' }, h('i'), status === 'connected' ? 'Connected' : 'Online')
              : null),
          h('span', { text: peer.fingerprint ? `ID ${shortFingerprint(peer.fingerprint, 2)}` : 'Identity shared once connected' }),
        ),
        h('span', { class: 'peer-action', text: conv ? 'Open' : 'Chat' }),
      );
      list.append(item);
    }
  }

  let note;
  if (state.conflict) note = 'Username active in another tab. Click the discovery pill behind this dialog to take over.';
  else if (state.signalingStatus === 'online') {
    note = online.length === 0
      ? 'Only you are visible on local discovery right now.'
      : `${online.length} ${online.length === 1 ? 'person' : 'people'} online on this Wi-Fi.`;
  } else if (state.signalingStatus === 'connecting') note = 'Looking for people on this Wi-Fi…';
  else note = 'Local discovery is offline. Manual / QR connect still works.';
  els.newChatNote.textContent = note;
}

// ── Rendering: chat pane ──────────────────────────────────────────────────

function renderChat() {
  const conv = getActiveConv();
  if (!conv) {
    els.chatEmpty.hidden = false;
    els.chatView.hidden = true;
    els.chatBanner.replaceChildren();
    els.chatBanner.hidden = true;
    els.messages.replaceChildren();
    return;
  }
  els.chatEmpty.hidden = true;
  els.chatView.hidden = false;
  setAvatar(els.chatAvatar, conv.peerUsername);
  els.chatAvatar.classList.add('avatar-md');
  els.chatAvatar.title = conv.peerUsername;
  els.chatName.textContent = conv.peerUsername;
  els.chatName.title = `@${conv.peerUsername}`;
  els.messageInput.value = '';
  autoResizeComposer();
  renderChatChrome();
  renderMessages();
}

function renderChatChrome() {
  const conv = getActiveConv();
  if (!conv) return;
  const contact = state.contactByPeer.get(conv.peerKey) || null;
  const status = peerStatus(conv.peerKey);
  const blocked = Boolean(state.rtc?.isBlocked(conv.peerKey));
  const verified = Boolean(contact?.verified && contact.publicKeyJwk);

  els.safetyVerified.hidden = !verified;
  els.safetyFp.hidden = verified;
  els.safetyFp.textContent = verified
    ? ''
    : contact?.fingerprint
      ? shortFingerprint(contact.fingerprint, 3)
      : 'Safety number pending';
  els.safetyBtn.title = verified ? 'Safety number verified. Click to review.' : 'View and verify the safety number';
  els.safetyBtn.setAttribute('aria-label', verified
    ? `Safety number verified with ${conv.peerUsername}. Review safety number.`
    : `View safety number for ${conv.peerUsername}`);

  els.chatStatusDot.dataset.status = blocked ? 'offline' : status;
  els.chatStatusText.textContent = blocked
    ? 'Blocked · safety number changed'
    : status === 'connected'
      ? 'Connected · end-to-end encrypted'
      : status === 'connecting'
        ? 'Connecting directly…'
        : status === 'online'
          ? 'Online on this Wi-Fi'
          : 'Offline';

  renderBanner(conv, status, blocked);
  updateComposer(conv, status, blocked);
}

function renderBanner(conv, status, blocked) {
  const banner = els.chatBanner;
  banner.replaceChildren();
  banner.hidden = true;
  banner.removeAttribute('data-tone');
  const name = conv.peerUsername;
  const show = (tone, ...children) => {
    banner.dataset.tone = tone;
    for (const child of children) if (child) banner.append(child);
    banner.hidden = false;
  };

  if (blocked) {
    show('danger',
      icon('alert'),
      h('span', { class: 'banner-text' },
        h('strong', { text: 'Safety number changed. ' }),
        `The connection to @${name} was blocked to protect this chat. Delete the chat to reset trust.`,
      ),
      h('button', { class: 'btn btn-danger btn-sm', type: 'button', dataset: { action: 'delete-conv' } }, h('span', { text: 'Delete chat' })),
    );
    return;
  }
  if (status === 'connected') return;
  if (status === 'connecting') {
    show('info',
      h('span', { class: 'banner-spinner', attrs: { 'aria-hidden': 'true' } }),
      h('span', { class: 'banner-text', text: `Connecting directly to @${name} over local Wi-Fi…` }),
    );
    return;
  }
  if (state.onlinePeers.has(conv.peerKey)) {
    show('info',
      icon('wifi'),
      h('span', { class: 'banner-text' }, h('strong', { text: `@${name}` }), ' is online on this Wi-Fi.'),
      h('button', { class: 'btn btn-primary btn-sm', type: 'button', dataset: { action: 'connect' } }, h('span', { text: 'Connect' })),
    );
    return;
  }
  show('info',
    icon('info'),
    h('span', { class: 'banner-text' },
      h('strong', { text: `@${name}` }),
      ' is offline. Ask them to open Lantern on the same Wi-Fi, or connect with a manual / QR invite.',
    ),
    h('button', { class: 'btn btn-secondary btn-sm', type: 'button', dataset: { action: 'manual' } },
      icon('qr'), h('span', { text: 'Manual / QR' })),
  );
}

function updateComposer(conv, status, blocked) {
  const connected = status === 'connected' && !blocked;
  els.composer.classList.toggle('is-disabled', !connected);
  els.messageInput.placeholder = blocked
    ? 'Connection blocked'
    : connected
      ? 'Message'
      : status === 'connecting'
        ? 'Connecting…'
        : 'Not connected';
  els.sendBtn.disabled = state.sendPending || !connected || els.messageInput.value.trim().length === 0;
}

function autoResizeComposer() {
  const area = els.messageInput;
  if (!area) return;
  area.style.height = 'auto';
  const scrollHeight = area.scrollHeight || 0;
  area.style.height = `${Math.max(31, Math.min(scrollHeight, 132))}px`;
  area.style.overflowY = scrollHeight > 132 ? 'auto' : 'hidden';
}

function renderMessages() {
  const conv = getActiveConv();
  if (!conv) return;
  const list = state.messages.get(conv.id) || [];
  const scroller = els.messages;
  scroller.replaceChildren();

  if (list.length === 0) {
    scroller.append(h('div', { class: 'thread-empty' },
      makeAvatar(conv.peerUsername, 'avatar-lg'),
      h('strong', { text: `Say hello to ${conv.peerUsername}` }),
      h('p', { text: 'Messages are end-to-end encrypted and travel directly over your local Wi-Fi.' }),
    ));
    return;
  }

  let prev = null;
  for (const msg of list) {
    const sameDay = prev ? isSameDay(prev.ts, msg.ts) : false;
    if (!sameDay) scroller.append(h('div', { class: 'date-divider', text: formatDayLabel(msg.ts) }));
    const fromMe = msg.from === 'me';
    const grouped = Boolean(prev && sameDay && prev.from === msg.from && msg.ts >= prev.ts && (msg.ts - prev.ts) < 5 * 60_000);
    const classes = ['msg-row', fromMe ? 'from-me' : 'from-them', grouped ? 'grouped' : 'first'];
    if (isEmojiOnly(msg.text)) classes.push('emoji-only');

    const meta = h('div', { class: 'msg-meta' }, h('span', { text: formatTime(msg.ts) }));
    if (fromMe) {
      const delivered = msg.status === 'delivered';
      meta.append(h('span', {
        class: 'msg-status',
        dataset: { status: delivered ? 'delivered' : 'sent', statusFor: msg.id },
        title: delivered ? 'Delivered' : 'Sent',
        attrs: { 'aria-label': delivered ? 'Delivered' : 'Sent' },
      }, icon(delivered ? 'double-check' : 'check', 'icon')));
    }

    scroller.append(h('div', { class: classes.join(' '), dataset: { messageId: msg.id } },
      h('div', { class: 'msg-bubble' },
        h('div', { class: 'msg-text', text: msg.text }),
        meta,
      ),
      h('button', {
        class: 'msg-delete',
        type: 'button',
        dataset: { action: 'delete-message', id: msg.id },
        attrs: { 'aria-label': 'Delete message', title: 'Delete message' },
      }, icon('trash')),
    ));
    prev = msg;
  }
  requestAnimationFrame(() => {
    if (state.activeConvId === conv.id) scroller.scrollTop = scroller.scrollHeight;
  });
}

function updateMessageStatusDom(message) {
  const statusEl = els.messages?.querySelector(`[data-status-for="${message.id}"]`);
  if (!statusEl) return;
  const delivered = message.status === 'delivered';
  statusEl.dataset.status = delivered ? 'delivered' : 'sent';
  statusEl.title = delivered ? 'Delivered' : 'Sent';
  statusEl.setAttribute('aria-label', delivered ? 'Delivered' : 'Sent');
  statusEl.replaceChildren(icon(delivered ? 'double-check' : 'check', 'icon'));
}

// ── Manual / QR connection ────────────────────────────────────────────────

function setManualStatus(type, text) {
  const line = els.manualStatus;
  if (!line) return;
  if (!text) {
    line.hidden = true;
    line.textContent = '';
    line.removeAttribute('data-type');
    return;
  }
  line.hidden = false;
  line.textContent = text;
  if (type === 'error' || type === 'success') line.dataset.type = type;
  else line.removeAttribute('data-type');
}

function hideManualStatus() {
  setManualStatus('info', '');
}

function codeSizeLabel(code) {
  const kb = code.length / 1024;
  return `${kb < 10 ? kb.toFixed(1) : Math.round(kb)} KB · valid while this dialog is open, up to 10 minutes`;
}

function renderQrInto(img, code, okAlt, noteEl) {
  img.dataset.code = code;
  img.removeAttribute('src');
  img.alt = 'Generating QR code…';
  makeQrDataUrl(code, { cellSize: 4, margin: 2 }).then(({ dataUrl }) => {
    if (img.dataset.code !== code) return;
    img.src = dataUrl;
    img.alt = okAlt;
  }).catch(() => {
    if (img.dataset.code !== code) return;
    img.removeAttribute('src');
    img.alt = 'QR code unavailable. Copy the text code instead.';
    if (noteEl) noteEl.textContent = 'QR is too dense for this code — copy and send the text code instead.';
  });
}

function showOfferCode(code) {
  state.manual.offerCode = code;
  els.offerOutput.hidden = false;
  els.offerCode.value = code;
  els.offerSizeNote.textContent = codeSizeLabel(code);
  renderQrInto(els.offerQr, code, 'QR code containing the invite', els.offerSizeNote);
}

function hideOfferCode() {
  state.manual.offerCode = null;
  els.offerOutput.hidden = true;
  els.offerCode.value = '';
  els.offerSizeNote.textContent = '';
  delete els.offerQr.dataset.code;
  els.offerQr.removeAttribute('src');
  els.offerQr.alt = '';
}

function showReplyCode(code) {
  state.manual.answerCode = code;
  els.replyOutput.hidden = false;
  els.replyCode.value = code;
  els.replySizeNote.textContent = codeSizeLabel(code);
  renderQrInto(els.replyQr, code, 'QR code containing the reply', els.replySizeNote);
}

function hideReplyCode() {
  state.manual.answerCode = null;
  els.replyOutput.hidden = true;
  els.replyCode.value = '';
  els.replySizeNote.textContent = '';
  delete els.replyQr.dataset.code;
  els.replyQr.removeAttribute('src');
  els.replyQr.alt = '';
}

function setManualTab(tab) {
  const next = tab === 'join' ? 'join' : 'host';
  state.manual.tab = next;
  const host = next === 'host';
  els.manualTabHost.classList.toggle('is-active', host);
  els.manualTabHost.setAttribute('aria-selected', host ? 'true' : 'false');
  els.manualTabJoin.classList.toggle('is-active', !host);
  els.manualTabJoin.setAttribute('aria-selected', !host ? 'true' : 'false');
  els.manualHost.hidden = !host;
  els.manualJoin.hidden = host;
  hideManualStatus();
}

function openManualDialog(tab = 'host') {
  if (!state.identity || !state.rtc) return;
  if (els.newChatDialog?.open) els.newChatDialog.close();
  const pending = state.rtc.getManualOfferCode() || null;
  state.manual = { ...freshManual(), tab: tab === 'join' ? 'join' : 'host', offerCode: pending };
  els.offerInput.value = '';
  els.answerInput.value = '';
  els.offerCode.value = '';
  els.replyCode.value = '';
  els.offerOutput.hidden = true;
  els.replyOutput.hidden = true;
  els.offerSizeNote.textContent = '';
  els.replySizeNote.textContent = '';
  delete els.offerQr.dataset.code;
  delete els.replyQr.dataset.code;
  els.offerQr.removeAttribute('src');
  els.replyQr.removeAttribute('src');
  setManualTab(state.manual.tab);
  if (pending) showOfferCode(pending);
  if (!els.manualDialog.open) els.manualDialog.showModal();
}

function syncManualOfferFromRtc() {
  const pending = state.rtc?.getManualOfferCode() || null;
  if (!pending) {
    if (state.manual.offerCode) hideOfferCode();
  } else if (state.manual.offerCode !== pending) {
    showOfferCode(pending);
  }
}

async function onCreateOffer() {
  if (state.manual.busy || !state.rtc) return;
  state.manual.busy = true;
  setButtonBusy(els.createOfferBtn, true, 'Generating…');
  hideManualStatus();
  try {
    const { code } = await state.rtc.createManualOffer();
    if (els.manualDialog.open) {
      showOfferCode(code);
      setManualStatus('info', 'Invite ready. Share it or show the QR, then paste their reply below.');
    }
  } catch (error) {
    if (els.manualDialog.open) setManualStatus('error', error?.message || 'Could not generate an invite.');
  } finally {
    state.manual.busy = false;
    setButtonBusy(els.createOfferBtn, false);
  }
}

async function onApplyAnswer() {
  const input = els.answerInput.value.trim();
  if (!input) {
    setManualStatus('error', 'Paste the reply code from the other person first.');
    els.answerInput.focus();
    return;
  }
  if (state.manual.busy || !state.rtc) return;
  state.manual.busy = true;
  setButtonBusy(els.applyAnswerBtn, true, 'Connecting…');
  hideManualStatus();
  try {
    const { peerKey, peerUsername } = await state.rtc.applyManualAnswer(input);
    hideOfferCode();
    els.answerInput.value = '';
    if (els.manualDialog.open) {
      setManualStatus('info', `Connecting to @${peerUsername || peerKey}… Keep this dialog open while the secure handshake completes.`);
    }
  } catch (error) {
    if (els.manualDialog.open) {
      setManualStatus('error', error?.message || 'Could not apply the reply code.');
      syncManualOfferFromRtc();
    }
  } finally {
    state.manual.busy = false;
    setButtonBusy(els.applyAnswerBtn, false);
  }
}

async function onGenerateAnswer() {
  const input = els.offerInput.value.trim();
  if (!input) {
    setManualStatus('error', 'Paste or scan the invite code from the other person first.');
    els.offerInput.focus();
    return;
  }
  if (state.manual.busy || !state.rtc) return;
  state.manual.busy = true;
  setButtonBusy(els.generateAnswerBtn, true, 'Preparing reply…');
  hideManualStatus();
  try {
    const { code, peerKey, peerUsername } = await state.rtc.acceptManualOffer(input);
    if (els.manualDialog.open) {
      state.manual.joinPeerKey = peerKey;
      showReplyCode(code);
      setManualStatus('info', `Reply ready. Send it back to @${peerUsername || peerKey}, then keep this dialog open while you connect.`);
    }
  } catch (error) {
    if (els.manualDialog.open) setManualStatus('error', error?.message || 'Could not prepare a reply.');
  } finally {
    state.manual.busy = false;
    setButtonBusy(els.generateAnswerBtn, false);
  }
}

async function copyCode(area, label) {
  const value = area?.value || '';
  if (!value) return;
  const ok = await copyToClipboard(value);
  toast(ok ? `${label} copied.` : 'Could not copy automatically. Select the code and copy it manually.', ok ? 'success' : 'error', 2800);
}

function useScannedCode(raw, target, successMessage) {
  const code = String(raw || '').trim();
  if (!/^LC1[ZJ]\./.test(code)) {
    toast('That QR code is not a Lantern connect code.', 'error');
    return;
  }
  target.value = code;
  target.focus();
  toast(successMessage, 'success', 2600);
}

// ── Camera QR scanner ─────────────────────────────────────────────────────

function stopScanner() {
  const scan = state.scan;
  if (!scan) return;
  const stop = scan.stop;
  scan.stop = null;
  if (stop) {
    try { stop(); } catch { /* ignore */ }
  }
  if (scan.stream) {
    for (const track of scan.stream.getTracks()) {
      try { track.stop(); } catch { /* ignore */ }
    }
    scan.stream = null;
  }
  const video = els.scanVideo;
  if (video) {
    try { video.pause(); } catch { /* ignore */ }
    video.srcObject = null;
  }
}

function setScanStatus(text, type = '') {
  if (!els.scanStatus) return;
  els.scanStatus.textContent = text;
  if (type) els.scanStatus.dataset.type = type;
  else els.scanStatus.removeAttribute('data-type');
}

function cameraErrorMessage(error) {
  const name = error?.name || '';
  if (name === 'NotAllowedError' || name === 'SecurityError') return 'Camera permission was denied. Allow camera access, or paste the code instead.';
  if (name === 'NotFoundError' || name === 'OverconstrainedError') return 'No camera was found on this device. Paste the code instead.';
  if (name === 'NotReadableError') return 'The camera is in use by another app. Close it and try again, or paste the code.';
  return `Camera unavailable${error?.message ? `: ${error.message}` : ''}. Paste the code instead.`;
}

function openScanner(onCode) {
  if (!navigator.mediaDevices?.getUserMedia) {
    toast('Camera scanning is not available here. Paste the code instead.', 'error', 4400);
    return;
  }
  stopScanner();
  state.scan.onCode = onCode;
  setScanStatus('Requesting camera permission…');
  if (!els.scanDialog.open) els.scanDialog.showModal();

  (async () => {
    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
    } catch (error) {
      state.scan.onCode = null;
      if (els.scanDialog.open) setScanStatus(cameraErrorMessage(error), 'error');
      return;
    }
    if (!els.scanDialog.open) {
      for (const track of stream.getTracks()) track.stop();
      return;
    }
    state.scan.stream = stream;
    els.scanVideo.srcObject = stream;
    try { await els.scanVideo.play(); } catch { /* Muted inline video can still deliver frames. */ }
    if (!els.scanDialog.open) {
      stopScanner();
      return;
    }
    setScanStatus('Point the camera at the QR code.');
    try {
      const stop = await startVideoQrScanner(els.scanVideo, (rawCode) => {
        if (!els.scanDialog.open) return;
        const callback = state.scan.onCode;
        state.scan.onCode = null;
        stopScanner();
        els.scanDialog.close();
        if (callback) callback(String(rawCode).trim());
      });
      if (!els.scanDialog.open) {
        try { stop(); } catch { /* ignore */ }
        return;
      }
      state.scan.stop = stop;
    } catch (error) {
      if (els.scanDialog.open) setScanStatus(error?.message || 'QR scanning could not start. Paste the code instead.', 'error');
    }
  })();
}

// ── Safety number verification ────────────────────────────────────────────

function setVerifyPending(noticeText) {
  const noticeTextEl = els.safetyPending?.querySelector('span');
  if (noticeTextEl) noticeTextEl.textContent = noticeText;
  els.safetyPending.hidden = false;
  els.safetyNumber.hidden = true;
  els.safetyNumber.textContent = '— — — — — —';
  els.copySafetyBtn.disabled = true;
}

function setVerifyToggleButton(verified, disabled) {
  els.toggleVerifyBtn.disabled = Boolean(disabled);
  els.toggleVerifyBtn.replaceChildren(icon('shield'), h('span', { text: verified ? 'Remove verification' : 'Mark as verified' }));
  els.toggleVerifyBtn.classList.toggle('btn-primary', !verified);
  els.toggleVerifyBtn.classList.toggle('btn-secondary', verified);
}

function openVerifyDialog() {
  const conv = getActiveConv();
  if (!conv) return;
  state.verifyConvId = conv.id;
  if (!els.verifyDialog.open) els.verifyDialog.showModal();
  renderVerifyDialog();
}

async function renderVerifyDialog() {
  const conv = state.conversations.get(state.verifyConvId);
  if (!conv || !state.identity) return;
  const contact = state.contactByPeer.get(conv.peerKey) || null;
  els.verifyLead.textContent = `Compare this number with @${conv.peerUsername} in person or over another trusted channel.`;
  els.ownFingerprint.textContent = state.identity.fingerprint;
  els.peerFingerprint.textContent = contact?.fingerprint || conv.peerFingerprint || 'Pending until you connect';

  if (!contact?.publicKeyJwk) {
    setVerifyPending('Connect with this person once to calculate your shared safety number.');
    setVerifyToggleButton(false, true);
    return;
  }

  els.safetyPending.hidden = true;
  els.safetyNumber.hidden = false;
  els.copySafetyBtn.disabled = true;
  els.toggleVerifyBtn.disabled = true;
  els.safetyNumber.textContent = 'Calculating…';

  const cacheKey = `${conv.peerKey}|${contact.fingerprint || ''}|${contact.publicKeyJwk.x}.${contact.publicKeyJwk.y}`;
  let safety = state.safetyCache.get(cacheKey) || null;
  if (!safety) {
    try {
      safety = await computeSafetyNumber(
        { username: state.identity.username, publicKeyJwk: state.identity.publicKeyJwk },
        { username: contact.username, publicKeyJwk: contact.publicKeyJwk },
      );
      state.safetyCache.set(cacheKey, safety);
    } catch {
      safety = null;
    }
  }
  if (state.verifyConvId !== conv.id || !els.verifyDialog.open) return;
  if (!safety) {
    setVerifyPending('The safety number could not be calculated for this contact.');
    setVerifyToggleButton(false, true);
    return;
  }
  els.safetyPending.hidden = true;
  els.safetyNumber.hidden = false;
  els.safetyNumber.textContent = safety;
  els.copySafetyBtn.disabled = false;
  setVerifyToggleButton(Boolean(contact.verified), false);
}

async function copySafetyNumber() {
  const safety = els.safetyNumber.textContent.trim();
  if (!/^\d{5}( \d{5}){5}$/.test(safety)) return;
  const ok = await copyToClipboard(safety);
  toast(ok ? 'Safety number copied.' : 'Could not copy automatically. Select the number and copy it manually.', ok ? 'success' : 'error', 2800);
}

async function toggleVerified() {
  const conv = state.conversations.get(state.verifyConvId);
  if (!conv) return;
  const contact = state.contactByPeer.get(conv.peerKey);
  if (!contact?.publicKeyJwk || els.toggleVerifyBtn.disabled) return;
  const safety = els.safetyNumber.textContent.trim();
  if (!/^\d{5}( \d{5}){5}$/.test(safety)) return;

  const previous = {
    verified: contact.verified,
    verifiedAt: contact.verifiedAt,
    verifiedSafetyNumber: contact.verifiedSafetyNumber,
    updatedAt: contact.updatedAt,
  };
  contact.verified = !contact.verified;
  contact.verifiedAt = contact.verified ? Date.now() : null;
  contact.verifiedSafetyNumber = contact.verified ? safety : null;
  contact.updatedAt = Date.now();
  setButtonBusy(els.toggleVerifyBtn, true, 'Saving…');
  try {
    await state.store.putContact(contact);
  } catch (error) {
    Object.assign(contact, previous);
    setButtonBusy(els.toggleVerifyBtn, false);
    toast(`Could not save verification: ${error?.message || 'storage error'}`, 'error', 5200);
    return;
  }
  setButtonBusy(els.toggleVerifyBtn, false);
  renderChatChrome();
  await renderVerifyDialog();
  toast(contact.verified ? `@${conv.peerUsername} marked as verified.` : 'Verification removed.', 'success', 2800);
}

// ── Event wiring ──────────────────────────────────────────────────────────

function wireStaticEvents() {
  els.registerForm.addEventListener('submit', onRegisterSubmit);
  els.unlockForm.addEventListener('submit', onUnlockSubmit);
  els.eraseProfileBtn.addEventListener('click', onEraseProfile);
  for (const input of [els.regUsername, els.regPassword, els.regConfirm]) {
    input.addEventListener('input', () => setFormError(els.registerError, ''));
  }
  els.unlockPassword.addEventListener('input', () => setFormError(els.unlockError, ''));
  els.lockBtn.addEventListener('click', lockApp);

  els.discoveryPill.addEventListener('click', () => {
    if (!state.signaling || !state.identity) return;
    const wasOnline = state.signalingStatus === 'online';
    state.conflict = false;
    state.signaling.reconnectNow();
    toast(wasOnline ? 'Refreshing local discovery…' : 'Reconnecting to local discovery…', 'info', 2400);
  });

  els.newChatBtn.addEventListener('click', openNewChat);
  els.emptyNewChat.addEventListener('click', openNewChat);
  els.manualBtn.addEventListener('click', () => openManualDialog('host'));
  els.emptyManual.addEventListener('click', () => openManualDialog('host'));
  els.convSearch.addEventListener('input', renderSidebar);
  els.convList.addEventListener('click', (event) => {
    const actionEl = event.target.closest('[data-action]');
    if (actionEl) {
      const action = actionEl.dataset.action;
      if (action === 'new-chat') openNewChat();
      else if (action === 'clear-search') {
        els.convSearch.value = '';
        renderSidebar();
        els.convSearch.focus();
      } else if (action === 'manual') openManualDialog('host');
      return;
    }
    const item = event.target.closest('[data-id]');
    if (item) selectConversation(item.dataset.id);
  });

  els.backBtn.addEventListener('click', goBackToList);
  els.deleteChatBtn.addEventListener('click', () => {
    const conv = getActiveConv();
    if (conv) requestDeleteConversation(conv.id);
  });
  els.safetyBtn.addEventListener('click', openVerifyDialog);
  els.chatBanner.addEventListener('click', (event) => {
    const button = event.target.closest('[data-action]');
    if (!button) return;
    const conv = getActiveConv();
    if (!conv) return;
    if (button.dataset.action === 'delete-conv') requestDeleteConversation(conv.id);
    else if (button.dataset.action === 'connect') connectToConversation(conv, { fresh: false, announce: true });
    else if (button.dataset.action === 'manual') openManualDialog('host');
  });
  els.messages.addEventListener('click', (event) => {
    const button = event.target.closest('[data-action="delete-message"]');
    if (button) deleteMessageById(button.dataset.id);
  });

  els.composer.addEventListener('submit', (event) => {
    event.preventDefault();
    sendCurrentMessage();
  });
  els.messageInput.addEventListener('input', () => {
    autoResizeComposer();
    const conv = getActiveConv();
    if (conv) updateComposer(conv, peerStatus(conv.peerKey), Boolean(state.rtc?.isBlocked(conv.peerKey)));
  });
  els.messageInput.addEventListener('keydown', (event) => {
    if (event.key !== 'Enter' || event.shiftKey || event.isComposing || event.keyCode === 229) return;
    event.preventDefault();
    if (els.messageInput.value.trim()) sendCurrentMessage();
  });

  // New chat dialog
  els.peerSearch.addEventListener('input', renderPeerList);
  els.peerList.addEventListener('click', (event) => {
    const item = event.target.closest('[data-peer-key]');
    if (!item) return;
    const peer = state.onlinePeers.get(item.dataset.peerKey);
    if (peer) startChatWithPeer(peer);
    else {
      toast('That person just went offline.', 'info', 2800);
      renderPeerList();
    }
  });
  els.newChatManual.addEventListener('click', () => {
    if (els.newChatDialog.open) els.newChatDialog.close();
    openManualDialog('host');
  });

  // Manual / QR dialog
  els.manualTabHost.addEventListener('click', () => setManualTab('host'));
  els.manualTabJoin.addEventListener('click', () => setManualTab('join'));
  els.createOfferBtn.addEventListener('click', onCreateOffer);
  els.applyAnswerBtn.addEventListener('click', onApplyAnswer);
  els.generateAnswerBtn.addEventListener('click', onGenerateAnswer);
  els.copyOfferBtn.addEventListener('click', () => copyCode(els.offerCode, 'Invite code'));
  els.copyReplyBtn.addEventListener('click', () => copyCode(els.replyCode, 'Reply code'));
  els.scanOfferBtn.addEventListener('click', () => openScanner((code) => useScannedCode(code, els.offerInput, 'Invite scanned. Choose “Generate reply” next.')));
  els.scanAnswerBtn.addEventListener('click', () => openScanner((code) => useScannedCode(code, els.answerInput, 'Reply scanned. Choose “Connect” next.')));

  els.manualDialog.addEventListener('close', () => {
    if (!state.identity) return;
    state.manual = freshManual();
    hideManualStatus();
    hideOfferCode();
    hideReplyCode();
    els.offerInput.value = '';
    els.answerInput.value = '';
  });
  els.scanDialog.addEventListener('close', () => {
    stopScanner();
    state.scan.onCode = null;
    setScanStatus('Requesting camera permission…');
  });
  els.scanCancelBtn.addEventListener('click', () => els.scanDialog.close());
  els.verifyDialog.addEventListener('close', () => {
    state.verifyConvId = null;
  });
  els.copySafetyBtn.addEventListener('click', copySafetyNumber);
  els.toggleVerifyBtn.addEventListener('click', toggleVerified);

  // Shared dialog close buttons and backdrop clicks.
  document.addEventListener('click', (event) => {
    const closer = event.target.closest?.('[data-close-dialog]');
    if (closer) closer.closest('dialog')?.close();
  });
  for (const name of DIALOG_IDS) {
    const dialog = els[name];
    if (!dialog) continue;
    dialog.addEventListener('click', (event) => {
      if (event.target === dialog) dialog.close();
    });
  }

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') markActiveRead();
  });
  window.addEventListener('focus', markActiveRead);
  window.addEventListener('pagehide', () => {
    teardownRealtime();
    state.store?.lock();
  });
  window.addEventListener('pageshow', (event) => {
    if (event.persisted) window.location.reload();
  });
}

// ── Boot ──────────────────────────────────────────────────────────────────

async function boot() {
  wireStaticEvents();
  const secure = Boolean(globalThis.isSecureContext) && Boolean(globalThis.crypto?.subtle) && Boolean(globalThis.indexedDB);
  if (!secure) {
    showFatal('Lantern needs Web Crypto and IndexedDB, which browsers only expose in a secure context. Open the HTTPS address printed by the server, or use localhost on the computer running it.');
    return;
  }
  try {
    state.store = new SecureStore();
    await state.store.open();
    const info = await state.store.getVaultInfo();
    showAuthPanel(info.exists ? 'unlock' : 'register');
  } catch (error) {
    showFatal(`Lantern could not open encrypted local storage in this browser. ${error?.message || 'Try reloading the page.'}`);
  }
}

boot();
