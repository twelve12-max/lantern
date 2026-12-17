// WebRTC connection manager: direct RTCPeerConnection + ordered RTCDataChannel links,
// identity exchange, ECDH key derivation, key confirmation, encrypted messaging with acks,
// and serverless manual/QR invite handling. No STUN/TURN or external servers are used.

import { Emitter } from './events.js';
import {
  MAX_MESSAGE_LENGTH,
  buildMessageAad,
  canonicalPublicJwk,
  canonicalPublicJwkString,
  decryptMessage,
  deriveSessionKeys,
  encryptMessage,
  fingerprint,
  isSafeId,
  isValidUsername,
  normalizeUsername,
  randomId,
  verifySessionConfirmation,
} from './crypto.js';
import { decodeManualPacket, encodeManualPacket } from './manual-code.js';

const CONNECT_TIMEOUT_MS = 22_000;
const MANUAL_OFFER_WAIT_MS = 5 * 60_000;
const MANUAL_OFFER_TTL_MS = 10 * 60_000;
const REQUEST_TIMEOUT_MS = 15_000;
const DISCONNECT_GRACE_MS = 5_000;
const MAX_DC_MESSAGE = 16_384;
const MAX_SEEN_IDS = 5000;

class LinkError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'LinkError';
    this.code = code;
  }
}

function waitForIceGathering(pc, timeoutMs) {
  if (pc.iceGatheringState === 'complete') return Promise.resolve(true);
  return new Promise((resolve) => {
    let finished = false;
    const finish = (complete) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      pc.removeEventListener('icegatheringstatechange', onState);
      pc.removeEventListener('icecandidate', onCandidate);
      resolve(complete);
    };
    const onState = () => {
      if (pc.iceGatheringState === 'complete') finish(true);
    };
    const onCandidate = (event) => {
      if (!event.candidate) finish(true);
    };
    const timer = setTimeout(() => finish(pc.iceGatheringState === 'complete'), timeoutMs);
    pc.addEventListener('icegatheringstatechange', onState);
    pc.addEventListener('icecandidate', onCandidate);
  });
}

export class RTCManager extends Emitter {
  #links = new Map();
  #requested = new Map();
  #blocked = new Set();
  #earlyIce = new Map();
  #signalingUnsubs = [];
  #manualOffer = null;
  #destroyed = false;
  #timers = globalThis;

  constructor({
    identity,
    signaling = null,
    verifyIdentity = () => true,
    isKnownPeer = () => true,
    rtcConfig = { iceServers: [] },
    RTCPeerConnectionImpl = globalThis.RTCPeerConnection,
    iceGatherTimeoutMs = 4500,
  } = {}) {
    super();
    if (!identity || !identity.privateKey || !identity.usernameKey) throw new TypeError('RTCManager requires an unlocked identity.');
    this.identity = identity;
    this.signaling = signaling;
    this.verifyIdentity = verifyIdentity;
    this.isKnownPeer = isKnownPeer;
    this.rtcConfig = rtcConfig;
    this.RTCPeerConnection = RTCPeerConnectionImpl;
    this.iceGatherTimeoutMs = iceGatherTimeoutMs;
    if (signaling) {
      this.#signalingUnsubs.push(signaling.on('signal', (event) => {
        this.#onSignal(event).catch((error) => this.#emitError({ code: 'SIGNAL_ERROR', message: error?.message || 'Signaling failed.' }));
      }));
      this.#signalingUnsubs.push(signaling.on('error', (message) => {
        if (message?.code === 'PEER_OFFLINE' && message.to) {
          const key = normalizeUsername(message.to);
          const request = this.#requested.get(key);
          if (request) {
            this.#clearRequested(key);
            this.#emitError({ code: 'PEER_OFFLINE', peerKey: key, message: `@${request.peerUsername} is not online on this Wi-Fi.` });
          }
        }
      }));
    }
  }

  // ---- Public API ----------------------------------------------------------

  getPeerState(peerKey) {
    const key = normalizeUsername(peerKey);
    const link = this.#links.get(key);
    if (link && !link.closed) return link.state;
    if (this.#requested.has(key)) return 'connecting';
    return 'offline';
  }

  isBlocked(peerKey) {
    return this.#blocked.has(normalizeUsername(peerKey));
  }

  clearBlocked(peerKey) {
    this.#blocked.delete(normalizeUsername(peerKey));
  }

  /**
   * Ask to connect: the lexicographically smaller username sends the offer; the other asks it to.
   * Set fresh=true when a person explicitly starts/opens a chat, allowing a first-time peer to accept.
   */
  async requestConnection(peer, { fresh = false } = {}) {
    if (this.#destroyed) return;
    const peerKey = normalizeUsername(peer?.key || peer?.username);
    const peerUsername = typeof peer?.username === 'string' && peer.username.trim() ? peer.username.trim() : peerKey;
    if (!isValidUsername(peerKey) || peerKey === this.identity.usernameKey) return;
    if (this.#blocked.has(peerKey)) {
      this.#emitError({
        code: 'BLOCKED', peerKey,
        message: `Connection to @${peerUsername} is blocked because the safety number changed. Delete the chat to reset trust.`,
      });
      return;
    }
    const active = this.#links.get(peerKey);
    if (active && !active.closed) return;
    if (this.identity.usernameKey < peerKey) {
      await this.initiate({ key: peerKey, username: peerUsername }, { fresh });
      return;
    }
    if (!this.signaling || !this.signaling.online) {
      this.#emitError({ code: 'SIGNALING_OFFLINE', peerKey, message: 'Local discovery is offline. Use a manual or QR invite to connect.' });
      return;
    }
    this.#setRequested(peerKey, peerUsername);
    const sent = this.signaling.sendSignal(peerKey, { kind: 'request', fresh: Boolean(fresh) });
    if (!sent) {
      this.#clearRequested(peerKey);
      this.#emitError({ code: 'SIGNALING_OFFLINE', peerKey, message: 'Local discovery is offline. Use a manual or QR invite to connect.' });
    }
  }

  async initiate(peer, { fresh = false } = {}) {
    if (this.#destroyed) return null;
    const peerKey = normalizeUsername(peer?.key || peer?.username);
    const peerUsername = typeof peer?.username === 'string' && peer.username.trim() ? peer.username.trim() : peerKey;
    if (!isValidUsername(peerKey) || peerKey === this.identity.usernameKey) return null;
    if (this.#blocked.has(peerKey)) return null;
    const existing = this.#links.get(peerKey);
    if (existing && !existing.closed) return existing;
    const link = this.#newLink({ peerKey, peerUsername, initiator: true, sessionId: randomId(), manual: false, timeoutMs: CONNECT_TIMEOUT_MS });
    this.#installLink(link);
    try {
      const offer = await link.pc.createOffer();
      if (link.closed) return null;
      await link.pc.setLocalDescription(offer);
      if (link.closed) return null;
      const local = link.pc.localDescription;
      const sent = this.signaling?.sendSignal(peerKey, {
        kind: 'offer', sessionId: link.sessionId, sdp: { type: local.type, sdp: local.sdp }, fresh: Boolean(fresh),
      });
      if (!sent) throw new Error('Local discovery is not connected. Start it or use a manual invite.');
      link.signalingReady = true;
      this.#flushLocalIce(link);
    } catch (error) {
      this.#failLink(link, error, { code: this.signaling?.online ? 'OFFER_FAILED' : 'SIGNALING_OFFLINE' });
      return null;
    }
    return link;
  }

  async sendMessage(peerKey, text) {
    const key = normalizeUsername(peerKey);
    const body = String(text ?? '').trim();
    if (!body) throw new Error('Message is empty.');
    if (body.length > MAX_MESSAGE_LENGTH) throw new Error(`Messages are limited to ${MAX_MESSAGE_LENGTH} characters.`);
    const link = this.#links.get(key);
    if (!link || link.closed || link.state !== 'connected' || !link.sessionKeys) throw new Error('Not connected.');
    if (!link.dc || link.dc.readyState !== 'open') throw new Error('The data channel is not open.');
    const id = randomId();
    const ts = Date.now();
    const aad = buildMessageAad({ from: this.identity.usernameKey, to: link.peerKey, id, ts });
    const packet = await encryptMessage(link.sessionKeys.key, body, aad);
    if (link.closed || link.state !== 'connected' || !link.dc || link.dc.readyState !== 'open') throw new Error('Connection was lost.');
    if (!this.#sendDc(link, { t: 'msg', v: 1, id, ts, iv: packet.iv, ct: packet.ct })) throw new Error('Could not send the message.');
    return { id, ts, text: body, status: 'sent' };
  }

  disconnect(peerKey, { clearBlocked = false } = {}) {
    const key = normalizeUsername(peerKey);
    if (!key) return;
    this.#clearRequested(key);
    if (clearBlocked) this.#blocked.delete(key);
    const link = this.#links.get(key);
    if (link) this.#closeLink(link, 'local-disconnect');
    else this.emit('state', { peerKey: key, state: 'offline' });
  }

  destroy() {
    if (this.#destroyed) return;
    this.#destroyed = true;
    for (const unsubscribe of this.#signalingUnsubs) unsubscribe();
    this.#signalingUnsubs = [];
    this.cancelManualOffer();
    for (const link of [...this.#links.values()]) this.#closeLink(link, 'destroyed', { silent: true });
    this.#links.clear();
    for (const request of this.#requested.values()) this.#timers.clearTimeout(request.timer);
    this.#requested.clear();
    this.#earlyIce.clear();
    this.removeAll();
  }

  // ---- Manual / QR signaling (no discovery server required) ----------------

  hasPendingManualOffer() {
    return Boolean(this.#manualOffer && !this.#manualOffer.link.closed);
  }

  getManualOfferCode() {
    return this.hasPendingManualOffer() ? this.#manualOffer.code : null;
  }

  cancelManualOffer() {
    if (!this.#manualOffer) return;
    const { link, timer } = this.#manualOffer;
    this.#timers.clearTimeout(timer);
    this.#manualOffer = null;
    this.#closeLink(link, 'manual-cancelled', { silent: true });
  }

  async createManualOffer() {
    if (this.#destroyed) throw new Error('Connection manager is not running.');
    if (typeof this.RTCPeerConnection !== 'function') throw new Error('WebRTC is not available in this browser.');
    this.cancelManualOffer();
    const link = this.#newLink({ peerKey: null, peerUsername: '', initiator: true, sessionId: randomId(), manual: true, timeoutMs: 0 });
    try {
      const offer = await link.pc.createOffer();
      await link.pc.setLocalDescription(offer);
      await waitForIceGathering(link.pc, this.iceGatherTimeoutMs);
      if (link.closed) throw new Error('Could not prepare the invite.');
      const local = link.pc.localDescription;
      if (!local || !local.sdp.includes('a=candidate:')) {
        throw new Error('No local network path was found. Check that this device is on Wi-Fi, then try again.');
      }
      const code = await encodeManualPacket('offer', local, this.identity, link.sessionId);
      if (link.closed) throw new Error('Could not prepare the invite.');
      const timer = this.#timers.setTimeout(() => {
        if (this.#manualOffer?.link === link) this.cancelManualOffer();
      }, MANUAL_OFFER_TTL_MS);
      this.#manualOffer = { link, code, createdAt: Date.now(), timer };
      return { code, sessionId: link.sessionId };
    } catch (error) {
      this.#closeLink(link, 'manual-offer-failed', { silent: true });
      throw error;
    }
  }

  async applyManualAnswer(input) {
    if (this.#destroyed) throw new Error('Connection manager is not running.');
    const pending = this.#manualOffer;
    if (!pending || pending.link.closed) {
      this.#manualOffer = null;
      throw new Error('Generate an invite first, then paste the reply here.');
    }
    const packet = await decodeManualPacket(input);
    if (packet.kind !== 'answer') throw new Error('That code is an invite. Paste the reply code from the other person instead.');
    if (packet.sessionId !== pending.link.sessionId) throw new Error('That reply belongs to a different invite. Generate a new invite and try again.');
    const peerKey = normalizeUsername(packet.identity.username);
    if (peerKey === this.identity.usernameKey) throw new Error('That reply is from your own username.');
    if (this.#blocked.has(peerKey)) {
      throw new Error(`Connection to @${packet.identity.username} is blocked because their safety number changed.`);
    }
    this.#timers.clearTimeout(pending.timer);
    this.#manualOffer = null;
    const link = pending.link;
    link.peerKey = peerKey;
    link.peerUsername = packet.identity.username;
    link.manualPeer = packet.identity;
    link.timeout = this.#timers.setTimeout(() => {
      if (!link.closed && link.state !== 'connected') {
        this.#failLink(link, new Error(`Connection to @${packet.identity.username} timed out. Both devices need to be on the same Wi-Fi.`), { code: 'TIMEOUT' });
      }
    }, MANUAL_OFFER_WAIT_MS);
    this.#installLink(link);
    try {
      await link.pc.setRemoteDescription(packet.sdp);
      if (link.closed) return { peerKey };
      link.remoteDescSet = true;
      await this.#flushPendingIce(link);
    } catch {
      const error = new Error('The reply code could not be applied. Generate a new invite and try again.');
      this.#failLink(link, error, { code: 'MANUAL_FAILED' });
      throw error;
    }
    return { peerKey, peerUsername: packet.identity.username };
  }

  async acceptManualOffer(input) {
    if (this.#destroyed) throw new Error('Connection manager is not running.');
    if (typeof this.RTCPeerConnection !== 'function') throw new Error('WebRTC is not available in this browser.');
    const packet = await decodeManualPacket(input);
    if (packet.kind !== 'offer') throw new Error('That code is a reply, not an invite. Paste the invite code from the other person.');
    const peerKey = normalizeUsername(packet.identity.username);
    if (peerKey === this.identity.usernameKey) throw new Error('That invite is from your own username.');
    if (this.#blocked.has(peerKey)) {
      throw new Error(`Connection to @${packet.identity.username} is blocked because their safety number changed.`);
    }
    const link = this.#newLink({ peerKey, peerUsername: packet.identity.username, initiator: false, sessionId: packet.sessionId, manual: true, timeoutMs: MANUAL_OFFER_WAIT_MS });
    link.manualPeer = packet.identity;
    try {
      await link.pc.setRemoteDescription(packet.sdp);
      const answer = await link.pc.createAnswer();
      await link.pc.setLocalDescription(answer);
      await waitForIceGathering(link.pc, this.iceGatherTimeoutMs);
      if (link.closed) throw new Error('The connection attempt was cancelled.');
      const local = link.pc.localDescription;
      if (!local || !local.sdp.includes('a=candidate:')) {
        throw new Error('No local network path was found. Check that this device is on Wi-Fi, then try again.');
      }
      const code = await encodeManualPacket('answer', local, this.identity, packet.sessionId);
      if (link.closed) throw new Error('The connection attempt was cancelled.');
      link.timeout = this.#timers.setTimeout(() => {
        if (!link.closed && link.state !== 'connected') {
          this.#failLink(link, new Error(`Connection to @${packet.identity.username} timed out. Both devices need to be on the same Wi-Fi.`), { code: 'TIMEOUT' });
        }
      }, MANUAL_OFFER_WAIT_MS);
      this.#installLink(link);
      return { code, peerKey, peerUsername: packet.identity.username };
    } catch (error) {
      this.#closeLink(link, 'manual-answer-failed', { silent: true });
      throw error;
    }
  }

  // ---- Signaling -----------------------------------------------------------

  async #onSignal(event) {
    if (this.#destroyed || !event || typeof event !== 'object') return;
    const peerKey = normalizeUsername(event.fromKey || event.from);
    const fromUsername = typeof event.from === 'string' && event.from.trim() ? event.from.trim() : peerKey;
    const data = event.data;
    if (!isValidUsername(peerKey) || peerKey === this.identity.usernameKey || !data || typeof data !== 'object') return;
    switch (data.kind) {
      case 'request':
        await this.#handleRequest(peerKey, fromUsername, data);
        break;
      case 'offer':
        await this.#handleOffer(peerKey, fromUsername, data);
        break;
      case 'answer':
        await this.#handleAnswer(peerKey, data);
        break;
      case 'ice':
        await this.#handleRemoteIce(peerKey, data);
        break;
      case 'reject':
        this.#handleReject(peerKey, data);
        break;
      default:
        break;
    }
  }

  async #handleRequest(peerKey, fromUsername, data) {
    if (this.#blocked.has(peerKey)) return;
    // Protocol rule: only the lexicographically smaller username creates offers.
    if (this.identity.usernameKey >= peerKey) return;
    const active = this.#links.get(peerKey);
    if (active && !active.closed) return;
    await this.initiate({ key: peerKey, username: fromUsername }, { fresh: Boolean(data?.fresh) || !(await this.isKnownPeer(peerKey)) });
  }

  #validSdp(sdp, type) {
    return Boolean(sdp && typeof sdp === 'object' && sdp.type === type && typeof sdp.sdp === 'string' && sdp.sdp.startsWith('v=0') && sdp.sdp.length < 70_000);
  }

  async #handleOffer(peerKey, fromUsername, data) {
    const sessionId = typeof data.sessionId === 'string' ? data.sessionId : '';
    if (!isSafeId(sessionId) || !this.#validSdp(data.sdp, 'offer')) return;
    if (this.#blocked.has(peerKey)) {
      this.signaling?.sendSignal(peerKey, { kind: 'reject', sessionId, reason: 'blocked' });
      return;
    }
    const known = data.fresh === true || this.#requested.has(peerKey) || Boolean(await this.isKnownPeer(peerKey));
    if (!known) {
      this.signaling?.sendSignal(peerKey, { kind: 'reject', sessionId, reason: 'no-chat' });
      return;
    }
    this.#clearRequested(peerKey);
    const existing = this.#links.get(peerKey);
    if (existing && !existing.closed && existing.state === 'connected' && existing.sessionId === sessionId) return;
    const link = this.#newLink({ peerKey, peerUsername: fromUsername, initiator: false, sessionId, manual: false, timeoutMs: CONNECT_TIMEOUT_MS });
    this.#installLink(link);
    try {
      await link.pc.setRemoteDescription(data.sdp);
      if (link.closed) return;
      link.remoteDescSet = true;
      await this.#flushPendingIce(link);
      if (link.closed) return;
      const answer = await link.pc.createAnswer();
      if (link.closed) return;
      await link.pc.setLocalDescription(answer);
      if (link.closed) return;
      const local = link.pc.localDescription;
      const sent = this.signaling?.sendSignal(peerKey, { kind: 'answer', sessionId, sdp: { type: local.type, sdp: local.sdp } });
      if (!sent) throw new Error('Local discovery disconnected while answering.');
      link.signalingReady = true;
      this.#flushLocalIce(link);
    } catch (error) {
      this.#failLink(link, error, { code: 'ANSWER_FAILED' });
    }
  }

  async #handleAnswer(peerKey, data) {
    const link = this.#links.get(peerKey);
    if (!link || link.closed || !link.initiator || link.sessionId !== data.sessionId || link.remoteDescSet) return;
    if (!this.#validSdp(data.sdp, 'answer')) return;
    try {
      await link.pc.setRemoteDescription(data.sdp);
      if (link.closed) return;
      link.remoteDescSet = true;
      await this.#flushPendingIce(link);
    } catch (error) {
      this.#failLink(link, error, { code: 'BAD_ANSWER' });
    }
  }

  async #handleRemoteIce(peerKey, data) {
    const sessionId = typeof data.sessionId === 'string' ? data.sessionId : '';
    const candidate = data.candidate;
    if (!isSafeId(sessionId) || !candidate || typeof candidate !== 'object') return;
    const link = this.#links.get(peerKey);
    if (link && !link.closed && !link.manual && link.sessionId === sessionId) {
      if (link.remoteDescSet) {
        try { await link.pc.addIceCandidate(candidate); } catch { /* A stale or duplicate candidate is harmless. */ }
      } else if (link.pendingIce.length < 100) {
        link.pendingIce.push(candidate);
      }
      return;
    }
    const key = `${peerKey}|${sessionId}`;
    const list = this.#earlyIce.get(key) || [];
    if (list.length < 100) list.push(candidate);
    this.#earlyIce.delete(key);
    this.#earlyIce.set(key, list);
    while (this.#earlyIce.size > 200) this.#earlyIce.delete(this.#earlyIce.keys().next().value);
  }

  #handleReject(peerKey, data) {
    if (data.sessionId !== undefined && typeof data.sessionId !== 'string') return;
    this.#clearRequested(peerKey);
    const link = this.#links.get(peerKey);
    if (!link || link.closed || link.state === 'connected') return;
    if (data.sessionId && link.sessionId !== data.sessionId) return;
    const username = link.peerUsername || peerKey;
    let message = `@${username} declined the connection.`;
    if (data.reason === 'no-chat') message = `@${username} no longer has this chat. Start a new chat to reconnect.`;
    else if (data.reason === 'blocked') message = `@${username} has blocked this connection because the safety number changed.`;
    this.#failLink(link, new Error(message), { code: 'REJECTED' });
  }

  #setRequested(peerKey, peerUsername) {
    this.#clearRequested(peerKey);
    const timer = this.#timers.setTimeout(() => {
      if (!this.#requested.has(peerKey)) return;
      this.#requested.delete(peerKey);
      this.emit('state', { peerKey, state: this.getPeerState(peerKey) });
      this.#emitError({ code: 'REQUEST_TIMEOUT', peerKey, message: `@${peerUsername} did not respond. They may be offline or may have removed this chat.` });
    }, REQUEST_TIMEOUT_MS);
    this.#requested.set(peerKey, { peerUsername, timer });
    this.emit('state', { peerKey, state: 'connecting' });
  }

  #clearRequested(peerKey) {
    const request = this.#requested.get(peerKey);
    if (!request) return false;
    this.#timers.clearTimeout(request.timer);
    this.#requested.delete(peerKey);
    return true;
  }

  #takeEarlyIce(peerKey, sessionId) {
    const key = `${peerKey}|${sessionId}`;
    if (!peerKey || !this.#earlyIce.has(key)) return [];
    const list = this.#earlyIce.get(key);
    this.#earlyIce.delete(key);
    return list;
  }

  #flushLocalIce(link) {
    if (link.closed || link.manual) return;
    while (link.localIceQueue.length) this.#sendIce(link, link.localIceQueue.shift());
  }

  #sendIce(link, candidate) {
    if (link.closed || link.manual || !link.peerKey) return;
    this.signaling?.sendSignal(link.peerKey, { kind: 'ice', sessionId: link.sessionId, candidate });
  }

  async #flushPendingIce(link) {
    while (!link.closed && link.pendingIce.length) {
      const candidate = link.pendingIce.shift();
      try { await link.pc.addIceCandidate(candidate); } catch { /* Ignore stale candidates. */ }
    }
  }

  // ---- PeerConnection / DataChannel lifecycle ------------------------------

  #newLink({ peerKey, peerUsername, initiator, sessionId, manual, timeoutMs }) {
    const pc = new this.RTCPeerConnection(this.rtcConfig);
    const link = {
      peerKey, peerUsername, initiator, sessionId, pc, dc: null, state: 'connecting', closed: false,
      manual: Boolean(manual), signalingReady: false, localIceQueue: [], pendingIce: [],
      remoteDescSet: false, remoteIdentity: null, manualPeer: null, sessionKeys: null,
      helloDone: false, confirmDone: false, inbox: Promise.resolve(), seenIds: new Set(),
      timeout: null, disconnectTimer: null,
    };
    if (peerKey) link.pendingIce = this.#takeEarlyIce(peerKey, sessionId);

    pc.onicecandidate = (event) => {
      if (link.closed || link.manual || !event.candidate) return;
      const candidate = typeof event.candidate.toJSON === 'function' ? event.candidate.toJSON() : event.candidate;
      if (link.signalingReady) this.#sendIce(link, candidate);
      else link.localIceQueue.push(candidate);
    };

    pc.onconnectionstatechange = () => {
      if (link.closed) return;
      const state = pc.connectionState;
      if (state === 'connected' || state === 'completed') {
        if (link.disconnectTimer) {
          this.#timers.clearTimeout(link.disconnectTimer);
          link.disconnectTimer = null;
        }
      } else if (state === 'disconnected') {
        if (!link.disconnectTimer) {
          link.disconnectTimer = this.#timers.setTimeout(() => {
            link.disconnectTimer = null;
            if (link.closed || pc.connectionState !== 'disconnected') return;
            const name = link.peerUsername || link.peerKey;
            this.#closeLink(link, 'disconnected');
            this.#emitError({ code: 'CONNECTION_LOST', peerKey: link.peerKey, message: `Connection to @${name} was lost.` });
          }, DISCONNECT_GRACE_MS);
        }
      } else if (state === 'failed') {
        this.#failLink(link, new Error(`Could not reach @${link.peerUsername || link.peerKey} directly. Make sure both devices are on the same Wi-Fi.`), { code: 'ICE_FAILED' });
      } else if (state === 'closed') {
        this.#closeLink(link, 'closed');
      }
    };

    pc.oniceconnectionstatechange = () => {
      if (link.closed) return;
      if (pc.iceConnectionState === 'failed') {
        this.#failLink(link, new Error(`Could not reach @${link.peerUsername || link.peerKey} directly. Make sure both devices are on the same Wi-Fi.`), { code: 'ICE_FAILED' });
      }
    };

    if (initiator) {
      const dc = pc.createDataChannel('lantern', { ordered: true });
      link.dc = dc;
      this.#wireDataChannel(link, dc);
    } else {
      pc.ondatachannel = (event) => {
        if (link.closed || link.dc) return;
        link.dc = event.channel;
        this.#wireDataChannel(link, link.dc);
      };
    }

    if (timeoutMs > 0) {
      link.timeout = this.#timers.setTimeout(() => {
        if (link.closed || link.state === 'connected') return;
        this.#failLink(link, new Error(`Connection to @${link.peerUsername || link.peerKey} timed out. Both devices must be on the same Wi-Fi.`), { code: 'TIMEOUT' });
      }, timeoutMs);
    }
    return link;
  }

  #installLink(link) {
    const existing = this.#links.get(link.peerKey);
    if (existing && existing !== link) this.#closeLink(existing, 'replaced', { silent: true });
    this.#links.set(link.peerKey, link);
    this.emit('state', { peerKey: link.peerKey, state: link.state });
  }

  #closeLink(link, reason, { silent = false } = {}) {
    if (!link || link.closed) return;
    link.closed = true;
    link.state = 'offline';
    this.#timers.clearTimeout(link.timeout);
    this.#timers.clearTimeout(link.disconnectTimer);
    link.timeout = null;
    link.disconnectTimer = null;
    try { link.dc?.close(); } catch { /* ignore */ }
    try { link.pc.close(); } catch { /* ignore */ }
    if (!link.peerKey) return;
    if (this.#links.get(link.peerKey) === link) this.#links.delete(link.peerKey);
    if (!silent) {
      this.emit('state', { peerKey: link.peerKey, state: this.getPeerState(link.peerKey) });
      this.emit('disconnected', { peerKey: link.peerKey, reason });
    }
  }

  #failLink(link, error, { code = 'CONNECTION_FAILED' } = {}) {
    if (!link || link.closed) return;
    const { peerKey, peerUsername } = link;
    this.#closeLink(link, code);
    this.#emitError({ code, peerKey, message: error?.message || 'The connection failed.' });
  }

  #emitError(detail) {
    this.emit('error', detail);
  }

  #publicIdentity() {
    return {
      username: this.identity.username,
      publicKeyJwk: canonicalPublicJwk(this.identity.publicKeyJwk),
      fingerprint: this.identity.fingerprint,
    };
  }

  #sendDc(link, value) {
    if (!link || link.closed || !link.dc || link.dc.readyState !== 'open') return false;
    try {
      link.dc.send(JSON.stringify(value));
      return true;
    } catch {
      return false;
    }
  }

  #wireDataChannel(link, dc) {
    dc.binaryType = 'arraybuffer';
    dc.onopen = () => {
      if (link.closed) return;
      if (!this.#sendDc(link, { t: 'hello', v: 1, identity: this.#publicIdentity() })) {
        this.#failLink(link, new Error('Could not start the encrypted handshake.'), { code: 'HANDSHAKE_FAILED' });
      }
    };
    dc.onclose = () => {
      if (link.closed) return;
      const name = link.peerUsername || link.peerKey;
      this.#closeLink(link, 'channel-closed');
      this.#emitError({ code: 'CONNECTION_CLOSED', peerKey: link.peerKey, message: `Connection to @${name} closed.` });
    };
    dc.onerror = () => {};
    dc.onmessage = (event) => {
      if (link.closed) return;
      const raw = event.data;
      if (typeof raw !== 'string' || raw.length > MAX_DC_MESSAGE) {
        this.#failLink(link, new LinkError('PROTOCOL_ERROR', 'Received an invalid peer message.'), { code: 'PROTOCOL_ERROR' });
        return;
      }
      link.inbox = link.inbox
        .then(() => this.#handleDcMessage(link, raw))
        .catch((error) => {
          if (link.closed) return;
          this.#failLink(link, error, { code: error?.code || 'PROTOCOL_ERROR' });
        });
    };
  }

  async #handleDcMessage(link, raw) {
    if (link.closed) return;
    let message;
    try {
      message = JSON.parse(raw);
    } catch {
      throw new LinkError('PROTOCOL_ERROR', 'Malformed control message.');
    }
    if (!message || typeof message !== 'object' || typeof message.t !== 'string') {
      throw new LinkError('PROTOCOL_ERROR', 'Malformed control message.');
    }
    switch (message.t) {
      case 'hello':
        await this.#handleHello(link, message);
        break;
      case 'confirm':
        await this.#handleConfirm(link, message);
        break;
      case 'msg':
        await this.#handleIncomingMessage(link, message);
        break;
      case 'ack':
        await this.#handleAck(link, message);
        break;
      default:
        throw new LinkError('PROTOCOL_ERROR', 'Unknown control message.');
    }
  }

  async #handleHello(link, message) {
    if (link.remoteIdentity) throw new LinkError('PROTOCOL_ERROR', 'Duplicate hello.');
    if (message.v !== 1 || !message.identity || typeof message.identity !== 'object') {
      throw new LinkError('PROTOCOL_ERROR', 'Malformed hello.');
    }
    const username = typeof message.identity.username === 'string' ? message.identity.username.trim() : '';
    if (!isValidUsername(username)) throw new LinkError('PROTOCOL_ERROR', 'The peer sent an invalid username.');
    const usernameKey = normalizeUsername(username);
    if (usernameKey !== link.peerKey) {
      throw new LinkError('PEER_MISMATCH', 'The peer announced a different username than expected.');
    }
    let publicKeyJwk;
    let actualFingerprint;
    try {
      const rawJwk = message.identity.publicKeyJwk;
      if (!rawJwk || typeof rawJwk !== 'object') throw new Error('missing key');
      publicKeyJwk = canonicalPublicJwk(rawJwk);
      actualFingerprint = await fingerprint(publicKeyJwk);
    } catch {
      throw new LinkError('PROTOCOL_ERROR', 'The peer sent an invalid public key.');
    }
    if (message.identity.fingerprint !== actualFingerprint) {
      throw new LinkError('FINGERPRINT_MISMATCH', 'The peer fingerprint does not match their public key.');
    }
    if (link.manualPeer) {
      let expectedKey = '';
      try { expectedKey = canonicalPublicJwkString(link.manualPeer.publicKeyJwk); } catch { expectedKey = ''; }
      const actualKey = canonicalPublicJwkString(publicKeyJwk);
      if (normalizeUsername(link.manualPeer.username) !== usernameKey || expectedKey !== actualKey || link.manualPeer.fingerprint !== actualFingerprint) {
        throw new LinkError('IDENTITY_MISMATCH', 'The connected peer does not match the identity in the connect code.');
      }
    }
    const peerIdentity = { username, usernameKey, publicKeyJwk, fingerprint: actualFingerprint };
    let trusted = false;
    try {
      trusted = Boolean(await this.verifyIdentity({ ...peerIdentity }));
    } catch {
      trusted = false;
    }
    if (!trusted) {
      this.#blocked.add(link.peerKey);
      throw new LinkError(
        'IDENTITY_CHANGED',
        `The safety number for @${username} changed. Connection blocked to protect your chat. Delete the chat to reset trust.`,
      );
    }
    const keys = await deriveSessionKeys(this.identity, peerIdentity);
    link.remoteIdentity = peerIdentity;
    link.sessionKeys = keys;
    link.helloDone = true;
    if (!this.#sendDc(link, { t: 'confirm', v: 1, tag: keys.confirmation })) {
      throw new LinkError('PROTOCOL_ERROR', 'Could not send key confirmation.');
    }
  }

  async #handleConfirm(link, message) {
    if (!link.helloDone || !link.sessionKeys) throw new LinkError('PROTOCOL_ERROR', 'Key confirmation arrived before hello.');
    if (link.confirmDone) throw new LinkError('PROTOCOL_ERROR', 'Duplicate key confirmation.');
    if (typeof message.tag !== 'string' || message.tag.length > 128) throw new LinkError('PROTOCOL_ERROR', 'Malformed key confirmation.');
    const valid = await verifySessionConfirmation(link.sessionKeys.confirmKey, link.sessionKeys.transcript, message.tag);
    if (!valid) throw new LinkError('KEY_CONFIRMATION_FAILED', 'The peer could not prove possession of their identity key.');
    link.confirmDone = true;
    if (link.closed || link.state === 'connected') return;
    this.#timers.clearTimeout(link.timeout);
    link.timeout = null;
    link.state = 'connected';
    try {
      await this.emitAsync('connected', {
        peerKey: link.peerKey,
        peer: link.remoteIdentity,
        sessionId: link.sessionId,
        manual: link.manual,
      });
    } catch {
      this.#emitError({ code: 'UI_HANDLER_ERROR', peerKey: link.peerKey, message: 'The connection succeeded, but the chat could not be prepared.' });
    }
    this.emit('state', { peerKey: link.peerKey, state: link.closed ? this.getPeerState(link.peerKey) : 'connected' });
  }

  async #handleIncomingMessage(link, message) {
    if (!link.helloDone || !link.confirmDone || !link.sessionKeys || !link.remoteIdentity) {
      throw new LinkError('PROTOCOL_ERROR', 'A message arrived before the secure handshake completed.');
    }
    if (message.v !== 1 || !isSafeId(message.id) || !Number.isSafeInteger(message.ts) || message.ts <= 0) {
      throw new LinkError('PROTOCOL_ERROR', 'Malformed message envelope.');
    }
    if (typeof message.iv !== 'string' || typeof message.ct !== 'string' || message.iv.length > 64 || message.ct.length > 9000) {
      throw new LinkError('PROTOCOL_ERROR', 'Malformed encrypted message.');
    }
    const aad = buildMessageAad({ from: link.peerKey, to: this.identity.usernameKey, id: message.id, ts: message.ts });
    let text;
    try {
      text = await decryptMessage(link.sessionKeys.key, { iv: message.iv, ct: message.ct }, aad);
    } catch {
      throw new LinkError('DECRYPTION_FAILED', 'A message failed authentication and was rejected.');
    }
    if (typeof text !== 'string' || text.length === 0 || text.length > MAX_MESSAGE_LENGTH) {
      throw new LinkError('PROTOCOL_ERROR', 'The peer sent an invalid message length.');
    }
    if (link.seenIds.has(message.id)) {
      this.#sendDc(link, { t: 'ack', v: 1, id: message.id });
      return;
    }
    link.seenIds.add(message.id);
    if (link.seenIds.size > MAX_SEEN_IDS) link.seenIds.delete(link.seenIds.values().next().value);
    try {
      await this.emitAsync('message', {
        peerKey: link.peerKey,
        peer: link.remoteIdentity,
        id: message.id,
        text,
        ts: message.ts,
      });
    } catch (error) {
      link.seenIds.delete(message.id);
      this.#emitError({ code: 'MESSAGE_NOT_SAVED', peerKey: link.peerKey, message: 'A received message could not be saved to this device.' });
      return;
    }
    this.#sendDc(link, { t: 'ack', v: 1, id: message.id });
  }

  async #handleAck(link, message) {
    if (!link.helloDone || !link.confirmDone) throw new LinkError('PROTOCOL_ERROR', 'Acknowledgment arrived before the secure handshake completed.');
    if (!isSafeId(message.id)) throw new LinkError('PROTOCOL_ERROR', 'Malformed acknowledgment.');
    try {
      await this.emitAsync('delivery', { peerKey: link.peerKey, id: message.id });
    } catch {
      this.#emitError({ code: 'ACK_NOT_SAVED', peerKey: link.peerKey, message: 'Delivery status could not be saved.' });
    }
  }
}
