// WebSocket client for the tiny local discovery/signaling server.
// Only presence and WebRTC SDP/ICE are exchanged here; chat messages never touch it.

import { Emitter } from './events.js';
import { isValidUsername, normalizeUsername, randomId } from './crypto.js';

const MAX_RETRY_MS = 10_000;

export class LocalSignaling extends Emitter {
  #url;
  #identity;
  #clientId;
  #WebSocketImpl;
  #ws = null;
  #status = 'idle';
  #peers = new Map();
  #retryTimer = null;
  #retryAttempt = 0;
  #stopped = true;
  #registered = false;
  #conflict = false;
  #generation = 0;
  #windowListeners = [];

  constructor({ url, identity, clientId = randomId(), WebSocketImpl = globalThis.WebSocket } = {}) {
    super();
    this.#url = url;
    this.#identity = identity;
    this.#clientId = clientId;
    this.#WebSocketImpl = WebSocketImpl;
  }

  get status() {
    return this.#status;
  }

  get online() {
    return this.#status === 'online';
  }

  get conflict() {
    return this.#conflict;
  }

  get clientId() {
    return this.#clientId;
  }

  listPeers() {
    return [...this.#peers.values()].map((peer) => ({ ...peer }));
  }

  #setStatus(status) {
    if (this.#status === status) return;
    this.#status = status;
    this.emit('status', status);
  }

  start() {
    if (!this.#stopped) return;
    this.#stopped = false;
    this.#conflict = false;
    this.#attachWindowListeners();
    this.#connect();
  }

  stop() {
    this.#stopped = true;
    this.#generation += 1;
    clearTimeout(this.#retryTimer);
    this.#retryTimer = null;
    this.#detachWindowListeners();
    this.#closeSocket();
    this.#registered = false;
    this.#clearPeers();
    this.#setStatus('idle');
  }

  reconnectNow() {
    if (this.#stopped) {
      this.start();
      return;
    }
    this.#conflict = false;
    this.#retryAttempt = 0;
    clearTimeout(this.#retryTimer);
    this.#retryTimer = null;
    this.#generation += 1;
    this.#closeSocket();
    this.#registered = false;
    this.#clearPeers();
    this.#connect();
  }

  #attachWindowListeners() {
    if (typeof window === 'undefined' || this.#windowListeners.length) return;
    const onOnline = () => {
      if (this.#status !== 'online' && !this.#conflict) this.reconnectNow();
    };
    const onOffline = () => {
      if (this.#ws && this.#status === 'online') this.#closeSocket();
    };
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    this.#windowListeners = [
      ['online', onOnline],
      ['offline', onOffline],
    ];
  }

  #detachWindowListeners() {
    if (typeof window === 'undefined') return;
    for (const [type, handler] of this.#windowListeners) window.removeEventListener(type, handler);
    this.#windowListeners = [];
  }

  #closeSocket() {
    const ws = this.#ws;
    this.#ws = null;
    if (!ws) return;
    ws.onopen = null;
    ws.onmessage = null;
    ws.onclose = null;
    ws.onerror = null;
    try {
      ws.close(1000, 'client closed');
    } catch {
      // Already closed.
    }
  }

  #clearPeers() {
    if (this.#peers.size === 0) return;
    this.#peers.clear();
    this.emit('presence', []);
  }

  #connect() {
    if (this.#stopped) return;
    if (typeof this.#WebSocketImpl !== 'function') {
      this.#setStatus('offline');
      this.emit('error', { code: 'NO_WEBSOCKET', message: 'This browser cannot connect to local discovery.' });
      return;
    }
    this.#setStatus('connecting');
    const generation = ++this.#generation;
    let ws;
    try {
      ws = new this.#WebSocketImpl(this.#url);
    } catch {
      this.#scheduleRetry(generation);
      return;
    }
    this.#ws = ws;

    ws.onopen = () => {
      if (generation !== this.#generation || ws !== this.#ws) return;
      try {
        ws.send(JSON.stringify({
          type: 'register',
          username: this.#identity.username,
          fingerprint: this.#identity.fingerprint,
          clientId: this.#clientId,
        }));
      } catch {
        // onclose will handle reconnection.
      }
    };

    ws.onmessage = (event) => {
      if (generation !== this.#generation || ws !== this.#ws) return;
      this.#handleMessage(event.data);
    };

    ws.onerror = () => {
      // Browsers do not expose details here; onclose performs cleanup and retry.
    };

    ws.onclose = () => {
      if (generation !== this.#generation || ws !== this.#ws) return;
      this.#ws = null;
      this.#registered = false;
      this.#clearPeers();
      if (this.#stopped) {
        this.#setStatus('idle');
        return;
      }
      if (this.#conflict) {
        this.#setStatus('offline');
        return;
      }
      this.#scheduleRetry(generation);
    };
  }

  #scheduleRetry(generation) {
    if (this.#stopped || generation !== this.#generation) return;
    this.#setStatus('offline');
    const delay = Math.min(1000 * 2 ** this.#retryAttempt, MAX_RETRY_MS);
    this.#retryAttempt = Math.min(this.#retryAttempt + 1, 6);
    clearTimeout(this.#retryTimer);
    this.#retryTimer = setTimeout(() => {
      if (this.#stopped || generation !== this.#generation) return;
      this.#connect();
    }, delay);
  }

  #handleMessage(raw) {
    if (typeof raw !== 'string' || raw.length > 160_000) return;
    let message;
    try {
      message = JSON.parse(raw);
    } catch {
      return;
    }
    if (!message || typeof message !== 'object' || typeof message.type !== 'string') return;

    if (message.type === 'welcome') {
      this.#registered = true;
      this.#retryAttempt = 0;
      this.#setStatus('online');
      this.emit('registered', { username: message.username });
      return;
    }
    if (message.type === 'presence') {
      const next = new Map();
      for (const peer of Array.isArray(message.peers) ? message.peers : []) {
        if (!peer || !isValidUsername(peer.username)) continue;
        const key = normalizeUsername(peer.key || peer.username);
        if (key === this.#identity.usernameKey) continue;
        next.set(key, {
          username: String(peer.username).trim(),
          key,
          fingerprint: typeof peer.fingerprint === 'string' ? peer.fingerprint : '',
        });
      }
      this.#peers = next;
      this.emit('presence', this.listPeers());
      return;
    }
    if (message.type === 'signal') {
      if (!message.fromKey || !message.data || typeof message.data !== 'object') return;
      this.emit('signal', {
        from: String(message.from || message.fromKey),
        fromKey: normalizeUsername(message.fromKey),
        data: message.data,
      });
      return;
    }
    if (message.type === 'error') {
      if (message.code === 'USERNAME_TAKEN') {
        this.#conflict = true;
        this.#registered = false;
        this.emit('conflict', message);
        this.#closeSocket();
        this.#clearPeers();
        this.#setStatus('offline');
        return;
      }
      this.emit('error', message);
    }
  }

  sendSignal(toKey, data) {
    if (!this.#registered || !this.#ws || this.#ws.readyState !== 1) return false;
    const target = normalizeUsername(toKey);
    if (!target || !data || typeof data !== 'object') return false;
    try {
      const payload = JSON.stringify({ type: 'signal', to: target, data });
      if (payload.length > 150_000) return false;
      this.#ws.send(payload);
      return true;
    } catch {
      return false;
    }
  }
}
