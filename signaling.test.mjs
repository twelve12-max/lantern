import test from 'node:test';
import assert from 'node:assert/strict';
import { createLanternServer } from '../server.js';

function makeClient(url) {
  const ws = new WebSocket(url);
  const queue = [];
  const waiters = [];
  ws.addEventListener('message', (event) => {
    const value = JSON.parse(event.data);
    const waiter = waiters.shift();
    if (waiter) waiter(value);
    else queue.push(value);
  });
  const opened = new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', () => reject(new Error('WebSocket connection failed')), { once: true });
  });
  return {
    ws,
    opened,
    send(value) { ws.send(JSON.stringify(value)); },
    next(timeoutMs = 3000) {
      if (queue.length) return Promise.resolve(queue.shift());
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const i = waiters.indexOf(onMessage);
          if (i >= 0) waiters.splice(i, 1);
          reject(new Error('Timed out waiting for a WebSocket message'));
        }, timeoutMs);
        const onMessage = (value) => {
          clearTimeout(timer);
          resolve(value);
        };
        waiters.push(onMessage);
      });
    },
    close() { try { ws.close(); } catch { /* ignore */ } },
  };
}

async function registerClient(wsUrl, username, clientId = `client-${username}-0001`) {
  const client = makeClient(wsUrl);
  await client.opened;
  client.send({ type: 'register', username, fingerprint: 'AAAA BBBB CCCC DDDD EEEE', clientId });
  const welcome = await client.next();
  assert.equal(welcome.type, 'welcome');
  assert.equal(welcome.username, username);
  return client;
}

async function withServer(fn, opts = {}) {
  const logs = [];
  const instance = await createLanternServer({
    port: 0, host: '127.0.0.1', secure: false, log: (...a) => logs.push(a.join(' ')), errorLog: (...a) => logs.push(a.join(' ')), ...opts,
  });
  const wsUrl = `ws://127.0.0.1:${instance.port}/ws`;
  const base = `http://127.0.0.1:${instance.port}`;
  try {
    await fn({ instance, wsUrl, base, logs });
  } finally {
    await instance.close();
  }
}

test('health endpoint and static app are served with strict security headers', async () => {
  await withServer(async ({ base }) => {
    const health = await fetch(`${base}/api/health`).then((r) => r.json());
    assert.equal(health.ok, true);
    assert.equal(health.service, 'lantern-chat');
    assert.equal(health.secure, false);

    const index = await fetch(`${base}/`);
    assert.equal(index.status, 200);
    assert.match(index.headers.get('content-type'), /text\/html/);
    assert.match(index.headers.get('content-security-policy'), /default-src 'self'/);
    assert.match(index.headers.get('content-security-policy'), /connect-src 'self' ws: wss:/);
    assert.equal(index.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(index.headers.get('cache-control'), 'no-store');

    const traversal = await fetch(`${base}/..%2f..%2fpackage.json`);
    assert.equal(traversal.status, 403);
    const missing = await fetch(`${base}/nope.txt`);
    assert.equal(missing.status, 404);
    const post = await fetch(`${base}/api/health`, { method: 'POST' });
    assert.equal(post.status, 405);
  });
});

test('two peers register, see each other in presence, and relay signaling only to the target', async () => {
  await withServer(async ({ wsUrl }) => {
    const alice = await registerClient(wsUrl, 'Alice');
    const alicePresence1 = await alice.next();
    assert.deepEqual(alicePresence1, { type: 'presence', peers: [] });

    const bob = await registerClient(wsUrl, 'Bob');
    const bobPresence = await bob.next();
    assert.deepEqual(bobPresence.peers.map((p) => [p.username, p.key]), [['Alice', 'alice']]);
    const alicePresence = await alice.next();
    assert.deepEqual(alicePresence.peers.map((p) => [p.username, p.key]), [['Bob', 'bob']]);

    // Relay an offer-shaped object; the server must add the authenticated "from".
    alice.send({
      type: 'signal', to: 'BOB',
      data: { kind: 'offer', sessionId: 'session_12345678', sdp: { type: 'offer', sdp: 'v=0\r\n' } },
    });
    const relayed = await bob.next();
    assert.equal(relayed.type, 'signal');
    assert.equal(relayed.from, 'Alice');
    assert.equal(relayed.fromKey, 'alice');
    assert.equal(relayed.data.kind, 'offer');
    assert.equal(relayed.data.sdp.sdp, 'v=0\r\n');

    // Bob replies; Alice receives it.
    bob.send({ type: 'signal', to: 'alice', data: { kind: 'answer', sessionId: 'session_12345678' } });
    const answer = await alice.next();
    assert.equal(answer.from, 'Bob');
    assert.equal(answer.fromKey, 'bob');
    assert.equal(answer.data.kind, 'answer');

    // Signaling to an offline user produces an error only for the sender.
    alice.send({ type: 'signal', to: 'carol', data: { kind: 'request' } });
    const offline = await alice.next();
    assert.equal(offline.type, 'error');
    assert.equal(offline.code, 'PEER_OFFLINE');
    assert.equal(offline.to, 'carol');

    // Closing Bob updates Alice's presence list.
    bob.close();
    await new Promise((resolve) => bob.ws.addEventListener('close', resolve, { once: true }));
    const afterClose = await alice.next();
    assert.equal(afterClose.type, 'presence');
    assert.deepEqual(afterClose.peers, []);
    alice.close();
  });
});

test('a duplicate username from another tab is rejected, while the same tab can reconnect', async () => {
  await withServer(async ({ wsUrl }) => {
    const first = await registerClient(wsUrl, 'Alice', 'client-alice-0001');
    await first.next(); // initial presence

    const intruder = makeClient(wsUrl);
    await intruder.opened;
    intruder.send({ type: 'register', username: 'alice', fingerprint: '', clientId: 'client-other-0002' });
    const error = await intruder.next();
    assert.equal(error.type, 'error');
    assert.equal(error.code, 'USERNAME_TAKEN');
    await new Promise((resolve) => intruder.ws.addEventListener('close', resolve, { once: true }));

    const replacement = await registerClient(wsUrl, 'Alice', 'client-alice-0001');
    const presence = await replacement.next();
    assert.deepEqual(presence.peers, []);
    await new Promise((resolve) => first.ws.addEventListener('close', resolve, { once: true }));
    replacement.close();
  });
});

test('signals before registration are rejected and invalid JSON does not crash the server', async () => {
  await withServer(async ({ wsUrl, base }) => {
    const client = makeClient(wsUrl);
    await client.opened;
    client.ws.send('not json');
    const bad = await client.next();
    assert.equal(bad.code, 'BAD_JSON');
    client.send({ type: 'signal', to: 'bob', data: {} });
    const notRegistered = await client.next();
    assert.equal(notRegistered.code, 'NOT_REGISTERED');
    client.close();
    const health = await fetch(`${base}/api/health`).then((r) => r.json());
    assert.equal(health.ok, true);
  });
});
