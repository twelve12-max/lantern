// Browser end-to-end check for Lantern Chat.
// Requires Google Chrome (or CHROME_PATH) and the dev dependency playwright-core.
// Run with: npm run test:e2e

import assert from 'node:assert/strict';
import { existsSync, mkdirSync } from 'node:fs';
import { chromium } from 'playwright-core';
import { createLanternServer } from '../server.js';

const CHROME_CANDIDATES = [
  process.env.CHROME_PATH,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
].filter(Boolean);
const executablePath = CHROME_CANDIDATES.find((candidate) => existsSync(candidate));
if (!executablePath) throw new Error('Google Chrome was not found. Set CHROME_PATH to run the E2E test.');

const SHOTS = 'test-results/e2e';
mkdirSync(SHOTS, { recursive: true });

let server;
let browser;
const browserProblems = [];
let stepNumber = 0;

function step(label) {
  stepNumber += 1;
  console.log(`\n[${String(stepNumber).padStart(2, '0')}] ${label}`);
}

function watchPage(page, label) {
  page.on('pageerror', (error) => browserProblems.push(`${label} pageerror: ${error.message}`));
  page.on('console', (message) => {
    if (message.type() !== 'error') return;
    const text = message.text();
    if (text.includes('Password forms should have')) return;
    browserProblems.push(`${label} console.error: ${text}`);
  });
}

const waitForText = (page, selector, text, timeout = 12_000) => page.waitForFunction(
  ({ selector: sel, text: wanted }) => [...document.querySelectorAll(sel)].some((el) => el.textContent.trim() === wanted),
  { selector, text },
  { timeout },
);

const waitConnected = (page, timeout = 20_000) => page.waitForFunction(
  () => document.querySelector('#chat-status-text')?.textContent === 'Connected · end-to-end encrypted',
  null,
  { timeout },
);

const waitDiscoveryOnline = (page, timeout = 12_000) => page.waitForFunction(
  () => document.querySelector('#discovery-pill')?.dataset.status === 'online',
  null,
  { timeout },
);

async function register(page, username, password) {
  await page.goto(serverUrl, { waitUntil: 'domcontentloaded' });
  await page.waitForSelector('#auth-register:not([hidden])');
  await page.fill('#reg-username', username);
  await page.fill('#reg-password', password);
  await page.fill('#reg-confirm', password);
  await page.click('#register-submit');
  await page.waitForSelector('#app-view:not([hidden])', { timeout: 20_000 });
}

async function unlockWith(page, password) {
  await page.waitForSelector('#auth-unlock:not([hidden])');
  await page.fill('#unlock-password', password);
  await page.click('#unlock-submit');
}

async function safetyNumberFor(page) {
  await page.click('#safety-btn');
  await page.waitForSelector('#verify-dialog[open]');
  await page.waitForFunction(
    () => /^\d{5}( \d{5}){5}$/.test(document.querySelector('#safety-number')?.textContent || ''),
    null,
    { timeout: 8000 },
  );
  const value = (await page.locator('#safety-number').textContent()).trim();
  await page.click('#verify-dialog [data-close-dialog]');
  await page.waitForSelector('#verify-dialog', { state: 'hidden' });
  return value;
}

async function waitForQr(page, selector) {
  await page.waitForFunction((sel) => {
    const img = document.querySelector(sel);
    return Boolean(img) && img.complete && img.naturalWidth > 0 && img.src.startsWith('data:image/');
  }, selector, { timeout: 10_000 });
}

async function decodeQrFromPage(page, imgSelector) {
  return page.evaluate(async (selector) => {
    const img = document.querySelector(selector);
    const canvas = document.createElement('canvas');
    canvas.width = img.naturalWidth;
    canvas.height = img.naturalHeight;
    const context = canvas.getContext('2d');
    context.fillStyle = '#ffffff';
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.drawImage(img, 0, 0);
    const { decodeQrFromCanvas } = await import('/js/qr.js');
    return decodeQrFromCanvas(canvas);
  }, imgSelector);
}

async function shot(page, name) {
  const file = name.endsWith('.png') ? name : `${name}.png`;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      await page.screenshot({ path: `${SHOTS}/${file}`, animations: 'disabled' });
      return;
    } catch (error) {
      if (attempt === 2) throw error;
      await page.waitForTimeout(250);
    }
  }
}

let serverUrl;

try {
  step('Starting a throwaway HTTPS server');
  server = await createLanternServer({ port: 0, host: '127.0.0.1', secure: true, log: () => {}, errorLog: () => {} });
  assert.equal(server.secure, true, 'HTTPS should be enabled');
  serverUrl = `https://localhost:${server.port}/`;
  console.log(`Server ready at ${serverUrl}`);

  // WebRTC mDNS obfuscation cannot resolve across isolated headless test contexts.
  // Real browsers on a shared Wi-Fi resolve .local candidates; tests use raw host candidates.
  browser = await chromium.launch({
    executablePath,
    headless: true,
    args: ['--disable-features=WebRtcHideLocalIpsWithMdns'],
  });

  const contextA = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 860 } });
  const contextB = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 390, height: 844 } });
  await contextA.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => {});
  const pageA = await contextA.newPage();
  const pageB = await contextB.newPage();
  watchPage(pageA, 'Alice');
  watchPage(pageB, 'Bob');

  // ── 1. Registration, validation, and presence ────────────────────────────
  step('Registration validation and local profile creation');
  await pageA.goto(serverUrl, { waitUntil: 'domcontentloaded' });
  await pageA.waitForSelector('#auth-register:not([hidden])');
  assert.equal(await pageA.locator('#app-view').isVisible(), false);
  await shot(pageA, '01-auth.png');

  await pageA.fill('#reg-username', 'a');
  await pageA.fill('#reg-password', 'alice-password-1');
  await pageA.fill('#reg-confirm', 'alice-password-1');
  await pageA.click('#register-submit');
  await pageA.waitForSelector('#register-error:not([hidden])');
  assert.match(await pageA.locator('#register-error').textContent(), /Username must be/);

  await pageA.fill('#reg-username', 'Alice');
  await pageA.fill('#reg-password', 'short');
  await pageA.fill('#reg-confirm', 'short');
  await pageA.click('#register-submit');
  await pageA.waitForFunction(() => document.querySelector('#register-error')?.textContent.includes('at least 8'));

  await pageA.fill('#reg-password', 'alice-password-1');
  await pageA.fill('#reg-confirm', 'alice-password-2');
  await pageA.click('#register-submit');
  await pageA.waitForFunction(() => document.querySelector('#register-error')?.textContent.includes('do not match'));

  await pageA.fill('#reg-confirm', 'alice-password-1');
  await pageA.click('#register-submit');
  await pageA.waitForSelector('#app-view:not([hidden])', { timeout: 20_000 });
  await waitDiscoveryOnline(pageA);
  assert.equal((await pageA.locator('#me-name').textContent()).trim(), 'Alice');

  // Confirm the vault row in IndexedDB holds no plaintext username or password.
  const rawVault = await pageA.evaluate(async () => {
    const db = await new Promise((resolve, reject) => {
      const request = indexedDB.open('lantern-chat');
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const tx = db.transaction('vault', 'readonly');
    const row = await new Promise((resolve, reject) => {
      const request = tx.objectStore('vault').get('primary');
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    db.close();
    return JSON.stringify(row);
  });
  assert.ok(!rawVault.includes('Alice') && !rawVault.includes('alice-password-1'), 'vault must not contain plaintext credentials');

  await register(pageB, 'Bob', 'bob-password-2');
  await waitDiscoveryOnline(pageB);
  await waitDiscoveryOnline(pageA);
  await pageA.waitForFunction(() => document.querySelector('#discovery-label')?.textContent.includes('1 online'));
  await pageB.waitForFunction(() => document.querySelector('#discovery-label')?.textContent.includes('1 online'));
  console.log('✓ Alice and Bob registered; encrypted vault verified; both visible on local discovery.');

  // ── 2. New chat via online username search ───────────────────────────────
  step('New chat: search online usernames, connect directly, mobile layout');
  await pageA.click('#new-chat-btn');
  await pageA.waitForSelector('#new-chat-dialog[open]');
  await pageA.waitForSelector('#peer-list .peer-item');
  await pageA.fill('#peer-search', 'zzz');
  await pageA.waitForFunction(() => document.querySelector('#peer-list')?.textContent.includes('No matching usernames'));
  await pageA.fill('#peer-search', 'bo');
  await pageA.waitForFunction(() => document.querySelectorAll('#peer-list .peer-item').length === 1);
  await shot(pageA, '02-new-chat.png');
  await pageA.click('#peer-list .peer-item');
  await pageA.waitForSelector('#new-chat-dialog', { state: 'hidden' });
  await waitConnected(pageA);
  await waitConnected(pageB);

  assert.equal((await pageA.locator('#chat-name').textContent()).trim(), 'Bob');
  assert.equal((await pageB.locator('#chat-name').textContent()).trim(), 'Alice');
  assert.equal(await pageB.locator('.sidebar').isVisible(), false, 'mobile chat hides the conversation list');
  assert.equal(await pageB.locator('#back-btn').isVisible(), true, 'mobile chat shows a back button');
  assert.match((await pageA.locator('.conv-item').first().textContent()), /Bob[\s\S]*Connected/);
  console.log('✓ Direct WebRTC connection established; conversation appears in both sidebars.');

  // ── 3. Encrypted messaging and delivery acks ─────────────────────────────
  step('Send, receive, decrypt, and acknowledge messages');
  const firstText = 'Hello Bob, this is private!';
  await pageA.fill('#message-input', firstText);
  await pageA.click('#send-btn');
  await waitForText(pageB, '.msg-row.from-them .msg-text', firstText);
  await pageA.waitForFunction(() => document.querySelector('.msg-row.from-me .msg-status')?.dataset.status === 'delivered');

  const replyText = 'Hi Alice! Got it 🔒';
  await pageB.fill('#message-input', replyText);
  await pageB.press('#message-input', 'Enter');
  await waitForText(pageA, '.msg-row.from-them .msg-text', replyText);
  await pageB.waitForFunction(() => document.querySelector('.msg-row.from-me .msg-status')?.dataset.status === 'delivered');

  await pageB.fill('#message-input', '🔒✨');
  await pageB.click('#send-btn');
  await pageA.waitForFunction(() => [...document.querySelectorAll('.msg-row.from-them.emoji-only .msg-text')].some((el) => el.textContent === '🔒✨'));
  await shot(pageA, '03-chat-desktop.png');
  await shot(pageB, '04-chat-mobile.png');
  assert.equal(await pageA.title(), 'Bob — Lantern');
  console.log('✓ Messages decrypted and rendered; delivered acknowledgments update to double checks.');

  // ── 4. Mobile unread counts and navigation ───────────────────────────────
  step('Mobile back navigation, unread badge, and read clearing');
  await pageB.click('#back-btn');
  await pageB.waitForFunction(() => window.getComputedStyle(document.querySelector('.sidebar')).display !== 'none');
  await pageB.waitForFunction(() => window.getComputedStyle(document.querySelector('.chat-pane')).display === 'none');
  const awayText = 'While you were away';
  await pageA.fill('#message-input', awayText);
  await pageA.click('#send-btn');
  await pageB.waitForSelector('.conv-item .unread-badge');
  assert.equal((await pageB.locator('.conv-item .unread-badge').textContent()).trim(), '1');
  assert.match(await pageB.locator('.conv-preview').textContent(), new RegExp(awayText));
  assert.equal(await pageB.title(), '(1) Lantern');
  await shot(pageB, '05-mobile-unread.png');
  await pageB.click('.conv-item');
  await waitForText(pageB, '.msg-row.from-them .msg-text', awayText);
  await pageB.waitForFunction(() => !document.querySelector('.unread-badge') && document.title === 'Alice — Lantern');
  assert.equal(await pageB.locator('.unread-badge').count(), 0);
  console.log('✓ Unread count, title, preview, and read state work on the mobile layout.');

  // ── 5. Safety number verification ────────────────────────────────────────
  step('Compare safety numbers and mark contact as verified');
  const safetyA = await safetyNumberFor(pageA);
  const safetyB = await safetyNumberFor(pageB);
  assert.equal(safetyA, safetyB, 'both sides must compute the same safety number');
  assert.match(safetyA, /^\d{5}( \d{5}){5}$/);

  await pageA.click('#safety-btn');
  await pageA.waitForSelector('#verify-dialog[open]');
  await pageA.waitForFunction(() => /^\d{5}( \d{5}){5}$/.test(document.querySelector('#safety-number')?.textContent || ''));
  assert.equal((await pageA.locator('#safety-number').textContent()).trim(), safetyA);
  assert.match(await pageA.locator('#peer-fingerprint').textContent(), /^[0-9A-F]{4}( [0-9A-F]{4}){4}$/);
  await shot(pageA, '06-verify.png');
  await pageA.click('#toggle-verify-btn');
  await pageA.waitForFunction(() => document.querySelector('#toggle-verify-btn')?.textContent.includes('Remove verification'));
  await pageA.click('#verify-dialog [data-close-dialog]');
  await pageA.waitForSelector('#verify-dialog', { state: 'hidden' });
  assert.equal(await pageA.locator('#safety-verified').isVisible(), true);
  assert.equal(await pageA.locator('#safety-fp').isVisible(), false);
  console.log(`✓ Matching safety number ${safetyA}; Alice's header shows Verified.`);

  // ── 6. Permanent per-message deletion ────────────────────────────────────
  step('Delete a single message permanently on one device');
  const doomedText = 'Delete me please';
  await pageA.fill('#message-input', doomedText);
  await pageA.click('#send-btn');
  await waitForText(pageB, '.msg-row.from-them .msg-text', doomedText);
  await pageA.waitForFunction(() => document.querySelector('.msg-row.from-me:last-of-type .msg-status')?.dataset.status === 'delivered' || [...document.querySelectorAll('.msg-row.from-me .msg-status')].every((el) => el.dataset.status === 'delivered'));

  const doomedRow = pageA.locator('.msg-row.from-me').filter({ hasText: doomedText });
  await doomedRow.hover();
  await doomedRow.locator('.msg-delete').click();
  await pageA.waitForFunction((text) => ![...document.querySelectorAll('.msg-text')].some((el) => el.textContent === text), doomedText);
  assert.equal(await pageA.locator('.msg-row', { hasText: doomedText }).count(), 0);
  assert.equal(await pageA.locator('.msg-row.from-me .msg-text', { hasText: awayText }).count(), 1, 'older messages stay');
  assert.equal((await pageA.locator('.conv-preview').textContent()).trim(), `You: ${awayText}`);
  assert.equal(await pageB.locator('.msg-text', { hasText: doomedText }).count(), 1, 'deletion is local to the device');
  console.log('✓ Message removed from Alice and her preview; Bob keeps his own copy.');

  // ── 7. Lock / unlock and automatic reconnection ──────────────────────────
  step('Lock, wrong-password rejection, unlock, encrypted data intact, auto reconnect');
  await pageA.click('#lock-btn');
  await pageA.waitForSelector('#auth-unlock:not([hidden])');
  assert.equal(await pageA.locator('#app-view').isVisible(), false);
  await pageA.fill('#unlock-password', 'definitely-wrong');
  await pageA.click('#unlock-submit');
  await pageA.waitForFunction(() => document.querySelector('#unlock-error')?.textContent.includes('Incorrect password'));
  assert.equal(await pageA.locator('#app-view').isVisible(), false);

  await unlockWith(pageA, 'alice-password-1');
  await pageA.waitForSelector('#app-view:not([hidden])', { timeout: 20_000 });
  await pageA.waitForSelector('.conv-item');
  assert.equal((await pageA.locator('.me-info strong').textContent()).trim(), 'Alice');
  await pageA.click('.conv-item');
  await waitForText(pageA, '.msg-row.from-me .msg-text', firstText);
  await waitForText(pageA, '.msg-row.from-them .msg-text', replyText);
  assert.equal(await pageA.locator('.msg-text', { hasText: doomedText }).count(), 0);
  assert.equal(await pageA.locator('#safety-verified').isVisible(), true);
  await waitConnected(pageA);
  await waitConnected(pageB);
  console.log('✓ Alice unlocked with history, verification, and deletion intact; WebRTC reconnected.');

  // ── 8. Reload persistence for Bob ────────────────────────────────────────
  step('Full page reload on Bob: unlock required, history persists, reconnect');
  await pageB.reload({ waitUntil: 'domcontentloaded' });
  await pageB.waitForSelector('#auth-unlock:not([hidden])');
  await pageB.fill('#unlock-password', 'nope-nope');
  await pageB.click('#unlock-submit');
  await pageB.waitForFunction(() => document.querySelector('#unlock-error')?.textContent.includes('Incorrect password'));
  await unlockWith(pageB, 'bob-password-2');
  await pageB.waitForSelector('#app-view:not([hidden])', { timeout: 20_000 });
  await pageB.waitForSelector('.conv-item');
  await pageB.click('.conv-item');
  await waitForText(pageB, '.msg-row.from-them .msg-text', firstText);
  await waitForText(pageB, '.msg-row.from-them .msg-text', doomedText);
  assert.equal(await pageB.locator('#safety-verified').isVisible(), false, 'verification is per-device');
  await pageB.waitForFunction(() => document.querySelector('#safety-fp')?.hidden === false);
  assert.equal(await pageB.locator('#safety-btn').isVisible(), true);
  assert.match(await pageB.locator('#safety-btn').getAttribute('title'), /verify/i);
  await waitConnected(pageB);
  await waitConnected(pageA);
  console.log('✓ Bob unlocked after a reload; encrypted history survived; auto reconnect succeeded.');

  // ── 9. Sidebar search ────────────────────────────────────────────────────
  step('Search conversations and clear the filter');
  await pageA.fill('#conv-search', 'zzz');
  await pageA.waitForFunction(() => document.querySelector('#conv-list .conv-empty')?.textContent.includes('No matching chats'));
  await pageA.click('#conv-list [data-action="clear-search"]');
  await pageA.waitForSelector('#conv-list .conv-item');
  assert.equal(await pageA.locator('#conv-search').inputValue(), '');
  console.log('✓ Sidebar search filters and clears correctly.');

  // ── 10. Delete a whole conversation permanently ──────────────────────────
  step('Delete conversation: cancel path, confirm path, and reload check');
  await pageB.click('#delete-chat-btn');
  await pageB.waitForSelector('#confirm-dialog[open]');
  assert.match(await pageB.locator('#confirm-title').textContent(), /Delete chat with Alice/);
  await pageB.click('#confirm-cancel');
  await pageB.waitForSelector('#confirm-dialog', { state: 'hidden' });
  assert.equal(await pageB.locator('.conv-item').count(), 1, 'cancel keeps the conversation');

  await pageB.click('#delete-chat-btn');
  await pageB.waitForSelector('#confirm-dialog[open]');
  await pageB.click('#confirm-ok');
  await pageB.waitForSelector('#confirm-dialog', { state: 'hidden' });
  await pageB.waitForFunction(() => document.querySelectorAll('.conv-item').length === 0);
  await pageB.waitForFunction(() => document.querySelector('#conv-list .conv-empty')?.textContent.includes('No chats yet'));
  assert.equal(await pageB.locator('#chat-view').isVisible(), false);
  assert.equal(await pageB.title(), 'Lantern');
  await shot(pageB, '07-after-delete.png');

  await pageB.reload({ waitUntil: 'domcontentloaded' });
  await pageB.waitForSelector('#auth-unlock:not([hidden])');
  await unlockWith(pageB, 'bob-password-2');
  await pageB.waitForSelector('#app-view:not([hidden])', { timeout: 20_000 });
  await pageB.waitForFunction(() => document.querySelector('#conv-list .conv-empty')?.textContent.includes('No chats yet'));
  assert.equal(await pageB.locator('.conv-item').count(), 0);
  console.log('✓ Cancel preserves the chat; confirming permanently removes it across a reload.');

  // ── 11. Manual / QR connection with discovery disabled ───────────────────
  step('Manual / QR flow with WebSocket discovery blocked in both browsers');
  const blockWebSocket = () => {
    class BlockedWebSocket {
      constructor() { throw new Error('Local discovery is disabled for this manual-mode test.'); }
    }
    Object.defineProperty(window, 'WebSocket', { value: BlockedWebSocket, configurable: true, writable: true });
  };
  const contextC = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 920 } });
  const contextD = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1200, height: 900 } });
  await contextC.addInitScript(blockWebSocket);
  await contextD.addInitScript(blockWebSocket);
  await contextC.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => {});
  await contextD.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => {});
  const pageC = await contextC.newPage();
  const pageD = await contextD.newPage();
  watchPage(pageC, 'Carol');
  watchPage(pageD, 'Dave');

  await register(pageC, 'Carol', 'carol-password-3');
  await register(pageD, 'Dave', 'dave-password-4');
  await pageC.waitForSelector('#discovery-pill[data-status="offline"]');
  await pageD.waitForSelector('#discovery-pill[data-status="offline"]');
  assert.match((await pageC.locator('#discovery-label').textContent()).trim(), /Discovery offline/);

  await pageC.click('#new-chat-btn');
  await pageC.waitForSelector('#new-chat-dialog[open]');
  assert.match(await pageC.locator('#peer-list').textContent(), /Local discovery is unavailable/);
  await pageC.click('#new-chat-dialog [data-close-dialog]');
  await pageC.waitForSelector('#new-chat-dialog', { state: 'hidden' });

  // Carol: host side, generate invite.
  await pageC.click('#manual-btn');
  await pageC.waitForSelector('#manual-dialog[open]');
  await pageC.click('#apply-answer-btn');
  await pageC.waitForFunction(() => document.querySelector('#manual-status')?.dataset.type === 'error');
  assert.match(await pageC.locator('#manual-status').textContent(), /Paste the reply code/);

  await pageC.click('#create-offer-btn');
  await pageC.waitForSelector('#offer-output:not([hidden])');
  await waitForQr(pageC, '#offer-qr');
  const offerCode = await pageC.locator('#offer-code').inputValue();
  assert.match(offerCode, /^LC1[ZJ]\./);
  assert.equal(await decodeQrFromPage(pageC, '#offer-qr'), offerCode, 'host QR must decode back to the invite code');
  assert.match(await pageC.locator('#offer-size-note').textContent(), /KB/);
  await shot(pageC, '08-manual-invite.png');

  // Dave: join side, reject garbage, then generate a reply.
  await pageD.click('#manual-btn');
  await pageD.waitForSelector('#manual-dialog[open]');
  await pageD.click('#manual-tab-join');
  await pageD.waitForSelector('#manual-join:not([hidden])');
  await pageD.fill('#offer-input', 'definitely not a lantern code');
  await pageD.click('#generate-answer-btn');
  await pageD.waitForFunction(() => document.querySelector('#manual-status')?.dataset.type === 'error');
  assert.match(await pageD.locator('#manual-status').textContent(), /not a valid Lantern/i);

  await pageD.fill('#offer-input', offerCode);
  await pageD.click('#generate-answer-btn');
  await pageD.waitForSelector('#reply-output:not([hidden])');
  await waitForQr(pageD, '#reply-qr');
  const replyCode = await pageD.locator('#reply-code').inputValue();
  assert.match(replyCode, /^LC1[ZJ]\./);
  assert.equal(await decodeQrFromPage(pageD, '#reply-qr'), replyCode, 'join QR must decode back to the reply code');
  await shot(pageD, '09-manual-reply.png');

  // Carol: apply reply. Both sides should complete the handshake without any discovery server.
  await pageC.fill('#answer-input', replyCode);
  await pageC.click('#apply-answer-btn');
  await waitConnected(pageC, 25_000);
  await waitConnected(pageD, 25_000);

  // Manual dialogs auto-close once connected.
  await pageC.waitForSelector('#manual-dialog', { state: 'hidden', timeout: 5000 });
  await pageD.waitForSelector('#manual-dialog', { state: 'hidden', timeout: 5000 });
  assert.equal((await pageC.locator('#chat-name').textContent()).trim(), 'Dave');
  assert.equal((await pageD.locator('#chat-name').textContent()).trim(), 'Carol');

  const manualText = 'Manual mode works without discovery';
  await pageC.fill('#message-input', manualText);
  await pageC.click('#send-btn');
  await waitForText(pageD, '.msg-row.from-them .msg-text', manualText);
  await pageC.waitForFunction(() => document.querySelector('.msg-row.from-me .msg-status')?.dataset.status === 'delivered');
  const safetyC = await safetyNumberFor(pageC);
  const safetyD = await safetyNumberFor(pageD);
  assert.equal(safetyC, safetyD);
  await shot(pageC, '10-manual-chat.png');
  console.log('✓ Manual invite/reply + QR round-trip connected Carol and Dave with WebSockets blocked.');

  // ── 12. Lock and erase local profile ─────────────────────────────────────
  step('Lock and erase Dave’s local profile');
  await pageD.click('#lock-btn');
  await pageD.waitForSelector('#auth-unlock:not([hidden])');
  await pageD.click('#erase-profile-btn');
  await pageD.waitForSelector('#confirm-dialog[open]');
  assert.match(await pageD.locator('#confirm-title').textContent(), /Erase local profile/);
  await pageD.click('#confirm-ok');
  await pageD.waitForSelector('#auth-register:not([hidden])', { timeout: 10_000 });
  assert.equal(await pageD.locator('#app-view').isVisible(), false);

  await pageD.reload({ waitUntil: 'domcontentloaded' });
  await pageD.waitForSelector('#auth-register:not([hidden])');
  assert.equal(await pageD.locator('#auth-unlock').isVisible(), false);
  console.log('✓ Erasing removed the vault and its history; reload starts at registration.');

  step('Checking browser logs and shutting down');
  await pageA.waitForTimeout(300);
  assert.deepEqual(browserProblems, [], 'browser should not report console errors or uncaught exceptions');
  await contextA.close();
  await contextB.close();
  await contextC.close();
  await contextD.close();
  console.log('\nAll E2E checks passed.');
} catch (error) {
  console.error('\nE2E test failed:', error);
  if (browserProblems.length) console.error('\nBrowser problems:\n' + browserProblems.map((line) => `  - ${line}`).join('\n'));
  process.exitCode = 1;
} finally {
  await browser?.close().catch(() => {});
  await server?.close().catch(() => {});
}
