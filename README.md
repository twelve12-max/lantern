# Lantern Chat

A local-first, end-to-end encrypted chat app for people on the same Wi-Fi. It looks and feels like a modern messenger, but there is no cloud account, no external server, and no relay: two browsers talk **directly** to each other over a WebRTC data channel, and every message is encrypted on the sender's device and decrypted only on the recipient's device.

The project ships a tiny, **zero-dependency** Node.js server that does only two things:

1. Serves the static web app over HTTPS (so phones and other devices get the secure context Web Crypto requires).
2. Relays presence (who is online) and WebRTC signaling (SDP / ICE) between browsers on the LAN.

Chat messages never pass through the server. If you do not want to run the server at all, the **Manual / QR** mode lets two devices connect by exchanging text codes or QR codes through any channel you trust.

---

## Features

- **Accounts stay on your device.** Pick a username and a password (8+ characters). The password is never stored; it derives the keys that encrypt your identity, contacts, and chat history in IndexedDB.
- **Lock and unlock.** Lock with one click, or reload the page. A wrong password is rejected; your data is unreadable without the right one.
- **Encrypted local history.** Conversations, contacts, messages, and your identity key pair are stored as AES-256-GCM records in IndexedDB and survive reloads and restarts until you delete them.
- **True end-to-end encryption.** A fresh ECDH P-256 shared secret is derived for every peer connection and bound to both usernames. Every message gets its own AES-GCM-256 ciphertext with a unique random 12-byte IV.
- **Verifiable identities.** Each account has a public-key fingerprint and a 30-digit safety number shown in the chat header and in a verification dialog. Mark a contact as verified after comparing in person. If their key ever changes, the connection is blocked automatically and you must delete the chat to reset trust.
- **Direct WebRTC transport.** Ordered `RTCDataChannel`, no STUN, no TURN, no external infrastructure. Auto-connects when both people are online; shows clear connection states when they are not.
- **Manual / QR connection.** Works with the discovery server completely unreachable. One side generates a compressed invite (text or QR), the other replies with an answer code/QR, and the first side applies it. Codes carry SDP and public identity only.
- **Familiar messenger UI.** Conversation sidebar with previews, timestamps, unread badges, online/connected indicators and search; chat pane with day dividers, message grouping, delivery checks (sent ✓ / delivered ✓✓), large emoji rendering, a mobile layout with back navigation, and a system-aware light/dark theme.
- **Permanent deletion.** Delete any individual message from your device, or delete a whole conversation (messages, contact, and trust state) after confirming.
- **Tables stakes privacy.** No analytics, no external fonts, no CDNs, strict Content-Security-Policy, all assets served locally.
- **Profile reset.** "Erase local profile" removes the vault and every encrypted record from the browser.

---

## Quick start

### Requirements

- **Node.js 20 or newer** (uses built-in `node:test`, ESM, and `fetch`).
- **`openssl` on the PATH** for generating the local HTTPS certificate (macOS/Linux usually include it; on Windows use Git Bash/WSL or run with `--http` on localhost).
- A modern browser: Chrome, Edge, Firefox, or Safari with WebRTC and Web Crypto.

There are **no runtime npm dependencies**. `npm install` is only needed for the test suite.

### 1. Start the local server

```sh
cd lan-chat
node server.js            # or: npm start
```

On first run the server generates a self-signed certificate in `.cert/` covering `localhost`, the machine's hostname, `127.0.0.1`, `::1`, and the current LAN IPv4 addresses. It prints something like:

```text
  Lantern Chat is running
  This device:   https://localhost:8787
  On your Wi-Fi: https://192.168.1.42:8787
```

Options:

| Flag | Meaning |
| --- | --- |
| `--port <n>` | Port to listen on (default `8787`, or `PORT`) |
| `--host <addr>` | Interface to bind (default `0.0.0.0`, or `HOST`) |
| `--http` | Serve plain HTTP instead of HTTPS |
| `--help` | Show usage |

If the certificate no longer covers the machine's current LAN IP (for example after joining a different Wi-Fi), it is regenerated automatically on the next start. The certificate is only for confidentiality of the local connection and satisfies the browser's secure-context rule; it is not used to authenticate peers.

### 2. Open the app on each device

- On the computer running the server: open `https://localhost:8787`.
- On phones/tablets/other computers on the **same Wi-Fi**: open `https://<LAN-IP>:8787`.
- Because the certificate is self-signed, the first visit shows a warning. Choose **Advanced → Proceed / Visit** (or the equivalent) once per device. This is expected for a certificate generated locally.
- If the browser blocks the page, make sure you used `https://` (not `http://`) for non-localhost addresses; Web Crypto is only available in a secure context.

Create your profile with a username and password. Usernames are 2–24 characters from `A–Z a–z 0–9 _ . -`, are matched case-insensitively for discovery, and keep the capitalization you typed.

### 3. Connect and chat

1. Have the other person open the app and unlock their profile. Both devices should show a green **"1 online"** discovery pill.
2. Click **New chat**, find the other username in the online list, and select them. The lexicographically smaller username automatically sends the connection request; the other side accepts a known contact or first-time chat automatically and prompts nothing.
3. Once the header says **"Connected · end-to-end encrypted"**, type a message and press **Enter** (Shift+Enter for a newline). A single check means sent; double checks mean the other device acknowledged and decrypted it.
4. Open the conversation later: if both people are online and the conversation already exists, Lantern reconnects automatically (with a few bounded retries). When the other person is offline, the chat shows options to connect when they return or to use a manual/QR invite.

> **Discovery is per-tab.** A username can be active in only one tab at a time. Opening the same profile in a second tab shows **"Open in another tab"**; click the discovery pill in the tab you want to use to take over.

---

## Manual / QR mode (no discovery server needed)

Use this when the local server is unreachable, WebSockets are blocked, or you simply do not want presence broadcast. Both people must still have the app open (it can be served from anywhere; the codes carry everything needed to rendezvous directly).

1. **Inviter (Device A):** click **Manual / QR** (or **Manual / QR** in the offline banner of an existing chat) and choose **Generate invite**. Lantern produces a compact `LC1Z.…` text code and a QR code. Share it with Device B by showing the QR or sending the text through any channel you trust.
2. **Joiner (Device B):** open **Manual / QR → I have an invite**, paste the invite into the box (or use **Scan QR** with the camera), and choose **Generate reply**. B now shows its own `LC1Z.…` reply code and QR.
3. Send B's reply back to Device A (show the QR / copy the code).
4. **Inviter (Device A):** paste the reply into **Paste their reply** (or **Scan QR**) and click **Connect**.
5. Keep both dialogs open while the direct connection and encrypted handshake finish. When the status changes to connected, both dialogs close and the chat opens.

Notes:

- Invite codes are valid for up to **10 minutes**. Closing the dialog hides a pending invite, but reopening **Manual / QR** restores the same code while it is still valid; generating a new invite replaces it.
- Codes are deflate-compressed SDP + public identity, usually under 1 KB of text. QR codes can get dense on some screens; if a QR cannot be scanned, copy and paste the text code instead.
- The camera is used **only** while the scan dialog is open, entirely in the browser.
- If the network blocks direct peer-to-peer UDP (for example "client isolation" on guest Wi-Fi or strict enterprise firewalls), the manual flow cannot connect either — there is deliberately no TURN relay.

---

## Using Lantern

- **Sidebar:** search your chats, see last-message previews, timestamps, unread counts, and a status chip for peers who are connecting/online/connected. The discovery pill at the top shows local presence status and reconnects when clicked. Your own profile card shows your username and fingerprint; the lock button locks the app.
- **Chat header:** peer avatar, connection status, and a safety-number button. When a contact is verified it shows a green **Verified** badge. Press the button to open the verification dialog.
- **Verification dialog:** shows your fingerprint, the peer's fingerprint, and the 30-digit safety number (six groups of five). Compare the number with your peer through a separate trusted channel (in person is best), then click **Mark as verified**. If the peer's key later changes, the connection is refused, the chat shows a warning, and outgoing messages are disabled until you delete the conversation to reset trust.
- **Delete a message:** hover (or focus) a bubble and click the trash button. The message is removed from this device's encrypted history and cannot be recovered; the other person's copy is unaffected.
- **Delete a chat:** use the trash button in the chat header or **Delete chat** in the blocked banner, then confirm. This removes every message, the contact, and any verification for that person from this device. If you delete a chat while connected, the connection is dropped.
- **Lock:** the lock icon returns to the unlock screen and drops live connections. **Erase local profile** on the unlock screen permanently deletes the vault and all conversations on that browser after confirmation.
- **Unread counts:** a conversation is marked read when it is selected and visible. Background tabs and hidden mobile chat panes accumulate unread counts, which also appear in the tab title.

---

## Security model

| Layer | Design |
| --- | --- |
| Account | Username + password. Password never leaves the device and is never stored. PBKDF2-SHA256 with 600,000 iterations over a random salt produces root material, which HKDF expands into two domain-separated AES-256-GCM keys: one for the vault-encrypted identity key pair, one for all stored records. |
| Local storage | IndexedDB database `lantern-chat` with stores `vault`, `contacts`, `conversations`, `messages`. Sensitive records are sealed as AES-GCM blobs bound to their store and record ID through additional authenticated data. Record IDs are random UUIDs. Only the public vault header (salt, iteration count, password verifier) is readable while locked. |
| Identity | Long-term ECDH P-256 key pair, generated in the browser, stored only inside the password-encrypted vault. Fingerprint = SHA-256 of the canonical public JWK. |
| Session keys | Each WebRTC connection performs an ephemeral ECDH P-256 exchange authenticated by the long-term identities. HKDF derives directional AES-GCM-256 keys bound to a transcript of both usernames, public keys, and connection nonces, so substituting a username or key changes the keys. |
| Handshake | Data channel opens with a `hello` containing the sender's identity (username, public key, fingerprint); peers verify the fingerprint and public key against stored trust (trust-on-first-use) and prove key possession with an HMAC `confirm`. Key changes are rejected. |
| Messages | Each message is encrypted with AES-GCM-256 using a unique random 12-byte IV. Additional authenticated data binds sender, recipient, message ID, and timestamp. Messages are decrypted only after successful verification and before anything is rendered. |
| Delivery | Recipient persists and decrypts, then sends an encrypted `ack`; the sender flips the check to delivered. |
| Deletion | Deleting a message or conversation removes the record from IndexedDB and drops the in-memory references. IndexedDB does not guarantee secure erase on disk (browser/OS-level remnants or backups may persist); for full local removal use **Erase local profile** and clear site data. |

### Threat model and honest limitations

- **The LAN signaling server is unauthenticated.** It relays presence and SDP/ICE between clients using usernames, and it learns your IP address, username, fingerprint, and public key while you are online. It never sees message contents or your password. A malicious server could lie about presence or relay signaling, which is why the safety number matters.
- **First contact is trust-on-first-use (TOFU).** Lantern detects key *changes* after first contact and blocks them, but it cannot tell you whether the very first key you saw belonged to the right person. Compare the safety number out of band for high-assurance conversations.
- **Local username uniqueness is enforced only per running server (or not at all in manual mode).** Usernames are not global accounts; identity is the public key/fingerprint.
- **No forward secrecy / post-compromise security.** Long-term identity keys are static and message keys derive from the session between them.
- **Metadata is not hidden from the network.** Local traffic is DTLS-encrypted by WebRTC; the signaling server sees who is online and when. Message lengths and timing are visible on the path.
- **No file or image transfer, group chats, voice/video, typing indicators, or push notifications.**
- **No TURN/STUN.** Networks that isolate clients, block peer UDP, or use symmetric NAT across subnets will not connect directly.
- **Not independently audited.** Treat this as a carefully built local-first app for trusted networks, not a replacement for an audited messenger in high-risk situations.
- **Browser storage can be cleared by the browser** under storage pressure or by user action; there is no backup or recovery if the password is forgotten.

### What the server stores

Nothing. Presence and signaling are held in memory for the lifetime of a connection. There is no database, no logging of message content, and no message relay endpoint. The server only logs startup/certificate messages and errors to the console.

---

## Project layout

```text
lan-chat/
├── server.js                  Zero-dependency HTTPS static server + minimal WebSocket signaling
├── package.json               Scripts; runtime has no dependencies (devDeps: fake-indexeddb, playwright-core)
├── README.md
├── public/
│   ├── index.html             App shell, auth screens, chat UI, dialogs, inline SVG icon sprite
│   ├── styles.css             Light/dark responsive styling
│   ├── favicon.svg
│   ├── manifest.webmanifest
│   ├── vendor/
│   │   ├── qrcode.mjs         qrcode-generator 2.0.4 (MIT) — QR encoding
│   │   ├── jsQR.min.js        jsQR 1.4.0 (Apache-2.0) — QR decoding from camera frames
│   │   └── *.LICENSE.txt
│   └── js/
│       ├── app.js             UI controller: auth flow, rendering, events, manual/QR, verification
│       ├── crypto.js          Web Crypto: identities, KDF, vault sealing, ECDH session keys, safety number
│       ├── storage.js         SecureStore: encrypted IndexedDB persistence and vault lifecycle
│       ├── rtc.js             RTCManager: peer connections, E2EE data-channel protocol, manual offers
│       ├── manual-code.js     LC1Z./LC1J. code encoding/decoding with compression and bounds checks
│       ├── signaling.js       LocalSignaling WebSocket client with reconnect + session ID
│       ├── qr.js              QR data-URL generation and camera scanning helpers
│       ├── ui.js              DOM helpers, formatting, toasts, confirm dialog
│       └── events.js          Tiny event emitter
├── tests/
│   ├── crypto.test.mjs        KDF, encryption, ECDH, safety number, manual code tests
│   ├── storage.test.mjs       Vault lifecycle and encrypted record tests (fake-indexeddb)
│   ├── signaling.test.mjs     Server endpoints, security headers, presence and relay tests
│   └── e2e.mjs                Playwright + Chrome end-to-end test of the full UI
├── .cert/                     Generated on first run (self-signed key + certificate; git-ignored)
└── test-results/              E2E screenshots output (git-ignored)
```

### How the pieces fit together

1. `app.js` opens the local vault via `SecureStore` (`storage.js` → `crypto.js`). The vault holds the identity key pair and all encrypted records.
2. On unlock, `app.js` connects `LocalSignaling` (`signaling.js`) to the same origin's `/ws` endpoint and registers `{username, key, fingerprint}`.
3. `RTCManager` (`rtc.js`) handles signaling messages (`request`, `offer`, `answer`, `ice`, `reject`), creates `RTCPeerConnection`s and the data channel, runs the ECDH + HMAC handshake through `crypto.js`, and emits `connected`, `message`, `delivery`, `state`, and `error` events.
4. `app.js` persists every message, conversation update, and contact change through `SecureStore`, re-rendering the sidebar and chat pane from in-memory maps unlocked at login.

### Data-channel protocol (summary)

- Control frames: `hello` → `confirm` (HMAC over transcript) → optional `reject` / `busy`.
- Application frames: encrypted `msg` (`{id, text, ts}`) and `ack` (`{id}`), each encrypted with the directional session key and fresh 12-byte IV, with AAD `lantern-chat/msg/v1|from|to|id|ts`.
- Manual invites use WebRTC offers with a fixed manual session ID and wait for ICE gathering to finish, so the SDP in a single code contains all candidates. Session IDs are checked on every offer/answer/ICE/confirm frame.

---

## Testing

```sh
npm install          # dev dependencies only (fake-indexeddb, playwright-core)
npm test             # unit tests: crypto, storage, signaling server (18 tests)
npm run test:e2e     # full browser E2E test (needs Google Chrome or CHROME_PATH)
```

- `npm test` runs with Node's built-in test runner and needs no browser.
- `npm run test:e2e` starts a throwaway HTTPS server on a random port, launches headless Google Chrome (override with `CHROME_PATH=/path/to/chrome`), and walks through registration and validation, encrypted vault inspection, presence, direct WebRTC connection, message encryption/delivery, mobile layout and unread counts, safety-number comparison and verification, per-message and per-conversation deletion, lock/unlock/wrong-password handling, reload persistence with auto-reconnect, sidebar search, the complete manual invite/reply sequence with QR round-trips while WebSockets are blocked, and profile erasure. Screenshots land in `test-results/e2e/`.
- On macOS the E2E run uses `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome` automatically. The test disables WebRTC mDNS obfuscation (`--disable-features=WebRtcHideLocalIpsWithMdns`) because `.local` candidates cannot be resolved between isolated headless browser contexts.

---

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Browser shows "Lantern needs Web Crypto and IndexedDB…" | You opened the app over plain `http://` from another device. Use the `https://<LAN-IP>:8787` address printed by the server and accept the certificate warning once. |
| Certificate warning on a phone | Expected: the certificate is self-signed and generated locally. Proceed past the warning. If the LAN IP changed, restart the server so the certificate is regenerated, then reload. |
| `Port 8787 is already in use` | Another server instance is running. Stop it, or start with `node server.js --port 8788`. |
| `openssl could not create a local certificate` / TLS unusable | Install `openssl` (or run in an environment that has it). For same-machine testing only, `node server.js --http` works on `http://localhost:8787`. |
| Other devices cannot reach the page | Check they are on the same Wi-Fi (not a guest network), allow Node through the host firewall, and use the LAN IP address, not `localhost`. |
| Discovery says "Discovery offline" / "Connecting…" | The WebSocket to the server failed. Make sure the server is still running and the browser is on the same origin address; click the discovery pill to reconnect. Manual/QR mode still works. |
| Both online but the peer is not listed in New chat | Presence is per-tab and per-username. Check whether another tab holds the username ("Open in another tab"), and try closing stale tabs or refreshing. |
| Stuck on "Connecting directly…" | Some Wi-Fi networks isolate clients or block peer UDP. Try the manual/QR flow; if that also fails, the network cannot support direct WebRTC without a relay (which Lantern intentionally does not use). |
| "Safety number changed" / connection blocked | A stored contact key no longer matches the identity presented by that username. Delete the chat to discard trust and start fresh, then verify the safety number again. |
| Camera scanner does not open | Camera access requires HTTPS and permission. Grant camera access or simply paste the text code. In insecure or unsupported browsers, a message explains that pasting is required. |
| "QR is too dense" | Copy the text code instead and send it through any trusted channel. |
| Forgot password | There is no recovery: the password unlocks the encryption keys. Click **Erase local profile** on the unlock screen to start over. |
| History disappeared after clearing site data | Browser storage was cleared externally. Lantern has no cloud backup by design. |
| Certificate warning won't go away on Android/iOS | Some mobile browsers are stricter about self-signed certificates. Try Chrome on Android or Safari on iOS, ensure you use the exact LAN IP printed, and check the device clock is correct. |

---

## Privacy summary

- **Leaves your devices:** only what WebRTC and the optional signaling server require — usernames, public keys/fingerprints, IP addresses, and encrypted WebRTC traffic.
- **Never leaves your devices:** passwords, private keys, plaintext messages, safety numbers, contacts, and chat history.
- **Stored on your device:** an encrypted vault in IndexedDB and encrypted conversation/message records. Clearing site data or erasing your profile removes them.

Lantern Chat is an educational, self-contained project — read the code, run the tests, and verify the safety number before trusting a new contact.
