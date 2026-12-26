# Security Audit Report — UniDrop

**Target:** `https://github.com/Sandeep-S01/UniDrop.git` (commit `c9f5611`, local clone at `download/unidrop.html`, `scripts/publish_codesandbox.mjs`)  
**Audit Date:** 2026-12-26  
**Baselines:** OWASP Top 10:2025 & OWASP ASVS 5.0 Level 2  
**Scope & Constraints:** Local static/secret analysis, isolated localhost browser verification (`127.0.0.1` via Edge headless CDP with external DNS blocked), and previously observed staging response headers (`https://s69k7x.csb.app/`). No application code was modified, no production or third-party relays were probed, and `trystero@0.27.0` internals were not fetched externally (marked `NOT VERIFIED`).

---

## 1. Verdict & Top Risks

**Overall Verdict: FAIL — Do Not Use for Confidential or Untrusted-Peer Transfers in Current Form**

UniDrop's UI promises *"Peer-to-peer and encrypted end-to-end (DTLS)"*, *"only the handshake touches public relays"*, and *"nothing is stored"*. In reality, the current codebase has **two Critical client-side vulnerabilities** and **three High design/cryptographic gaps** that break both confidentiality and origin integrity:

1. **[UNIDROP-001 — Critical / CONFIRMED] Zero-Interaction Peer-to-Peer DOM XSS:** Any connected peer can inject arbitrary HTML/JS via `hello.emoji`, executing immediately in every connected participant's browser with zero user clicks.
2. **[UNIDROP-002 — Critical / CONFIRMED] Cross-Origin `<iframe>` Remote Control, Silent `AUTO_ACCEPT` & State Exfiltration (`?if=` + `postMessage`):** Missing framing protections and an unauthenticated `postMessage` test bridge allow any third-party site to embed `?if=a`, drive WebRTC invites/rooms silently, auto-accept files, read SDP host IPs, and exfiltrate `state`.
3. **[UNIDROP-003 — High / CONFIRMED] Missing End-to-End Authentication & Application-Layer E2EE:** WebRTC DTLS fingerprints are never verified out-of-band (SAS/Safety Number) and there is no payload encryption key above DTLS; signaling MITMs, malicious room peers, and host/CDN operators can intercept or spoof identity/data.
4. **[UNIDROP-004 — High / CONFIRMED] Unpinned / Non-SRI Third-Party CDN Imports:** `TRYSTERO_URLS` dynamically `import()`s executable JS from three CDNs without Subresource Integrity (`integrity=`), falling back to an unpinned `https://esm.run/trystero` URL.
5. **[UNIDROP-005 — High / CONFIRMED] Guessable Room Codes (23,040 Combinations) & Room URL Leak to `api.qrserver.com`:** `randCode()` yields ~14.5 bits of entropy via `Math.random()`, room URLs (`?room=`) auto-join on load, never expire or revoke, and are leaked via GET `<img src>` to `api.qrserver.com`.

---

## 2. Scanner & Verification Coverage

*Note: Dedicated third-party binaries (`semgrep`, `gitleaks`, `trufflehog`, `eslint`, `osv-scanner`) were not installed in this environment. Automated scanning was performed via a local Python static/entropy/sink scanner (`scan_unidrop.py`) plus isolated localhost Edge CDP tests (`verify_findings.py`, `diag_selftest2.py`) with external DNS blocked (`MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`).*

* **Secret / High-Entropy Scan (working tree + `git log -p --all`):** `0` hardcoded secrets/tokens found.
* **Local Baseline Self-Test (`?selftest=1` manual mode, local mDNS enabled):** Passed in 5s (`✅ ALL TESTS PASSED — P2P engine verified`). Note: failed to complete peer discovery within 15s when Chromium's default mDNS host-IP obfuscation (`WebRtcHideLocalIpsWithMdns`) was active and external STUN DNS was blocked.
* **Manual Code + Runtime Audit:** Executed across all 1,204 lines of `download/unidrop.html` and 33 lines of `scripts/publish_codesandbox.mjs`.

---

## 3. Findings by Severity

### CRITICAL

#### UNIDROP-001 — Zero-Interaction Peer-to-Peer DOM XSS via Unescaped `hello.emoji` (CONFIRMED)
* **Baseline Mapping:** OWASP Top 10:2025 A05 (Injection); ASVS 5.0 V1 (Encoding & Sanitization), V3 (Web Frontend Security).
* **Location:** `download/unidrop.html:425`, `429`, `650-651`, `728-733`, `745`, `750`, `766`.
* **Evidence:**
  * `onCtrl()` (`download/unidrop.html:650-651`) assigns peer-supplied `m.emoji` directly (`p.emoji = m.emoji || p.emoji`) and calls `renderPeers()`.
  * `renderPeers()` escapes `p.name` and `p.platform` with `esc()`, **but omits `esc()` on `p.emoji`** in both `#peerChips` (`L425`) and `#sendTo` (`L429`):
    ```js
    chips.innerHTML = list.map(p => `<span>${p.emoji} ${esc(p.name)} · ${esc(p.platform || 'device')}</span>`).join('');
    ```
  * `addIncomingRow()` (`L745`), `addTextRow()` (`L750`), and `addOutRow()` (`L766`) also pass unescaped `p.emoji` into `rowShell()`, which writes `li.innerHTML` (`L731`). (By contrast, `requestAccept` at `L696-697` uses `esc(p.emoji)`, confirming the omission.)
  * **Runtime Tool Output (`verify_findings.py`, Test A):** A loopback WebRTC peer sent `{ t: "hello", name: "SyntheticPeer", emoji: "<img src=x onerror=\"window.__xss_triggered='CONFIRMED_EMOJI_XSS'\">", platform: "TestOS" }`:
    ```json
    "xssTriggered": "CONFIRMED_EMOJI_XSS",
    "peerChipsHTML": "<span><img src=\"x\" onerror=\"window.__xss_triggered='CONFIRMED_EMOJI_XSS'\"> SyntheticPeer · TestOS</span>",
    "inListFirstHTML": "...<small>from <img src=\"x\" onerror=\"window.__xss_triggered='CONFIRMED_EMOJI_XSS'\"> SyntheticPeer</small>..."
    ```
* **Attack Scenario:** An attacker joins any room (or connects via invite) and immediately sends a crafted `hello` frame. JavaScript executes inside every connected user's browser before any file prompt appears. Note also `#sendTo` (`L429`) can be escaped via `</option></select><img ...>`.
* **Impact:** Full origin takeover on all connected peers: reading `localStorage['unidrop-me']`, exfiltrating all `received` files/messages via `window.__uni.state()`, silently connecting to attacker rooms, or forcing outbound transfers.
* **Fix:** Replace all `innerHTML` templating with DOM node creation + `.textContent` (`document.createElement`) in `renderPeers()`, `rowShell()`, and `requestAccept()`. Enforce strict type/length/character validation on incoming `hello` fields (`name`, `emoji`, `platform`).
* **Effort:** Low (< 1 hour).

---

#### UNIDROP-002 — Cross-Origin `<iframe>` Control, Silent `AUTO_ACCEPT` & State Exfiltration (`?if=` + `postMessage`) (CONFIRMED)
* **Baseline Mapping:** OWASP Top 10:2025 A01 (Broken Access Control), A02 (Security Misconfiguration); ASVS 5.0 V3 (Web Frontend Security).
* **Location:** `download/unidrop.html:413-415`, `553`, `709-712`, `1041-1078`.
* **Evidence:**
  * Visiting `?if=<role>` sets `AUTO_ACCEPT = !!IFRAME_ROLE` (`L415`), bypassing `requestAccept()` confirmation dialogs (`L709-712`).
  * `setupIframeTest` (`L1048-1077`) binds `addEventListener('message', async e => ...)` with **no `e.origin` or `e.source` check**, handles commands (`createInvite`, `acceptInvite`, `acceptReply`, `joinRoom`, `sendText`, `sendFile`, `state`), and replies using `parent.postMessage(..., '*')` (`L1048`).
  * No `X-Frame-Options` or CSP `frame-ancestors` header is present on the app or staging preview (`s69k7x.csb.app`).
  * **Runtime Tool Output (`verify_findings.py`, Test B):** Cross-origin parent `http://127.0.0.1:56278` framed `http://127.0.0.1:56277/download/unidrop.html?if=a`, commanded `createInvite` and `acceptReply`, injected text and `auto.txt` silently without user interaction, and exfiltrated `state` + SDP host IPs:
    ```json
    {
      "parentOrigin": "http://127.0.0.1:56278",
      "childOrigin": "http://127.0.0.1:56277",
      "events": [
        {"__udt": 1, "role": "a", "evt": "ready"},
        {"__udt": 1, "role": "a", "evt": "invite", "code": "<REDACTED_BASE64_SDP_WITH_LOCAL_IPS>"},
        {"__udt": 1, "role": "a", "evt": "ok"},
        {"__udt": 1, "role": "a", "evt": "state", "peers": [{"name": "AttackerPeer", "emoji": "🧪", "platform": "CrossOrigin"}], "in": [{"kind": "text", "text": "injected-secret-note"}, {"kind": "file", "name": "auto.txt", "size": 11}]}
      ]
    }
    ```
* **Attack Scenario:** A malicious webpage embeds UniDrop in a hidden `1x1` `<iframe src="https://<host>/?if=a">`. Using `postMessage`, it forces the victim's browser to join rooms/WebRTC sessions, reads victim LAN/WAN ICE IP candidates from SDP, leaks victim `me` identity from `localStorage['unidrop-me']` via `hello`, silently pushes arbitrary files/text, and reads back `state`.
* **Impact:** Silent bypass of user consent (`AUTO_ACCEPT`), cross-origin IP/identity/state leakage, and abuse of victim browsers as involuntary WebRTC peers.
* **Fix:** Remove `?if=`, `AUTO_ACCEPT`, `setupIframeTest`, `runSelfTest`, and `window.__uni` from the production HTML file (move test harnesses into a separate test runner file). Enforce `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'` at the host.
* **Effort:** Low (1–2 hours).

---

### HIGH

#### UNIDROP-003 — No End-to-End Payload Encryption or Peer Authentication (MITM & Operator Exposure) (CONFIRMED)
* **Baseline Mapping:** OWASP Top 10:2025 A04 (Cryptographic Failures), A07 (Authentication Failures); ASVS 5.0 V11 (Cryptography), V17 (WebRTC V17.2, V17.3).
* **Location:** `download/unidrop.html:309`, `453-519`, `541-592`, `649-652`, `800-803`.
* **Evidence:**
  * `scan_unidrop.py` confirmed `E2EE WebCrypto encrypt/decrypt: False`.
  * Footer states *"encrypted end-to-end (DTLS)"* (`L309`), yet DTLS session keys depend entirely on unauthenticated SDP `a=fingerprint` exchange. Neither Manual mode (`encSDP`/`decSDP`, `L453-454`) nor Room mode displays a Short Authentication String (SAS) / DTLS fingerprint to verify peers.
  * Peer display identity (`name`, `emoji`, `platform`) is unverified and blindly overwritten on `hello` (`L650`).
  * `completeIncoming()` computes SHA-256 up to 128 MB (`L802`), but senders never send an authoritative digest and recipients never validate received bytes against one.
* **Attack Scenario:** An attacker controlling a signaling relay (or tampering with invite/reply copy-paste text in transit) replaces SDP DTLS fingerprints to act as an active WebRTC MITM, reading and altering every file/message while both users believe they are encrypted P2P. Any peer in a room can also impersonate another user's identity.
* **Impact:** False security expectation; signaling MITM and peer impersonation succeed undetected.
* **Fix:** Add application-layer E2EE (e.g., room passphrase / `#key` secret via PBKDF2/HKDF + AES-256-GCM chunk encryption) and display a verified DTLS fingerprint / Safety Number (SAS) for peer authentication, plus sender-to-receiver SHA-256 manifest verification.
* **Effort:** Medium–High (1–2 days).

---

#### UNIDROP-004 — Unpinned & Non-SRI Third-Party CDN Script Execution (Supply Chain) (CONFIRMED)
* **Baseline Mapping:** OWASP Top 10:2025 A03 (Software Supply Chain Failures), A08 (Software or Data Integrity Failures); ASVS 5.0 V3, V15.2.
* **Location:** `download/unidrop.html:333-338`, `530-531`.
* **Evidence:**
  * `TRYSTERO_URLS` dynamically imports ES modules from `esm.run`, `cdn.jsdelivr.net`, and `esm.sh` (`L334-337`) via `await import(u)` (`L531`) without Subresource Integrity (`SRI integrity attributes: False`).
  * Entry 4 (`L337`) is `'https://esm.run/trystero'` — **unpinned** (resolves to floating latest version).
  * Staging host `https://s69k7x.csb.app/` additionally injects two third-party CodeSandbox scripts (`sse-hooks` and `banner`) directly into `<head>`.
* **Attack Scenario:** Compromise of any CDN mirror, DNS/BGP hijack, or malicious release of `trystero` (triggered immediately if versioned URLs fail or via CDN compromise) injects arbitrary JS into every Room-mode user session.
* **Impact:** Arbitrary client-side code execution (read/modify all shared files, messages, and WebRTC connections).
* **Fix:** Vendor/bundle an audited local copy of `trystero` (or serve static module assets with strict SRI SHA-384 hashes), remove the unpinned fallback (`L337`), enforce CSP `script-src`, and deploy on hosting without third-party script injection.
* **Effort:** Low–Medium (2–4 hours).

---

#### UNIDROP-005 — Guessable Room Codes (23,040 Combinations), No Revocation/Expiry & Leak to Third-Party QR API (CONFIRMED)
* **Baseline Mapping:** OWASP Top 10:2025 A01 (Broken Access Control), A04 (Cryptographic Failures), A06 (Insecure Design); ASVS 5.0 V7, V11.5, V14.
* **Location:** `download/unidrop.html:331`, `384-385`, `539`, `925-939`, `1012-1015`.
* **Evidence:**
  * `randCode()` (`L925-929`) uses `Math.random()` across `16` adjectives × `16` animals × `90` numbers (`10..99`) = **`23,040` total codes** (~14.5 bits), all sharing `APP_ID = 'io.unidrop.p2p.v1'` (`L331`).
  * `maybeShowRoomLink()` (`L937`) executes `img.src = 'https://api.qrserver.com/v1/create-qr-code/?size=220x220&data=' + encodeURIComponent(url)`, transmitting the active `?room=<code>` URL to an external server.
  * Room codes appear in query strings (`?room=`), persist indefinitely (no expiry, lock, or kick/ban peer feature), and auto-join without confirmation on visit (`L1013-1014`).
* **Attack Scenario:** An automated client enumerates the 23,040 `randCode()` space (or common words) under `io.unidrop.p2p.v1` to hijack live transfers; or anyone reading `api.qrserver.com` logs, browser history, proxy logs, or `Referer` headers rejoins the room later.
* **Impact:** Unauthorized interception/injection of shared data and inability to revoke a former recipient's access.
* **Fix:** Generate room tokens with `crypto.getRandomValues` (>= 128-bit entropy), move room secrets into the URL `#fragment` (never query strings), generate QR codes locally via inline JS/SVG (remove `api.qrserver.com`), add prompt before `?room=` auto-join, and implement room lock + peer kick/key-rotation.
* **Effort:** Medium (3–5 hours).

---

### MEDIUM

#### UNIDROP-006 — Room Control Broadcast (`ctrlAct`) & Cross-Protocol `meta` Injection (CONFIRMED)
* **Baseline Mapping:** OWASP Top 10:2025 A01 (Broken Access Control), A06 (Insecure Design); ASVS 5.0 V2, V8.
* **Location:** `download/unidrop.html:559-564`, `597`, `646-660`, `715-719`.
* **Evidence:**
  * `roomUserUp()` (`L597`) defines `send: o => roomHandle.acts.ctrlAct.send(o).catch(() => {})` **without `{ target: userId }`**, broadcasting every control message (`hello`, `cancel`, etc.) to all peers in the room rather than only the target peer (unlike `textAct` at `L598` and `fileAct` at `L899`).
  * `onCtrl()` (`L653`) allows `case 'meta': onMetaManual(p, m)` even in Room mode, allowing a peer to push text directly via `ctrlAct` (bypassing `textAct`) or inject manual-mode `p.incoming` file prompts alongside `fileAct`.
* **Attack Scenario:** In a 3+ device room, a passive/malicious peer reads all control traffic and injects `meta` or spoofed `cancel` frames to hijack `p.incoming` or abort transfers.
* **Impact:** Control-plane metadata leakage and transfer state disruption.
* **Fix:** Target `ctrlAct.send(o, { target: userId })` per peer and reject manual-only `meta`/`ack`/`done`/`recv-done` frames when `p.transport.kind === 'room'`.
* **Effort:** Low (1 hour).

---

#### UNIDROP-007 — Missing HTTP Security Headers, CSP & Referrer Policy (CONFIRMED)
* **Baseline Mapping:** OWASP Top 10:2025 A02 (Security Misconfiguration); ASVS 5.0 V3, V12, V13.
* **Location:** `download/unidrop.html:1-14`; staging response observed from `https://s69k7x.csb.app/`.
* **Evidence:**
  * `scan_unidrop.py`: `CSP meta tag: False`, `Referrer meta tag: False`.
  * Staging `curl.exe -sI https://s69k7x.csb.app/` returned `HTTP/1.1 200 OK` without `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, or `Referrer-Policy`.
* **Attack Scenario:** Allows clickjacking/framing (`?if=a`), leaves DOM XSS unmitigated, allows script exfiltration to arbitrary hosts, and permits `?room=` leakage in `Referer` headers.
* **Impact:** Removes browser defense-in-depth across XSS, framing, MIME sniffing, and referrer leakage.
* **Fix:** Configure host HTTP headers (`Content-Security-Policy` with `frame-ancestors 'none'`, strict `script-src` & `connect-src`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`) plus `<meta name="referrer" content="no-referrer">` in HTML.
* **Effort:** Low (1–2 hours).

---

#### UNIDROP-008 — Unbounded RAM Buffering, Spoofable `meta.size`, Unsanitized Filenames/MIME & Missing Digest Verification (CONFIRMED)
* **Baseline Mapping:** OWASP Top 10:2025 A06 (Insecure Design), A10 (Mishandling of Exceptional Conditions); ASVS 5.0 V5 (File Handling).
* **Location:** `download/unidrop.html:371-381`, `572`, `584`, `665`, `802-830`, `832-843`.
* **Evidence:**
  * Manual mode has no maximum file-size enforcement; `onChunk()` (`L835`) pushes chunks into RAM (`inc.parts.push(u8)`) indefinitely and finalizes whenever `inc.got >= (inc.meta.size || 0)` (`L839`).
  * **Runtime Tool Output (`verify_findings.py`, Test A):** Peer claimed `size: 4` for `note.html` (`mime: 'text/html'`), sent `10` bytes (`ABCDEFGHIJ`), and UniDrop finalized a `10`-byte `text/html` `Blob` without flagging the mismatch.
  * Filenames (`item.name`) and peer MIME types (`item.mime`) are passed verbatim to `new Blob`, `<a download>`, and `navigator.share`, with no warning for executables (`.exe`, `.apk`, `.html`, `.svg`) or bidi/control characters (e.g., `U+202E`).
* **Attack Scenario:** Malicious peer sends a crafted huge stream to OOM-crash the recipient's browser tab, declares a tiny size to silently truncate/corrupt files, or delivers `.html`/`.exe`/RTLO-disguised files with generic icons.
* **Impact:** Browser tab DoS, silent transfer integrity failure, and increased risk of users executing malicious downloads locally.
* **Fix:** Validate `meta.size` bounds (`0 <= size <= MAX_MANUAL_BYTES`), reject chunks exceeding declared `meta.size`, verify sender-supplied SHA-256 digests, sanitize filenames (strip control/bidi characters), force `application/octet-stream` on active MIME types (`text/html`, `image/svg+xml`) and warn on executable extensions, and add disk-streaming (`showSaveFilePicker`/OPFS) for large files.
* **Effort:** Medium (4–8 hours).

---

### LOW / INFO

#### UNIDROP-009 — Weak `uid()` PRNG Fallback, Unrevoked `blob:` URLs & Cancel Status Bug (CONFIRMED)
* **Baseline Mapping:** OWASP Top 10:2025 A04 (Cryptographic Failures), A10 (Mishandling of Exceptional Conditions); ASVS 5.0 V11.5, V14.3.
* **Location:** `download/unidrop.html:346`, `777-787`, `804`, `890-892`.
* **Evidence:**
  * `uid()` (`L346`) uses `crypto.randomUUID`, which is `undefined` in non-secure contexts (`http://<LAN-IP>`), silently falling back to `Math.random()`.
  * `URL.createObjectURL(blob)` (`L804`) is never released via `URL.revokeObjectURL` (`scan_unidrop.py`: `False`).
  * `cancelJob()` (`L785`) calls `fire(p, 'rdone:' + job.id)`. If `runJob()` is currently waiting on `await waitOnce(p, 'rdone:' + job.id, 120000)` (`L891`), `runJob()` subsequently executes `markOutDone(job, '✓ Sent')` (`L892`) instead of marking it canceled. `p.sendAbortId` (`L781`) is also a single scalar on `p` rather than per-job state.
* **Fix:** Use `crypto.getRandomValues` for `uid()`, track `job.canceled = true` on each job object, and add row-dismiss / `Clear` controls calling `URL.revokeObjectURL`.
* **Effort:** Low (1 hour).

---

#### UNIDROP-010 — Exposed `window.__uni` Debug Object, Persistent `localStorage` Identity & Hardcoded Publish Path (CONFIRMED)
* **Baseline Mapping:** OWASP Top 10:2025 A02 (Security Misconfiguration); ASVS 5.0 V13.4, V14.3.
* **Location:** `download/unidrop.html:386-394`, `1018-1027`; `scripts/publish_codesandbox.mjs:6`.
* **Evidence:**
  * `window.__uni` exposes `me`, pairing methods, `sendTextAll`, and full `state()` (`L1018-1027`).
  * `localStorage['unidrop-me']` persists indefinitely (`L388-393`), contradicting *"nothing is stored"* (`L309`).
  * `scripts/publish_codesandbox.mjs:6` hardcodes `/home/z/my-project/download/unidrop.html`.
* **Fix:** Remove `window.__uni` from production builds, add an explicit "Reset identity" button / disclose `localStorage` usage, and resolve `unidrop.html` relative to `import.meta.url` in `publish_codesandbox.mjs`.
* **Effort:** Low (< 30 mins).

---

#### UNIDROP-011 — `trystero@0.27.0` Internal Relay & Crypto Behavior (`NOT VERIFIED`)
* **Location:** `download/unidrop.html:333-338`, `526-592`.
* **Reason:** Third-party CDN/npm code was not fetched or executed during Phase 2 to respect the rule against touching third-party systems. Relay endpoints, signaling encryption, `maxReceiveBytes` pre-allocation behavior, and `ctx.userId` authenticity inside `trystero@0.27.0` remain `NOT VERIFIED`.

---

## 4. Coverage Table (OWASP Top 10:2025 & ASVS 5.0 L2)

| # | Audit Domain | Status | Summary of Basis / Findings |
|---|---|---|---|
| 1 | **Authentication** (signup, login, reset, MFA, sessions, tokens, cookies) | **FAIL** *(No auth)* | No user/device authentication; self-asserted `hello` identity (`UNIDROP-003`). Server sessions/cookies/MFA/password reset are `N/A` (stateless client-only app). |
| 2 | **Authorization** (routes/objects, IDOR/BOLA, peer access) | **FAIL** | Any room-code holder can join, read `ctrlAct` broadcasts, inject `meta` (`UNIDROP-006`), or drive `?if=` via cross-origin `postMessage` (`UNIDROP-002`). Server routes/DB IDOR are `N/A`. |
| 3 | **Sharing** (guessable IDs, expiry, revocation, forwarding, leakage) | **FAIL** | 23,040-code space (`Math.random()`), no expiry/revocation/kick, `?room=` auto-join, and URL leakage to `api.qrserver.com` & logs (`UNIDROP-005`). |
| 4 | **Files** (type, size, malware, traversal, buckets, signed URLs, metadata) | **FAIL** | Unbounded manual RAM buffering, spoofable `meta.size` truncation, unsanitized filenames/MIME, missing digest verification (`UNIDROP-008`). Buckets/signed URLs/AV scan are `N/A` (client-only). |
| 5 | **Input** (injection, XSS, CSRF, SSRF, redirects, mass assignment, races) | **FAIL** | Zero-interaction peer XSS via `hello.emoji` (`UNIDROP-001`), unauthenticated cross-origin `postMessage` (`UNIDROP-002`), cancel race/state bug (`UNIDROP-009`). Server SSRF/SQLi/redirects are `N/A`. |
| 6 | **Cryptography** (TLS, HSTS, rest, keys/rotation, passwords, decryptors) | **FAIL** | No HSTS on staging (`UNIDROP-007`), no SAS/DTLS verification or payload E2EE (`UNIDROP-003`), weak `uid()`/`randCode()` PRNGs (`UNIDROP-005`, `UNIDROP-009`), plaintext `localStorage`. Password hashing is `N/A`. |
| 7 | **Privacy & Hidden Behavior** (outbound calls, SDKs, debug/admin, retention) | **FAIL** | Unexpected `?room=` URL leak to `api.qrserver.com` (`UNIDROP-005`), STUN IP disclosure, hidden `?if=` auto-accept mode (`UNIDROP-002`), `window.__uni` (`UNIDROP-010`), unrevoked `blob:` URLs (`UNIDROP-009`). |
| 8 | **Secrets & Supply Chain** (code, git, bundles, deps, CI/CD) | **FAIL** | Secrets scan: **PASS** (0 found in files & git history). Supply chain: **FAIL** — unpinned/no-SRI CDN `import()` (`UNIDROP-004`) and injected CodeSandbox host scripts. CI/CD is `N/A` (none). |
| 9 | **Infrastructure** (headers, CORS, rate limits, DB, IAM, backups, errors, logs) | **FAIL** / **NOT VERIFIED** | Staging preview (`s69k7x.csb.app`) and HTML **FAIL** on missing CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` (`UNIDROP-007`). Rate limits & third-party relay ops are `NOT VERIFIED` (no backend; Trystero relays not probed). DB/IAM/backups are `N/A`. |

---

## 5. E2EE Gap Analysis

### Can a Server or Operator Read Shared Data Today?
* **Static Host / CDN Operators (e.g., CodeSandbox, `esm.run`, `jsdelivr`, `esm.sh`):** **Yes.** Because executable JavaScript is delivered without Subresource Integrity and the host controls the HTML document (CodeSandbox already injects `sse-hooks` and `banner` scripts), a malicious or compromised host/CDN operator can read every file, text message, key, and `localStorage` entry directly in browser memory before DTLS encryption or after decryption.
* **QR Generator (`api.qrserver.com`):** **Can indirectly read room data.** Receiving the full `?room=<code>` link over `<img src>` gives the operator immediate capability to join the live room as a peer.
* **Signaling Relay Operators (Trystero public relays):** **Potentially yes via active MITM** (`trystero@0.27.0` relay encryption details are `NOT VERIFIED`). Because UniDrop performs no DTLS fingerprint verification (SAS) and no application-layer encryption, a relay operator who tampers with SDP fingerprints can terminate and re-encrypt DTLS as a MITM.
* **STUN Operators (`Google`, `Cloudflare`):** **No** payload access; they only observe client public IP:port during ICE binding.

### E2EE Architecture Options & Tradeoffs (Design Only — Not Implemented)

| Option | How It Works | Search | Previews | Key Recovery | Multiple Devices | Group Sharing |
|---|---|---|---|---|---|---|
| **A. WebRTC DTLS + SAS / Fingerprint Verification** | Keep WebRTC DTLS only, add out-of-band Safety Number (derived from both DTLS fingerprints) verified verbally/visually before sending. | Client-side only (in-memory on received items). Server never indexes data. | Client-side after receipt (must sanitize/sandbox SVG/HTML previews). | Ephemeral session (no long-term keys to recover). | Easy per-session; each device verifies its own SAS. | Awkward above 2 peers (pairwise SAS checks grow O(N²)). |
| **B. Room-Passphrase Payload E2EE (PBKDF2/HKDF → AES-256-GCM)** | Derive symmetric key from a shared passphrase (or 256-bit `#fragment` secret never sent to server/relay). Encrypt chunks & metadata (`name`, `mime`, `text`) in `SubtleCrypto` before WebRTC send. | Client-side only (in-memory after decrypt). | Client-side after decrypt; host/relays see only ciphertext & opaque lengths. | Passphrase/link `#key` acts as capability; if lost, room data cannot be decrypted (acceptable for ephemeral transfers). | Very easy — any user device entering the passphrase or scanning the `#key` QR joins. | **Strong fit for small rooms** — all room holders derive the same key; **revoking a user requires rotating the room + passphrase**. |
| **C. Per-Device Keypairs + Explicit Key Wrapping (ECDH P-256 + ECDSA)** | Each device generates a persistent keypair in IndexedDB, trusts paired peers once via QR/SAS, and wraps per-transfer AES-GCM keys for each recipient's public key. | Client-side only. | Client-side after decrypt. | Requires an exported recovery key/seed or re-pairing if browser storage is wiped. | Harder — requires syncing/linking each new device explicitly and wrapping transfers for N user devices. | Supports **true per-recipient targeting & revocation** (drop recipient from wrap list without changing room). |
| **D. Hybrid P2P + Zero-Knowledge Async Mailbox** | Use Option B/C over WebRTC when online; if peer offline, upload AES-GCM ciphertext chunks to ephemeral object storage with decryption key only in URL `#fragment`. | Client-side only. | Client-side after download & decrypt (server sees encrypted blobs only). | Same as B/C; server enforces TTL deletion (e.g. 24h) even if key lost. | Works across asleep/backgrounded phones (solves iOS foreground constraint). | Works cleanly for 1-to-many links with `#key` sharing (no revocation without deletion). |

*Note on Web Crypto Trust Boundary:* In any pure web app (Options A–D), **an untrusted hosting origin can always serve modified JS**. Pairing Option B (or C) with **self-hosted static HTML, strict CSP, and vendored/SRI-verified dependencies** (plus an offline downloadable single-file copy) is required to protect against server/CDN compromise.

---

## 6. Risk-Ordered Fix Plan (Phase 4 Baseline)

1. **[P0 — Critical] Eliminate Peer-to-Peer DOM XSS (`UNIDROP-001`):**
   * Replace `innerHTML` interpolation in `renderPeers()`, `rowShell()`, and `requestAccept()` with safe DOM APIs (`createElement` + `.textContent`).
   * Validate/sanitize incoming `hello` fields (`name`, `emoji`, `platform`) with strict length/type checks.
2. **[P0 — Critical] Eliminate `?if=` / `AUTO_ACCEPT` & Unauthenticated `postMessage` Exposure (`UNIDROP-002`, `UNIDROP-010`):**
   * Remove `?if=`, `AUTO_ACCEPT`, `setupIframeTest`, `runSelfTest`, and `window.__uni` from `download/unidrop.html` (extract test harness into a separate standalone test suite).
   * Add `<meta name="referrer" content="no-referrer">` and document/configure host headers (`frame-ancestors 'none'`, `X-Frame-Options: DENY`).
3. **[P1 — High] Harden Supply Chain & Remove External QR Leak (`UNIDROP-004`, `UNIDROP-005`):**
   * Remove `https://api.qrserver.com/...` and replace with a lightweight local pure-JS QR SVG generator (zero network leak of room links).
   * Vendor `trystero@0.27.0` locally, eliminate CDN imports, and enforce strict hash-based CSP (`script-src`, `style-src`, `connect-src`).
4. **[P1 — High] Strengthen Room Security, Key Separation & Fragment Links (`UNIDROP-003`, `UNIDROP-005`):**
   * Replace `Math.random()` in `randCode()` and `uid()` with `crypto.getRandomValues` (>= 128-bit room tokens).
   * Move room pairing secret into URL `#fragment` (`#room=...`), prompt user before joining from URL, add room passphrase AES-256-GCM E2EE layer + downgrade lock + peer DTLS/session safety-number display, and add a "Lock room / Remove peer" control.
5. **[P2 — Medium] Fix Control Isolation, File Bounds, Integrity & Filename Safety (`UNIDROP-006`, `UNIDROP-008`):**
   * Scope `ctrlAct.send(o, { target: userId })` per peer and block manual-only control opcodes in Room mode.
   * Enforce `MAX_FILE_BYTES` cap, reject excess chunks beyond `meta.size`, verify sender-to-receiver SHA-256 digests across all sizes (with OPFS disk-backed streaming), sanitize downloaded filenames, and neutralize active MIME types (`text/html`, `image/svg+xml`).
6. **[P3 — Low] Lifecycle & Tooling Hygiene (`UNIDROP-009`, `UNIDROP-010`):**
   * Fix `cancelJob` vs `waitOnce('rdone:...')` status bug and track per-job cancellation flags.
   * Revoke `blob:` Object URLs on item dismissal / clear-all, add "Reset identity" for `localStorage['unidrop-me']`, and fix hardcoded path in `scripts/publish_codesandbox.mjs`.

---

## 7. Phase 4 Remediation Status (Updated 2026-12-26)

| Finding | Resolution Status | Verification |
|---|---|---|
| `UNIDROP-001` (Peer XSS) | **FIXED** | `innerHTML` replaced with `.textContent` DOM construction + `cleanText` sanitization; verified by `test_01_no_peer_xss`. |
| `UNIDROP-002` (Cross-origin iframe / `?if=` / `AUTO_ACCEPT`) | **FIXED** | Removed `?if=`, `AUTO_ACCEPT`, `setupIframeTest`, `runSelfTest`, added `window.top !== window.self` check + `frame-ancestors 'none'` / `X-Frame-Options: DENY` in `download/_headers`; verified by `test_02_no_iframe_control_or_debug_hooks`. |
| `UNIDROP-003` (E2EE / SAS / Downgrade Lock) | **FIXED** | Added PBKDF2 + AES-256-GCM payload/metadata encryption (`#e2eePass`), `#e2eeRequire` downgrade lock, `password` Nostr room signaling auth, DTLS SDP Safety Number (`#sasBadge`), and full-file SHA-256 verification; verified by `test_05`, `test_09`, `test_11`, `test_12`. |
| `UNIDROP-004` (Supply Chain / CDN Imports) | **FIXED** | Vendored audited `trystero@0.27.0` (`@trystero-p2p/nostr`, `@trystero-p2p/core`, `@noble/secp256k1`) into `download/vendor/`, removed all CDN references, and locked `script-src` to SHA-256 + `'self'`; verified by `test_03` & `test_10`. |
| `UNIDROP-005` (Room Entropy, Leakage & Revocation) | **FIXED** | Replaced `randCode()` with 130-bit CSPRNG, moved links to `#room=` fragments, replaced `api.qrserver.com` with inline ISO-18004 SVG QR generator, added join prompt + `#roomLock` + `kickPeer`; verified by `test_04` & `test_11`. |
| `UNIDROP-006` (Room `ctrlAct` Broadcast & `meta` Injection) | **FIXED** | Scoped `ctrlAct.send(o, { target: userId })` and added `MANUAL_ONLY_CTRL` protocol guard; verified by `test_06_ctrl_isolation_and_protocol_guard`. |
| `UNIDROP-007` (CSP & Security Headers) | **FIXED (code + `_headers`)** | Added hash-locked `script-src`/`style-src` (zero `'unsafe-inline'`), `connect-src 'self' wss:`, `<meta name="referrer" content="no-referrer">`, `scripts/update_csp_hash.mjs`, and `download/_headers`; pending live host deploy. |
| `UNIDROP-008` (File Bounds, Memory Buffering & Filenames) | **FIXED** | Added `MAX_FILE_BYTES` (2 GiB), exact byte-count checks, `sanitizeFilename`/`safeBlobMime`/risky-file prompt warning, 2 MiB batched OPFS disk sink (`createIncomingSink` + startup sweep), and streaming SHA-256 (`sha256Stream`); verified by `test_07` & `test_12`. |
| `UNIDROP-009` / `UNIDROP-010` (PRNG, Cancel Bug, `blob:` URLs, Debug Hook) | **FIXED** | Eliminated `Math.random()`, removed `window.__uni`, fixed per-job cancel state, added `#meReset` and `#clearTransfers`/`✕ Dismiss` `URL.revokeObjectURL` + OPFS cleanup, fixed `scripts/publish_codesandbox.mjs` path; verified by `test_02` & `test_08`. |
| `UNIDROP-011` (`trystero@0.27.0` Audit) | **RESOLVED** | Inspected `@trystero-p2p/nostr` & `@trystero-p2p/core`: verified 30 `wss://` Nostr relays, Schnorr event signing, P-256 DTLS-bound identity handshake, PBKDF2 600k `password` auth, and pre-buffer `maxReceiveBytes` limits; zero `fetch`/`eval`. |

### Additional Hardening, Reliability & Deployment Controls
* **CI & Hosting:** Added GitHub Actions security regression suite (`.github/workflows/security.yml`) and static deployment to GitHub Pages (`.github/workflows/pages.yml`), plus updated `scripts/publish_codesandbox.mjs` to bundle all files in `download/`.
* **Strict-NAT TURN Relay:** Added optional user-supplied `turn:` / `turns:` relay fields in Card 1 (validated strictly via scheme/host regex, kept in memory only, STUN-only default when blank).
* **Privacy Helpers:** Added optional client-side image EXIF/GPS stripping (`#stripExif`, canvas re-encode before send) and View-once secret notes (`#textOnce`, blurred/hidden until tapped once, Copy/Share disabled, auto-wiped on close).
* **PWA & OS Share Target:** Added `download/manifest.webmanifest`, `download/icon.svg`, and same-origin `download/sw.js` handling `POST ?share-target=1` transiently via Cache API without auto-sending, under `manifest-src 'self'; worker-src 'self';` CSP (`test_13_turn_exif_viewonce_and_pwa_csp`).
* **Room-mode E2EE >128 MiB:** `sendFileRoom` rejects E2EE files above `128 MiB` (`trystero` single-buffer `fileAct`); use Manual Invite mode for streaming E2EE up to `2 GiB`.
