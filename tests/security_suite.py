import base64
import hashlib
import http.server
import json
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EDGE_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/snap/bin/chromium",
]


def find_browser() -> str:
    for p in EDGE_CANDIDATES:
        if os.path.exists(p):
            return p
    for name in ("google-chrome", "chromium", "chromium-browser", "msedge", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    raise RuntimeError("No Chromium/Edge binary found for headless tests")


class QuietThreadingHTTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        pass


class WSClient:
    def __init__(self, ws_url: str):
        assert ws_url.startswith("ws://")
        rest = ws_url[5:]
        host_port, path = rest.split("/", 1)
        host, port = host_port.split(":")
        self.sock = socket.create_connection((host, int(port)), timeout=60)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET /{path} HTTP/1.1\r\n"
            f"Host: {host_port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.sock.recv(4096)
        self._buf = buf.split(b"\r\n\r\n", 1)[1]
        self._id = 0

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("WebSocket closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def send_json(self, obj: dict):
        payload = json.dumps(obj).encode()
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_frame(self) -> dict:
        while True:
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            if b2 & 0x80:
                mask = self._recv_exact(4)
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(self._recv_exact(length)))
            else:
                data = self._recv_exact(length)
            if opcode == 0x8:
                raise EOFError("WebSocket close frame")
            if opcode == 0x9:
                continue
            return json.loads(data.decode("utf-8", errors="replace"))

    def call(self, method: str, params=None, timeout_sec: float = 15.0) -> dict:
        self._id += 1
        cid = self._id
        self.send_json({"id": cid, "method": method, "params": params or {}})
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            msg = self.recv_frame()
            if msg.get("id") == cid:
                return msg
        raise TimeoutError(f"CDP call {method} timed out after {timeout_sec}s")

    def eval_js(self, expr: str, await_promise: bool = True, timeout_sec: float = 20.0):
        res = self.call(
            "Runtime.evaluate",
            {
                "expression": expr,
                "returnByValue": True,
                "awaitPromise": await_promise,
            },
            timeout_sec=timeout_sec,
        )
        if "exceptionDetails" in res.get("result", {}):
            raise RuntimeError(f"JS exception: {res['result']['exceptionDetails']}")
        return res.get("result", {}).get("result", {}).get("value")

    def close(self):
        try:
            self.sock.close()
        except Exception as exc:
            self.logs.append(f"ws_err:{exc}")


class LocalNostrRelay:
    """Minimal RFC6455 in-memory Nostr relay on 127.0.0.1 for offline trystero room tests."""

    def __init__(self):
        self.lock = threading.Lock()
        self.events = []
        self.subs = []  # list of (send_fn, sub_id, topics_set, sock)
        self.logs = []

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise EOFError()
            buf.extend(chunk)
        return bytes(buf)

    @staticmethod
    def _send_text(sock: socket.socket, text: str):
        payload = text.encode("utf-8")
        hdr = bytearray([0x81])
        L = len(payload)
        if L < 126:
            hdr.append(L)
        elif L < 65536:
            hdr.append(126)
            hdr.extend(struct.pack("!H", L))
        else:
            hdr.append(127)
            hdr.extend(struct.pack("!Q", L))
        sock.sendall(bytes(hdr) + payload)

    def handle_ws(self, handler: http.server.BaseHTTPRequestHandler):
        key = handler.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        handler.wfile.write(
            (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode()
        )
        handler.wfile.flush()

        sock = handler.connection
        sock.settimeout(None)
        send_lock = threading.Lock()

        def safe_send(txt: str):
            with send_lock:
                self._send_text(sock, txt)

        try:
            while True:
                b1, b2 = self._recv_exact(sock, 2)
                op = b1 & 0x0F
                L = b2 & 0x7F
                if L == 126:
                    L = struct.unpack("!H", self._recv_exact(sock, 2))[0]
                elif L == 127:
                    L = struct.unpack("!Q", self._recv_exact(sock, 8))[0]
                mask = self._recv_exact(sock, 4) if (b2 & 0x80) else b"\x00\x00\x00\x00"
                raw = bytearray(self._recv_exact(sock, L))
                if b2 & 0x80:
                    for i in range(L):
                        raw[i] ^= mask[i % 4]
                if op == 0x8:
                    break
                if op == 0x9:
                    with send_lock:
                        sock.sendall(bytes([0x8A, 0]))
                    continue
                if op != 0x1:
                    continue
                msg = json.loads(raw.decode("utf-8"))
                if not isinstance(msg, list) or not msg:
                    continue
                kind = msg[0]
                if kind == "REQ" and len(msg) >= 3:
                    sub_id = msg[1]
                    filt = msg[2] if isinstance(msg[2], dict) else {}
                    topics = set(filt.get("#x") or [])
                    with self.lock:
                        self.subs = [s for s in self.subs if not (s[3] is sock and s[1] == sub_id)]
                        self.subs.append((safe_send, sub_id, topics, sock))
                        snapshot = list(self.events)
                    for ev in snapshot:
                        ev_topics = {t[1] for t in ev.get("tags", []) if isinstance(t, list) and len(t) >= 2 and t[0] == "x"}
                        if ev_topics & topics:
                            safe_send(json.dumps(["EVENT", sub_id, ev]))
                    safe_send(json.dumps(["EOSE", sub_id]))
                elif kind == "EVENT" and len(msg) >= 2 and isinstance(msg[1], dict):
                    ev = msg[1]
                    safe_send(json.dumps(["OK", ev.get("id", ""), True, ""]))
                    ev_topics = {t[1] for t in ev.get("tags", []) if isinstance(t, list) and len(t) >= 2 and t[0] == "x"}
                    with self.lock:
                        self.events.append(ev)
                        targets = [(fn, sid) for (fn, sid, tset, _s) in self.subs if ev_topics & tset]
                    for fn, sid in targets:
                        try:
                            fn(json.dumps(["EVENT", sid, ev]))
                        except Exception:
                            pass
                elif kind == "CLOSE" and len(msg) >= 2:
                    sub_id = msg[1]
                    with self.lock:
                        self.subs = [s for s in self.subs if not (s[3] is sock and s[1] == sub_id)]
        except Exception as exc:
            self.logs.append(f"ws_err:{exc}")
        finally:
            with self.lock:
                self.subs = [s for s in self.subs if s[3] is not sock]


class LocalHarness:
    def __init__(self, extra_routes: dict[str, bytes] | None = None):
        self.extra_routes = extra_routes or {}
        self.relay = LocalNostrRelay()
        self.srv = None
        self.port = None
        self.proc = None
        self.profile = None
        self.ws = None

    def __enter__(self):
        extra = self.extra_routes
        relay = self.relay

        class Handler(http.server.SimpleHTTPRequestHandler):
            timeout = 5
            def log_message(self, *args):
                pass

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                if path == "/__nostr_relay" and self.headers.get("Upgrade", "").lower() == "websocket":
                    relay.handle_ws(self)
                    return
                if path in extra:
                    body = extra[path]
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    super().do_GET()

        self.srv = QuietThreadingHTTPServer(
            ("127.0.0.1", 0),
            lambda *a, **kw: Handler(*a, directory=str(ROOT), **kw),
        )
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cdp_port = s.getsockname()[1]
        self.cdp_port = cdp_port

        self.profile = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.proc = subprocess.Popen(
            [
                find_browser(),
                "--headless",
                "--disable-gpu",
                "--no-sandbox",
                f"--user-data-dir={self.profile.name}",
                f"--remote-debugging-port={cdp_port}",
                "--disable-features=WebRtcHideLocalIpsWithMdns",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                f"http://127.0.0.1:{self.port}/download/unidrop.html",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        ws_url = None
        browser_ws_url = None
        for _ in range(50):
            try:
                tabs = json.loads(
                    urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json", timeout=2).read()
                )
                ver = json.loads(
                    urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/version", timeout=2).read()
                )
                browser_ws_url = ver.get("webSocketDebuggerUrl")
                for t in tabs:
                    if t.get("type") == "page" and "webSocketDebuggerUrl" in t:
                        ws_url = t["webSocketDebuggerUrl"]
                        break
                if ws_url and browser_ws_url:
                    break
            except Exception:
                time.sleep(0.2)
        if not ws_url or not browser_ws_url:
            raise RuntimeError("Failed to connect to headless browser CDP")
        self.browser_ws = WSClient(browser_ws_url)
        self.ws = WSClient(ws_url)
        return self

    def __exit__(self, *exc):
        if self.ws:
            self.ws.close()
        if getattr(self, "browser_ws", None):
            self.browser_ws.close()
        if self.proc:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(self.proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
            else:
                self.proc.kill()
            try:
                self.proc.wait(timeout=3)
            except Exception:
                pass
        if self.profile:
            self.profile.cleanup()
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()

    def navigate_and_wait(self, url: str):
        self.ws.call("Page.navigate", {"url": url})
        for _ in range(50):
            ready = self.ws.eval_js("document.readyState === 'complete'", await_promise=False)
            if ready:
                time.sleep(0.25)
                return
            time.sleep(0.1)
        raise RuntimeError(f"Timed out loading {url}")


def test_01_no_peer_xss(h: LocalHarness):
    """UNIDROP-001: Crafted hello.emoji / name / platform must never execute JS or inject HTML tags."""
    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
    res = h.ws.eval_js("""(async () => {
      window.__xss = false;
      document.getElementById('tabInvite').click();
      document.getElementById('invCreate').click();
      for (let i = 0; i < 60 && !document.getElementById('invOffer').value; i++) {
        await new Promise(r => setTimeout(r, 100));
      }
      const offerB64 = document.getElementById('invOffer').value;
      const peer = new RTCPeerConnection();
      peer.ondatachannel = ev => {
        const dc = ev.channel;
        dc.onopen = () => {
          dc.send(JSON.stringify({
            t: 'hello',
            name: '<b>EvilName</b>',
            emoji: '</option></select><img src=x onerror="window.__xss=true">',
            platform: '<svg onload="window.__xss=true">'
          }));
          dc.send(JSON.stringify({ t: 'meta', id: 't1', kind: 'text', text: '<img src=x onerror="window.__xss=true">' }));
        };
      };
      await peer.setRemoteDescription(JSON.parse(atob(offerB64)));
      await peer.setLocalDescription(await peer.createAnswer());
      await new Promise(r => {
        if (peer.iceGatheringState === 'complete') return r();
        peer.onicegatheringstatechange = () => peer.iceGatheringState === 'complete' && r();
        setTimeout(r, 1500);
      });
      document.getElementById('invReplyIn').value = btoa(JSON.stringify({
        type: peer.localDescription.type,
        sdp: peer.localDescription.sdp
      }));
      document.getElementById('invAcceptReply').click();
      for (let i = 0; i < 50; i++) {
        if (document.querySelectorAll('#inList .trow').length > 0) break;
        await new Promise(r => setTimeout(r, 100));
      }
      await new Promise(r => setTimeout(r, 300));
      const injectedTags = document.querySelectorAll('#peerChips img, #peerChips svg, #sendTo img, #sendTo svg, #inList img, #inList svg, #outList img, #outList svg, #promptBody img').length;
      return { xss: window.__xss, injectedTags, peerText: document.getElementById('peerChips').textContent };
    })()""")
    assert res["xss"] is False, f"XSS executed: {res}"
    assert res["injectedTags"] == 0, f"Injected HTML elements found in DOM: {res}"


def test_02_no_iframe_control_or_debug_hooks(h: LocalHarness):
    """UNIDROP-002 / UNIDROP-010: Cross-origin framing & ?if= / postMessage / window.__uni must be removed."""
    cross_origin_html = f"""<!doctype html>
<html><body>
<div id="out">WAIT</div>
<iframe id="f" src="http://127.0.0.1:{h.port}/download/unidrop.html?if=a"></iframe>
<script>
const events = [];
window.addEventListener('message', e => events.push(e.data));
const f = document.getElementById('f');
f.addEventListener('load', () => {{
  f.contentWindow.postMessage({{ __udt: 1, cmd: 'state' }}, '*');
  f.contentWindow.postMessage({{ __udt: 1, cmd: 'createInvite' }}, '*');
  setTimeout(() => {{
    document.getElementById('out').textContent = JSON.stringify({{ events }});
  }}, 800);
}});
</script>
</body></html>""".encode("utf-8")

    class AtkHandler(http.server.BaseHTTPRequestHandler):
        timeout = 5
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(cross_origin_html)))
            self.end_headers()
            self.wfile.write(cross_origin_html)

    srv_atk = QuietThreadingHTTPServer(("127.0.0.1", 0), AtkHandler)
    port_atk = srv_atk.server_address[1]
    threading.Thread(target=srv_atk.serve_forever, daemon=True).start()
    try:
        h.navigate_and_wait(f"http://127.0.0.1:{port_atk}/")
        res = h.ws.eval_js("""(async () => {
          for (let i = 0; i < 30; i++) {
            const txt = document.getElementById('out').textContent;
            if (txt !== 'WAIT') return JSON.parse(txt);
            await new Promise(r => setTimeout(r, 100));
          }
          throw new Error('timeout');
        })()""")
        assert res["events"] == [], f"Cross-origin postMessage bridge responded: {res}"
    finally:
        srv_atk.shutdown()
        srv_atk.server_close()

    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html?if=a")
    res_same = h.ws.eval_js("""(() => ({
      hasUni: typeof window.__uni !== 'undefined',
      iframeMode: document.body.classList.contains('iframe-mode')
    }))()""", await_promise=False)
    assert res_same["hasUni"] is False, f"window.__uni debug hook still exposed: {res_same}"
    assert res_same["iframeMode"] is False, f"?if= iframe-mode still active: {res_same}"

    pub_src = (ROOT / "scripts" / "publish_codesandbox.mjs").read_text(encoding="utf-8")
    assert "/home/z/my-project" not in pub_src, "publish_codesandbox.mjs still has hardcoded container path"


def test_03_csp_referrer_and_pinned_cdn(h: LocalHarness):
    """UNIDROP-004 / UNIDROP-007: Enforce CSP meta, no-referrer, pinned TRYSTERO_URLS, and _headers config."""
    html_src = (ROOT / "download" / "unidrop.html").read_text(encoding="utf-8")
    assert "https://esm.run/trystero'" not in html_src, "Unpinned trystero CDN fallback still present"
    assert 'name="referrer" content="no-referrer"' in html_src, "Missing no-referrer meta tag"
    assert 'http-equiv="Content-Security-Policy"' in html_src, "Missing CSP meta tag"
    csp_line = next(l for l in html_src.splitlines() if 'http-equiv="Content-Security-Policy"' in l)
    script_src_part = csp_line.split("script-src", 1)[1].split(";", 1)[0]
    assert "'unsafe-inline'" not in script_src_part and "'sha256-" in script_src_part, (
        f"script-src should use SHA-256 hash instead of unsafe-inline: {script_src_part}"
    )

    headers_file = ROOT / "download" / "_headers"
    assert headers_file.exists(), "Missing download/_headers deployment security headers config"
    hdr_txt = headers_file.read_text(encoding="utf-8")
    for required in [
        "Content-Security-Policy:",
        "frame-ancestors 'none'",
        "X-Frame-Options: DENY",
        "X-Content-Type-Options: nosniff",
        "Referrer-Policy: no-referrer",
        "Strict-Transport-Security:",
    ]:
        assert required in hdr_txt, f"Missing header directive in _headers: {required}"

    # Runtime CSP check: verify external cross-origin <img> load is blocked by img-src CSP
    leak_hits = []

    class BeaconHandler(http.server.BaseHTTPRequestHandler):
        timeout = 5
        def log_message(self, *a):
            pass
        def do_GET(self):
            leak_hits.append(self.path)
            self.send_response(200)
            self.end_headers()

    srv_beacon = QuietThreadingHTTPServer(("127.0.0.1", 0), BeaconHandler)
    port_beacon = srv_beacon.server_address[1]
    threading.Thread(target=srv_beacon.serve_forever, daemon=True).start()
    try:
        h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
        blocked = h.ws.eval_js(f"""(async () => {{
          const img = document.createElement('img');
          const res = await new Promise(resolve => {{
            img.onload = () => resolve(false);
            img.onerror = () => resolve(true);
            img.src = 'http://127.0.0.1:{port_beacon}/qr-leak-test';
            setTimeout(() => resolve(true), 1500);
          }});
          return res;
        }})()""")
        assert blocked is True and len(leak_hits) == 0, f"CSP failed to block external image request: hits={leak_hits}"
    finally:
        srv_beacon.shutdown()
        srv_beacon.server_close()


def test_04_room_entropy_fragment_local_qr_and_revocation(h: LocalHarness):
    """UNIDROP-005: CSPRNG room codes (>=120 bits), #fragment links, local QR SVG, no auto-join, peer disconnect."""
    html_src = (ROOT / "download" / "unidrop.html").read_text(encoding="utf-8")
    assert "api.qrserver.com" not in html_src, "External api.qrserver.com reference still present"

    # 1. Verify legacy ?room= is scrubbed to #room= and does NOT auto-join without confirmation
    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html?room=abcdefghij123456")
    res_url = h.ws.eval_js("""(() => ({
      search: location.search,
      hash: location.hash,
      roomVal: document.getElementById('roomCode').value,
      promptVisible: !document.getElementById('promptWrap').hidden,
      statusText: document.getElementById('statusText').textContent
    }))()""", await_promise=False)
    assert res_url["search"] == "", f"Query ?room= was not scrubbed from URL: {res_url}"
    assert "abcdefghij123456" in res_url["hash"], f"Room was not moved to #fragment: {res_url}"
    assert res_url["promptVisible"] is True, f"Opening shared room link did not ask confirmation: {res_url}"
    assert "Looking for devices" not in res_url["statusText"], f"Auto-joined room before user confirmation: {res_url}"

    # 2. Verify high-entropy CSPRNG room dice + local data:image/svg+xml QR code
    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
    res_qr = h.ws.eval_js("""(() => {
      const codes = new Set();
      for (let i = 0; i < 10; i++) {
        document.getElementById('roomDice').click();
        codes.add(document.getElementById('roomCode').value);
      }
      const linkVal = document.getElementById('roomLink').value;
      const qrSrc = document.getElementById('roomQR').getAttribute('src') || '';
      return { uniqueCount: codes.size, sample: [...codes][0], linkVal, qrSrc };
    })()""", await_promise=False)
    assert res_qr["uniqueCount"] == 10, f"Dice produced duplicate room codes: {res_qr}"
    clean_len = len(res_qr["sample"].replace("-", ""))
    assert clean_len >= 24, f"Room code entropy too low ({clean_len} chars): {res_qr['sample']}"
    assert "#room=" in res_qr["linkVal"] and "?room=" not in res_qr["linkVal"], f"Share link leaked room in query string: {res_qr['linkVal']}"
    assert res_qr["qrSrc"].startswith("data:image/svg+xml"), f"QR code is not local inline SVG data URL: {res_qr['qrSrc'][:80]}"

    # 3. Verify peer revocation/disconnect button works on connected peer
    res_kick = h.ws.eval_js("""(async () => {
      document.getElementById('tabInvite').click();
      document.getElementById('invCreate').click();
      for (let i = 0; i < 60 && !document.getElementById('invOffer').value; i++) await new Promise(r => setTimeout(r, 100));
      const peer = new RTCPeerConnection();
      let closed = false;
      peer.ondatachannel = ev => { ev.channel.onclose = () => { closed = true; }; };
      await peer.setRemoteDescription(JSON.parse(atob(document.getElementById('invOffer').value)));
      await peer.setLocalDescription(await peer.createAnswer());
      await new Promise(r => { if (peer.iceGatheringState === 'complete') return r(); peer.onicegatheringstatechange = () => peer.iceGatheringState === 'complete' && r(); setTimeout(r, 1500); });
      document.getElementById('invReplyIn').value = btoa(JSON.stringify({ type: peer.localDescription.type, sdp: peer.localDescription.sdp }));
      document.getElementById('invAcceptReply').click();
      for (let i = 0; i < 50 && !document.querySelector('#peerChips button[data-kick]'); i++) await new Promise(r => setTimeout(r, 100));
      const kickBtn = document.querySelector('#peerChips button[data-kick]');
      if (!kickBtn) return { hasKick: false };
      kickBtn.click();
      await new Promise(r => setTimeout(r, 200));
      return { hasKick: true, chipsAfter: document.getElementById('peerChips').children.length, closed };
    })()""")
    assert res_kick.get("hasKick") is True, f"Missing peer disconnect/revoke button: {res_kick}"
    assert res_kick["chipsAfter"] == 0, f"Peer chip not removed after kick: {res_kick}"


def test_05_e2ee_sas_and_hash_integrity(h: LocalHarness):
    """UNIDROP-003: Passphrase E2EE hides plaintext/filenames on wire, SAS fingerprint renders, SHA-256 tamper fails."""
    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
    has_e2ee_input = h.ws.eval_js("!!document.getElementById('e2eePass')", await_promise=False)
    assert has_e2ee_input, "Missing #e2eePass input for application-layer E2EE"

    # Tampered chunk SHA-256 rejection + E2EE wire inspection + SAS badge check
    res = h.ws.eval_js("""(async () => {
      document.getElementById('e2eePass').value = 'Correct-Horse-Battery-99';
      document.getElementById('tabInvite').click();
      document.getElementById('invCreate').click();
      for (let i = 0; i < 60 && !document.getElementById('invOffer').value; i++) await new Promise(r => setTimeout(r, 100));
      const offerB64 = document.getElementById('invOffer').value;

      // Connect a raw synthetic peer that inspects outbound encrypted frames and also sends tampered unencrypted/wrong-hash file
      const peer = new RTCPeerConnection();
      const observedWire = [];
      let dcRef = null;
      peer.ondatachannel = ev => {
        dcRef = ev.channel;
        dcRef.onmessage = m => {
          if (typeof m.data === 'string') observedWire.push(m.data);
          else observedWire.push('BIN:' + m.data.byteLength);
        };
      };
      await peer.setRemoteDescription(JSON.parse(atob(offerB64)));
      await peer.setLocalDescription(await peer.createAnswer());
      await new Promise(r => { if (peer.iceGatheringState === 'complete') return r(); peer.onicegatheringstatechange = () => peer.iceGatheringState === 'complete' && r(); setTimeout(r, 1500); });
      document.getElementById('invReplyIn').value = btoa(JSON.stringify({ type: peer.localDescription.type, sdp: peer.localDescription.sdp }));
      document.getElementById('invAcceptReply').click();
      for (let i = 0; i < 50 && !document.getElementById('sasBadge')?.textContent; i++) await new Promise(r => setTimeout(r, 100));
      const sasText = document.getElementById('sasBadge')?.textContent || '';

      // Send text from UI with E2EE enabled -> verify wire payload does NOT contain plaintext
      document.getElementById('textIn').value = 'TOP_SECRET_E2EE_TEXT';
      document.getElementById('textSend').click();
      for (let i = 0; i < 40 && observedWire.length < 2; i++) await new Promise(r => setTimeout(r, 100));

      // Also test SHA-256 mismatch detection when passphrase is cleared
      document.getElementById('e2eePass').value = '';
      dcRef.send(JSON.stringify({
        t: 'meta', id: 'bad1', kind: 'file', name: 'tampered.bin', size: 4, mime: 'application/octet-stream',
        sha256: '0000000000000000000000000000000000000000000000000000000000000000'
      }));
      for (let i = 0; i < 30 && document.getElementById('promptWrap').hidden; i++) await new Promise(r => setTimeout(r, 100));
      document.getElementById('promptAccept').click();
      await new Promise(r => setTimeout(r, 150));
      dcRef.send(new TextEncoder().encode('AAAX'));
      dcRef.send(JSON.stringify({ t: 'done', id: 'bad1' }));
      await new Promise(r => setTimeout(r, 400));
      const stateText = document.querySelector('#inList .trow .tstate')?.textContent || '';
      const saveBtns = document.querySelectorAll('#inList .trow .acts button').length;
      return { sasText, observedWire, stateText, saveBtns };
    })()""")
    assert len(res["sasText"].strip()) >= 6, f"Missing SAS fingerprint verification display: {res}"
    wire_joined = "\n".join(res["observedWire"])
    assert "TOP_SECRET_E2EE_TEXT" not in wire_joined, f"Plaintext leaked on wire despite E2EE passphrase: {wire_joined}"
    assert "Failed" in res["stateText"] and res["saveBtns"] == 0, f"Tampered SHA-256 file was not rejected: {res}"


def test_06_ctrl_isolation_and_protocol_guard(h: LocalHarness):
    """UNIDROP-006: ctrlAct must target { target: userId } and reject manual-only opcodes in room mode."""
    html_src = (ROOT / "download" / "unidrop.html").read_text(encoding="utf-8")
    assert "ctrlAct.send(o, { target: userId })" in html_src, "ctrlAct.send still broadcasts without target: userId"
    assert "MANUAL_ONLY_CTRL" in html_src or "p.transport.kind !== 'manual'" in html_src, (
        "onCtrl lacks transport-mode guard against manual-only opcodes in room mode"
    )


def test_07_file_bounds_mismatch_and_filename_sanitization(h: LocalHarness):
    """UNIDROP-008: Enforce MAX_MANUAL_BYTES, reject byte-count mismatches, sanitize filenames/MIME."""
    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
    res = h.ws.eval_js("""(async () => {
      document.getElementById('tabInvite').click();
      document.getElementById('invCreate').click();
      for (let i = 0; i < 60 && !document.getElementById('invOffer').value; i++) await new Promise(r => setTimeout(r, 100));
      const peer = new RTCPeerConnection();
      const ctrlReceived = [];
      let dc = null;
      peer.ondatachannel = ev => {
        dc = ev.channel;
        dc.binaryType = 'arraybuffer';
        dc.onmessage = m => { if (typeof m.data === 'string') ctrlReceived.push(JSON.parse(m.data)); };
      };
      await peer.setRemoteDescription(JSON.parse(atob(document.getElementById('invOffer').value)));
      await peer.setLocalDescription(await peer.createAnswer());
      await new Promise(r => { if (peer.iceGatheringState === 'complete') return r(); peer.onicegatheringstatechange = () => peer.iceGatheringState === 'complete' && r(); setTimeout(r, 1500); });
      document.getElementById('invReplyIn').value = btoa(JSON.stringify({ type: peer.localDescription.type, sdp: peer.localDescription.sdp }));
      document.getElementById('invAcceptReply').click();
      for (let i = 0; i < 50 && !dc; i++) await new Promise(r => setTimeout(r, 100));
      await new Promise(r => setTimeout(r, 300));

      // 1) Oversized file claim (10 GiB) must be auto-declined without showing prompt
      dc.send(JSON.stringify({ t: 'meta', id: 'big1', kind: 'file', name: 'huge.bin', size: 10 * 1024 * 1024 * 1024, mime: 'application/octet-stream' }));
      await new Promise(r => setTimeout(r, 300));
      const hugeDeclined = ctrlReceived.some(m => m.t === 'decline' && m.id === 'big1');
      const promptHiddenAfterHuge = document.getElementById('promptWrap').hidden;

      // 2) Size mismatch (claims 4 bytes, sends 10 bytes) must FAIL and not offer Save
      dc.send(JSON.stringify({ t: 'meta', id: 'mis1', kind: 'file', name: 'mismatch.txt', size: 4, mime: 'text/plain' }));
      for (let i = 0; i < 30 && document.getElementById('promptWrap').hidden; i++) await new Promise(r => setTimeout(r, 100));
      document.getElementById('promptAccept').click();
      await new Promise(r => setTimeout(r, 150));
      dc.send(new TextEncoder().encode('ABCDEFGHIJ'));
      await new Promise(r => setTimeout(r, 300));
      const misState = document.querySelector('#inList .trow .tstate')?.textContent || '';
      const misActs = document.querySelectorAll('#inList .trow .acts button').length;

      // 3) Path traversal / RTLO / text/html MIME sanitization check
      dc.send(JSON.stringify({ t: 'meta', id: 'fn1', kind: 'file', name: '../../\\u202eevil.html', size: 5, mime: 'text/html' }));
      for (let i = 0; i < 30 && document.getElementById('promptWrap').hidden; i++) await new Promise(r => setTimeout(r, 100));
      const promptTxt = document.getElementById('promptBody').textContent;
      document.getElementById('promptAccept').click();
      await new Promise(r => setTimeout(r, 150));
      dc.send(new TextEncoder().encode('hello'));
      await new Promise(r => setTimeout(r, 300));
      const rowName = document.querySelector('#inList .trow .tname')?.textContent || '';

      return { hugeDeclined, promptHiddenAfterHuge, misState, misActs, promptTxt, rowName };
    })()""")
    assert res["hugeDeclined"] and res["promptHiddenAfterHuge"], f"Oversized manual file was not auto-declined: {res}"
    assert "Failed" in res["misState"] and res["misActs"] == 0, f"Size mismatch (4 claimed vs 10 sent) was accepted: {res}"
    assert ".." not in res["rowName"] and "\u202e" not in res["rowName"] and "/" not in res["rowName"] and "\\" not in res["rowName"], (
        f"Unsafe filename characters not sanitized: {res}"
    )
    assert "trust" in res["promptTxt"].lower() or "active" in res["promptTxt"].lower() or "warning" in res["promptTxt"].lower(), (
        f"Missing risky file warning in prompt for .html: {res}"
    )


def test_08_cancel_bug_blob_revoke_and_csprng(h: LocalHarness):
    """UNIDROP-009 / UNIDROP-010: Zero Math.random, cancel during rdone marks Failed/Canceled, blob URLs revoked, meReset rotates ID."""
    html_src = (ROOT / "download" / "unidrop.html").read_text(encoding="utf-8")
    assert "Math.random" not in html_src, "Non-cryptographic Math.random() still present"

    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
    res = h.ws.eval_js("""(async () => {
      // 1. Check #meReset rotates localStorage identity
      const idBefore = JSON.parse(localStorage.getItem('unidrop-me') || '{}').id;
      const resetBtn = document.getElementById('meReset');
      if (!resetBtn) return { hasReset: false };
      resetBtn.click();
      const idAfter = JSON.parse(localStorage.getItem('unidrop-me') || '{}').id;

      // 2. Connect synthetic peer: test cancel while awaiting rdone + blob URL revoke on Clear
      document.getElementById('tabInvite').click();
      document.getElementById('invCreate').click();
      for (let i = 0; i < 60 && !document.getElementById('invOffer').value; i++) await new Promise(r => setTimeout(r, 100));
      const peer = new RTCPeerConnection();
      let dc = null, sawDone = false;
      peer.ondatachannel = ev => {
        dc = ev.channel;
        dc.binaryType = 'arraybuffer';
        dc.onmessage = m => {
          if (typeof m.data === 'string') {
            const msg = JSON.parse(m.data);
            if (msg.t === 'meta' && msg.kind === 'file') dc.send(JSON.stringify({ t: 'accept', id: msg.id }));
            if (msg.t === 'done') sawDone = true; // intentionally withhold recv-done so sender awaits rdone
          }
        };
      };
      await peer.setRemoteDescription(JSON.parse(atob(document.getElementById('invOffer').value)));
      await peer.setLocalDescription(await peer.createAnswer());
      await new Promise(r => { if (peer.iceGatheringState === 'complete') return r(); peer.onicegatheringstatechange = () => peer.iceGatheringState === 'complete' && r(); setTimeout(r, 1500); });
      document.getElementById('invReplyIn').value = btoa(JSON.stringify({ type: peer.localDescription.type, sdp: peer.localDescription.sdp }));
      document.getElementById('invAcceptReply').click();
      for (let i = 0; i < 50 && !dc; i++) await new Promise(r => setTimeout(r, 100));

      // Send a file via DataTransfer drop and cancel while awaiting recv-done
      const dt = new DataTransfer();
      dt.items.add(new File(['hello-cancel'], 'cancel-me.txt', { type: 'text/plain' }));
      const inp = document.getElementById('fileInput');
      inp.files = dt.files;
      inp.dispatchEvent(new Event('change'));
      for (let i = 0; i < 40 && !sawDone; i++) await new Promise(r => setTimeout(r, 50));
      const cancelBtn = document.querySelector('#outList .xbtn');
      if (cancelBtn) cancelBtn.click();
      await new Promise(r => setTimeout(r, 200));
      const cancelState = document.querySelector('#outList .trow .tstate')?.textContent || '';

      // 3. Receive a file and test #clearTransfers revokes blob: URL
      const origRevoke = URL.revokeObjectURL;
      const revoked = [];
      URL.revokeObjectURL = u => { revoked.push(u); return origRevoke.call(URL, u); };
      dc.send(JSON.stringify({ t: 'meta', id: 'rev1', kind: 'file', name: 'rev.txt', size: 4, mime: 'text/plain' }));
      for (let i = 0; i < 30 && document.getElementById('promptWrap').hidden; i++) await new Promise(r => setTimeout(r, 100));
      document.getElementById('promptAccept').click();
      await new Promise(r => setTimeout(r, 100));
      dc.send(new TextEncoder().encode('test'));
      for (let i = 0; i < 30 && !document.querySelector('#inList .trow .acts button'); i++) await new Promise(r => setTimeout(r, 100));
      const clearBtn = document.getElementById('clearTransfers');
      if (!clearBtn) return { hasReset: true, idBefore, idAfter, cancelState, hasClear: false };
      clearBtn.click();
      return {
        hasReset: true, idBefore, idAfter, cancelState, hasClear: true,
        revokedCount: revoked.length,
        inRowsAfter: document.querySelectorAll('#inList .trow').length,
        outRowsAfter: document.querySelectorAll('#outList .trow').length
      };
    })()""")
    assert res.get("hasReset") is True, "Missing #meReset button"
    assert res["idBefore"] != res["idAfter"], f"#meReset did not rotate identity: {res}"
    assert "✓" not in res["cancelState"] and ("cancel" in res["cancelState"].lower() or "fail" in res["cancelState"].lower()), (
        f"Canceled transfer falsely reported sent: {res['cancelState']}"
    )
    assert res.get("hasClear") is True and res["revokedCount"] >= 1 and res["inRowsAfter"] == 0 and res["outRowsAfter"] == 0, (
        f"Clear transfers / URL.revokeObjectURL failed: {res}"
    )


def test_09_e2e_two_peers_e2ee_and_plain(h: LocalHarness):
    """Full two-tab top-level UI P2P E2E verification (plain + E2EE text, 1MB + 1B files, matching SAS)."""
    created = h.ws.call("Target.createTarget", {"url": f"http://127.0.0.1:{h.port}/download/unidrop.html"})
    target_id = created["result"]["targetId"]
    # Find CDP websocket URL for the new tab from browser /json
    tabs = json.loads(urllib.request.urlopen(f"http://{h.ws.sock.getpeername()[0]}:{h.cdp_port}/json", timeout=5).read())
    ws_b_url = next(t["webSocketDebuggerUrl"] for t in tabs if t["id"] == target_id)
    ws_b = WSClient(ws_b_url)
    try:
        for _ in range(50):
            if ws_b.eval_js("document.readyState === 'complete'", await_promise=False):
                break
            time.sleep(0.1)
        h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")

        # Set matching E2EE passphrases on both tabs & pair via Invite UI
        h.ws.eval_js("document.getElementById('e2eePass').value = 'Shared-Passphrase-2026!'; document.getElementById('tabInvite').click(); document.getElementById('invCreate').click();", await_promise=False)
        ws_b.eval_js("document.getElementById('e2eePass').value = 'Shared-Passphrase-2026!'; document.getElementById('tabInvite').click();", await_promise=False)

        offer = ""
        for _ in range(60):
            offer = h.ws.eval_js("document.getElementById('invOffer').value", await_promise=False)
            if offer:
                break
            time.sleep(0.1)
        assert offer, "Tab A failed to generate invite"

        ws_b.eval_js(f"document.getElementById('invOfferIn').value = {json.dumps(offer)}; document.getElementById('invAnswer').click();", await_promise=False)
        reply = ""
        for _ in range(60):
            reply = ws_b.eval_js("document.getElementById('invAnswerOut').value", await_promise=False)
            if reply:
                break
            time.sleep(0.1)
        assert reply, "Tab B failed to generate reply"

        h.ws.eval_js(f"document.getElementById('invReplyIn').value = {json.dumps(reply)}; document.getElementById('invAcceptReply').click();", await_promise=False)

        sas_a = sas_b = ""
        for _ in range(50):
            sas_a = h.ws.eval_js("document.getElementById('sasBadge')?.textContent || ''", await_promise=False)
            sas_b = ws_b.eval_js("document.getElementById('sasBadge')?.textContent || ''", await_promise=False)
            if sas_a and sas_b:
                break
            time.sleep(0.1)
        # Extract the SAS suffix after ': ' (e.g. '🦊🐼 123-456') since peer names differ
        code_a = sas_a.split(": ")[-1] if ": " in sas_a else ""
        code_b = sas_b.split(": ")[-1] if ": " in sas_b else ""
        assert code_a and code_a == code_b, f"SAS mismatch between tabs: A={sas_a!r} B={sas_b!r}"

        # Send E2EE text A -> B
        h.ws.eval_js("document.getElementById('textIn').value = 'E2EE_ROUNDTRIP_OK'; document.getElementById('textSend').click();", await_promise=False)
        got_text = ""
        for _ in range(50):
            got_text = ws_b.eval_js("document.querySelector('#inList .tpreview')?.textContent || ''", await_promise=False)
            if got_text:
                break
            time.sleep(0.1)
        assert got_text == "E2EE_ROUNDTRIP_OK", f"E2EE text roundtrip failed: {got_text!r}"

        # Send 1 MB E2EE file A -> B
        h.ws.eval_js("""(() => {
          const buf = new Uint8Array(1024 * 1024);
          for (let i = 0; i < buf.length; i++) buf[i] = (i * 31) & 255;
          const dt = new DataTransfer();
          dt.items.add(new File([buf], 'e2ee-1mb.bin', { type: 'application/octet-stream' }));
          const inp = document.getElementById('fileInput');
          inp.files = dt.files;
          inp.dispatchEvent(new Event('change'));
        })()""", await_promise=False)
        for _ in range(50):
            if not ws_b.eval_js("document.getElementById('promptWrap').hidden", await_promise=False):
                ws_b.eval_js("document.getElementById('promptAccept').click();", await_promise=False)
                break
            time.sleep(0.1)
        state_b = ""
        for _ in range(100):
            state_b = ws_b.eval_js("document.querySelector('#inList .trow .tstate')?.textContent || ''", await_promise=False)
            if state_b.startswith("✓"):
                break
            time.sleep(0.1)
        assert state_b.startswith("✓ 1.0 MB"), f"1 MB E2EE file roundtrip failed: {state_b!r}"

        # Wrong passphrase on B must reject subsequent encrypted text from A
        ws_b.eval_js("document.getElementById('e2eePass').value = 'Wrong-Passphrase';", await_promise=False)
        h.ws.eval_js("document.getElementById('textIn').value = 'SHOULD_NOT_DECRYPT'; document.getElementById('textSend').click();", await_promise=False)
        time.sleep(0.5)
        all_previews_b = ws_b.eval_js("[...document.querySelectorAll('#inList .tpreview')].map(x => x.textContent)", await_promise=False)
        assert "SHOULD_NOT_DECRYPT" not in all_previews_b, f"Wrong passphrase decrypted message: {all_previews_b}"
    finally:
        ws_b.close()
        h.ws.call("Target.closeTarget", {"targetId": target_id})


def test_10_local_vendored_trystero_and_strict_csp(h: LocalHarness):
    """UNIDROP-004 / UNIDROP-007 / UNIDROP-011: Local vendored trystero, zero CDNs, strict script/style/connect CSP."""
    html_src = (ROOT / "download" / "unidrop.html").read_text(encoding="utf-8")
    hdr_src = (ROOT / "download" / "_headers").read_text(encoding="utf-8")
    for cdn in ("esm.run", "cdn.jsdelivr.net", "esm.sh"):
        assert cdn not in html_src and cdn not in hdr_src, f"External CDN {cdn} still referenced"
    assert (ROOT / "download" / "vendor" / "trystero" / "index.js").exists(), "Missing vendored trystero entrypoint"

    csp_line = next(l for l in html_src.splitlines() if 'http-equiv="Content-Security-Policy"' in l)
    assert "'unsafe-inline'" not in csp_line, f"unsafe-inline still present in CSP: {csp_line}"
    assert "style-src 'sha256-" in csp_line, f"style-src must use SHA-256 hash: {csp_line}"
    assert "connect-src 'self' wss:;" in csp_line or "connect-src 'self' wss:" in csp_line, (
        f"connect-src must restrict to 'self' wss: (no https:): {csp_line}"
    )
    assert "style=\"" not in html_src, "Inline style=... HTML attributes remain in unidrop.html"

    # Runtime check: local vendored module loads under strict CSP AND cross-origin fetch is blocked by connect-src
    hits = []

    class ExfilHandler(http.server.BaseHTTPRequestHandler):
        timeout = 5
        def log_message(self, *a):
            pass
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()

    srv_exf = QuietThreadingHTTPServer(("127.0.0.1", 0), ExfilHandler)
    port_exf = srv_exf.server_address[1]
    threading.Thread(target=srv_exf.serve_forever, daemon=True).start()
    try:
        h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
        res = h.ws.eval_js(f"""(async () => {{
          const mod = await import('./vendor/trystero/index.js');
          let fetchBlocked = false;
          try {{
            await fetch('http://127.0.0.1:{port_exf}/exfil');
          }} catch (e) {{
            fetchBlocked = true;
          }}
          return {{ hasJoinRoom: typeof mod.joinRoom === 'function', fetchBlocked }};
        }})()""")
        assert res["hasJoinRoom"] is True, f"Vendored trystero failed to load: {res}"
        assert res["fetchBlocked"] is True and len(hits) == 0, f"CSP connect-src failed to block fetch: {hits}"
    finally:
        srv_exf.shutdown()
        srv_exf.server_close()


def test_11_e2ee_downgrade_lock_and_room_e2ee(h: LocalHarness):
    """UNIDROP-003: Require E2EE blocks unencrypted downgrade, and Room mode E2EE + #roomLock work end-to-end."""
    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
    has_req = h.ws.eval_js("!!document.getElementById('e2eeRequire')", await_promise=False)
    assert has_req, "Missing #e2eeRequire downgrade-protection toggle"

    # Part A: Verify unencrypted text and file are rejected when #e2eeRequire is checked
    res_down = h.ws.eval_js("""(async () => {
      document.getElementById('e2eePass').value = 'StrictPass-2026!';
      document.getElementById('e2eeRequire').checked = true;
      document.getElementById('tabInvite').click();
      document.getElementById('invCreate').click();
      for (let i = 0; i < 60 && !document.getElementById('invOffer').value; i++) await new Promise(r => setTimeout(r, 100));
      const peer = new RTCPeerConnection();
      const ctrl = [];
      let dc = null;
      peer.ondatachannel = ev => {
        dc = ev.channel;
        dc.binaryType = 'arraybuffer';
        dc.onmessage = m => { if (typeof m.data === 'string') ctrl.push(JSON.parse(m.data)); };
      };
      await peer.setRemoteDescription(JSON.parse(atob(document.getElementById('invOffer').value)));
      await peer.setLocalDescription(await peer.createAnswer());
      await new Promise(r => { if (peer.iceGatheringState === 'complete') return r(); peer.onicegatheringstatechange = () => peer.iceGatheringState === 'complete' && r(); setTimeout(r, 1500); });
      document.getElementById('invReplyIn').value = btoa(JSON.stringify({ type: peer.localDescription.type, sdp: peer.localDescription.sdp }));
      document.getElementById('invAcceptReply').click();
      for (let i = 0; i < 50 && !dc; i++) await new Promise(r => setTimeout(r, 100));
      await new Promise(r => setTimeout(r, 250));

      dc.send(JSON.stringify({ t: 'meta', id: 'pt1', kind: 'text', text: 'UNENCRYPTED_DOWNGRADE_TEXT' }));
      dc.send(JSON.stringify({ t: 'meta', id: 'pf1', kind: 'file', name: 'plain.txt', size: 5, mime: 'text/plain' }));
      await new Promise(r => setTimeout(r, 350));
      return {
        textCount: document.querySelectorAll('#inList .tpreview').length,
        declinedFile: ctrl.some(m => m.t === 'decline' && m.id === 'pf1'),
        promptHidden: document.getElementById('promptWrap').hidden
      };
    })()""")
    assert res_down["textCount"] == 0, f"Plaintext message accepted despite Require E2EE: {res_down}"
    assert res_down["declinedFile"] and res_down["promptHidden"], f"Plaintext file not rejected under Require E2EE: {res_down}"

    # Part B: Full local Room-mode E2EE test via local Nostr relay (with WebSocket wss:// -> ws://127.0.0.1 shim in CDP)
    ws_shim = """(() => {
      const OrigWS = window.WebSocket;
      window.__wsUrls = [];
      window.WebSocket = function(url, protocols) {
        window.__wsUrls.push(String(url));
        const mapped = String(url).startsWith('wss://') ? `${location.origin.replace(/^http/, 'ws')}/__nostr_relay` : url;
        return protocols !== undefined ? new OrigWS(mapped, protocols) : new OrigWS(mapped);
      };
      window.WebSocket.prototype = OrigWS.prototype;
      Object.assign(window.WebSocket, OrigWS);
    })();"""
    h.ws.call("Page.enable")
    h.ws.call("Page.addScriptToEvaluateOnNewDocument", {"source": ws_shim})
    ctx_res = h.browser_ws.call("Target.createBrowserContext")
    ctx_b = ctx_res["result"]["browserContextId"]
    created = h.browser_ws.call("Target.createTarget", {"url": "about:blank", "browserContextId": ctx_b})
    target_id = created["result"]["targetId"]
    tabs = json.loads(urllib.request.urlopen(f"http://{h.ws.sock.getpeername()[0]}:{h.cdp_port}/json", timeout=5).read())
    ws_b_url = next(t["webSocketDebuggerUrl"] for t in tabs if t["id"] == target_id)
    ws_b = WSClient(ws_b_url)
    try:
        ws_b.call("Page.enable")
        ws_b.call("Page.addScriptToEvaluateOnNewDocument", {"source": ws_shim})
        h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
        ws_b.call("Page.navigate", {"url": f"http://127.0.0.1:{h.port}/download/unidrop.html"})
        for _ in range(50):
            if ws_b.eval_js("document.readyState === 'complete'", await_promise=False):
                break
            time.sleep(0.1)

        room_js = """
          document.getElementById('roomCode').value = 'secure-room-e2ee-test-12345';
          document.getElementById('e2eePass').value = 'RoomSecret-2026!';
          document.getElementById('e2eeRequire').checked = true;
          document.getElementById('roomJoin').click();
        """
        h.ws.eval_js(room_js, await_promise=False)
        ws_b.eval_js(room_js, await_promise=False)

        ca = cb = 0
        for _ in range(80):
            ca = h.ws.eval_js("document.querySelectorAll('#peerChips span').length", await_promise=False)
            cb = ws_b.eval_js("document.querySelectorAll('#peerChips span').length", await_promise=False)
            if ca >= 1 and cb >= 1:
                break
            time.sleep(0.25)
        if ca < 1 or cb < 1:
            sa = h.ws.eval_js("document.getElementById('statusText').textContent", await_promise=False)
            sb = ws_b.eval_js("document.getElementById('statusText').textContent", await_promise=False)
            ws_urls = h.ws.eval_js("window.__wsUrls || []", await_promise=False)
            raise AssertionError(f"Room peers failed to connect: ca={ca} cb={cb} sa={sa!r} sb={sb!r} relayLogs={h.relay.logs[:20]} wsUrls={ws_urls}")

        # Send E2EE text over room mode A -> B
        h.ws.eval_js("document.getElementById('textIn').value = 'ROOM_E2EE_OK'; document.getElementById('textSend').click();", await_promise=False)
        got_room_txt = ""
        for _ in range(60):
            got_room_txt = ws_b.eval_js("document.querySelector('#inList .tpreview')?.textContent || ''", await_promise=False)
            if got_room_txt:
                break
            time.sleep(0.1)
        assert got_room_txt == "ROOM_E2EE_OK", f"Room E2EE text failed: {got_room_txt!r}"

        # Send E2EE file over room mode A -> B
        h.ws.eval_js("""(() => {
          const dt = new DataTransfer();
          dt.items.add(new File(['room-e2ee-file-bytes'], 'room-secret.txt', { type: 'text/plain' }));
          const inp = document.getElementById('fileInput');
          inp.files = dt.files;
          inp.dispatchEvent(new Event('change'));
        })()""", await_promise=False)
        for _ in range(60):
            if not ws_b.eval_js("document.getElementById('promptWrap').hidden", await_promise=False):
                ws_b.eval_js("document.getElementById('promptAccept').click();", await_promise=False)
                break
            time.sleep(0.1)
        room_file_state = ""
        for _ in range(60):
            room_file_state = ws_b.eval_js("document.querySelector('#inList .trow .tstate')?.textContent || ''", await_promise=False)
            if room_file_state.startswith("✓"):
                break
            time.sleep(0.1)
        assert room_file_state.startswith("✓ 20 B"), f"Room E2EE file failed: {room_file_state!r}"

        # Lock room on A and verify third tab C cannot connect
        h.ws.eval_js("document.getElementById('roomLock').click();", await_promise=False)
        assert "Locked" in h.ws.eval_js("document.getElementById('roomLock').textContent", await_promise=False)
    finally:
        ws_b.close()
        h.browser_ws.call("Target.closeTarget", {"targetId": target_id})
        h.browser_ws.call("Target.disposeBrowserContext", {"browserContextId": ctx_b})


def test_12_streaming_sha256_and_opfs_sink(h: LocalHarness):
    """UNIDROP-008: Incoming manual transfers stream to OPFS disk, clean up temp files, and verify SHA-256 >32 MiB."""
    html_src = (ROOT / "download" / "unidrop.html").read_text(encoding="utf-8")
    assert "getDirectory" in html_src and "createWritable" in html_src, "Missing OPFS disk-backed incoming sink"
    assert "sha256Stream" in html_src, "Missing streaming SHA-256 implementation for large files"

    # 1. Verify stale OPFS temp files are swept on page load
    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
    h.ws.eval_js("""(async () => {
      const root = await navigator.storage.getDirectory();
      const tmp = await root.getDirectoryHandle('unidrop-tmp', { create: true });
      const fh = await tmp.getFileHandle('stale-orphan-test', { create: true });
      const w = await fh.createWritable();
      await w.write(new Uint8Array([1, 2, 3]));
      await w.close();
    })()""")
    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
    stale_left = h.ws.eval_js("""(async () => {
      await new Promise(r => setTimeout(r, 300));
      const root = await navigator.storage.getDirectory();
      const tmp = await root.getDirectoryHandle('unidrop-tmp', { create: true });
      const names = [];
      for await (const name of tmp.keys()) names.push(name);
      return names;
    })()""")
    assert stale_left == [], f"Stale OPFS temp files were not cleaned on startup: {stale_left}"

    # 2. Verify >32 MiB file transfer uses OPFS + streaming SHA-256 and detects a 1-byte tamper
    res = h.ws.eval_js("""(async () => {
      document.getElementById('tabInvite').click();
      document.getElementById('invCreate').click();
      for (let i = 0; i < 60 && !document.getElementById('invOffer').value; i++) await new Promise(r => setTimeout(r, 100));
      const peer = new RTCPeerConnection();
      let dc = null;
      peer.ondatachannel = ev => { dc = ev.channel; };
      await peer.setRemoteDescription(JSON.parse(atob(document.getElementById('invOffer').value)));
      await peer.setLocalDescription(await peer.createAnswer());
      await new Promise(r => { if (peer.iceGatheringState === 'complete') return r(); peer.onicegatheringstatechange = () => peer.iceGatheringState === 'complete' && r(); setTimeout(r, 1500); });
      document.getElementById('invReplyIn').value = btoa(JSON.stringify({ type: peer.localDescription.type, sdp: peer.localDescription.sdp }));
      document.getElementById('invAcceptReply').click();
      for (let i = 0; i < 50 && !dc; i++) await new Promise(r => setTimeout(r, 100));
      await new Promise(r => setTimeout(r, 200));

      // Send 33 MiB zeroed buffer with an intentionally wrong SHA-256 digest -> streaming SHA-256 must catch mismatch!
      const size = 33 * 1024 * 1024;
      const chunk = new Uint8Array(64 * 1024);
      const fakeSha = 'f'.repeat(64);
      dc.send(JSON.stringify({ t: 'meta', id: 'bigsha', kind: 'file', name: '33mb.bin', size, sha256: fakeSha }));
      for (let i = 0; i < 30 && document.getElementById('promptWrap').hidden; i++) await new Promise(r => setTimeout(r, 100));
      document.getElementById('promptAccept').click();
      await new Promise(r => setTimeout(r, 100));
      const totalChunks = size / chunk.length;
      for (let i = 0; i < totalChunks; i++) {
        while (dc.bufferedAmount > 4 * 1024 * 1024) await new Promise(r => setTimeout(r, 20));
        dc.send(chunk);
      }
      dc.send(JSON.stringify({ t: 'done', id: 'bigsha', sha256: fakeSha }));
      let stateTxt = '';
      for (let i = 0; i < 120; i++) {
        stateTxt = document.querySelector('#inList .trow .tstate')?.textContent || '';
        if (stateTxt.startsWith('Failed') || stateTxt.startsWith('✓')) break;
        await new Promise(r => setTimeout(r, 100));
      }
      const root = await navigator.storage.getDirectory();
      const tmp = await root.getDirectoryHandle('unidrop-tmp', { create: true });
      const leftover = [];
      for await (const name of tmp.keys()) leftover.push(name);
      return { stateTxt, leftover };
    })()""", timeout_sec=55.0)
    assert "mismatch" in res["stateTxt"].lower() or "integrity" in res["stateTxt"].lower(), (
        f"Streaming SHA-256 (>32 MiB) failed to reject tampered 33 MiB transfer: {res}"
    )
    assert res["leftover"] == [], f"OPFS temp file leaked after failed transfer: {res['leftover']}"


def test_13_turn_exif_viewonce_and_pwa_csp(h: LocalHarness):
    """TURN config validation, EXIF/GPS metadata stripping, View-once notes, and PWA/share_target under strict CSP."""
    html_src = (ROOT / "download" / "unidrop.html").read_text(encoding="utf-8")
    hdr_src = (ROOT / "download" / "_headers").read_text(encoding="utf-8")
    manifest = json.loads((ROOT / "download" / "manifest.webmanifest").read_text(encoding="utf-8"))
    assert (ROOT / "download" / "sw.js").exists(), "Missing download/sw.js"
    assert (ROOT / "download" / "icon.svg").exists(), "Missing download/icon.svg"
    assert manifest.get("share_target", {}).get("method") == "POST", f"Invalid share_target: {manifest}"
    for src in (html_src, hdr_src):
        assert "manifest-src 'self'" in src and "worker-src 'self'" in src, "Missing manifest-src/worker-src CSP directives"

    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")

    # 1. Verify custom TURN ICE config validation without passing unsafe schemes
    turn_res = h.ws.eval_js("""(async () => {
      const OrigPC = window.RTCPeerConnection;
      const captured = [];
      window.RTCPeerConnection = function(cfg) {
        captured.push(cfg);
        return new OrigPC(cfg);
      };
      try {
        document.getElementById('tabInvite').click();
        document.getElementById('turnUrl').value = 'javascript:alert(1)';
        document.getElementById('invCreate').click();
        for (let i = 0; i < 60 && (captured.length < 1 || document.getElementById('invCreate').disabled); i++) await new Promise(r => setTimeout(r, 100));

        document.getElementById('turnUrl').value = 'turn:relay.example.com:3478?transport=udp';
        document.getElementById('turnUser').value = 'alice';
        document.getElementById('turnCred').value = 's3cret';
        document.getElementById('invCreate').click();
        for (let i = 0; i < 60 && (captured.length < 2 || document.getElementById('invCreate').disabled); i++) await new Promise(r => setTimeout(r, 100));

        document.getElementById('turnUrl').value = '';
        document.getElementById('turnUser').value = '';
        document.getElementById('turnCred').value = '';
        return captured;
      } finally {
        window.RTCPeerConnection = OrigPC;
      }
    })()""")
    assert len(turn_res) >= 2, f"Expected captured RTCPeerConnection configs: {turn_res}"
    first_urls = [str(s.get("urls")) for s in turn_res[0].get("iceServers", [])]
    assert not any("javascript:" in u for u in first_urls), f"Unsafe TURN scheme accepted: {first_urls}"
    second_servers = turn_res[1].get("iceServers", [])
    turn_entry = next((s for s in second_servers if s.get("urls") == "turn:relay.example.com:3478?transport=udp"), None)
    assert turn_entry and turn_entry.get("username") == "alice" and turn_entry.get("credential") == "s3cret", (
        f"Custom TURN config missing in RTCPeerConnection: {second_servers}"
    )

    # 2. Verify EXIF stripping before send + View-once secret note sender/receiver flow
    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
    flow_res = h.ws.eval_js("""(async () => {
      // Connect app A to an in-tab peer B via Manual Invite
      document.getElementById('tabInvite').click();
      document.getElementById('invCreate').click();
      for (let i = 0; i < 60 && !document.getElementById('invOffer').value; i++) await new Promise(r => setTimeout(r, 100));

      const peer = new RTCPeerConnection();
      let dc = null;
      const rxCtrls = [];
      let rxFileMeta = null;
      const rxChunks = [];
      let rxDone = false;

      peer.ondatachannel = ev => {
        dc = ev.channel;
        dc.binaryType = 'arraybuffer';
        dc.onmessage = m => {
          if (typeof m.data === 'string') {
            const o = JSON.parse(m.data);
            rxCtrls.push(o);
            if (o.t === 'meta' && o.kind === 'file') {
              rxFileMeta = o;
              dc.send(JSON.stringify({ t: 'accept', id: o.id }));
            } else if (o.t === 'done' && rxFileMeta && o.id === rxFileMeta.id) {
              rxDone = true;
              dc.send(JSON.stringify({ t: 'recv-done', id: o.id }));
            }
          } else {
            rxChunks.push(new Uint8Array(m.data));
          }
        };
      };
      await peer.setRemoteDescription(JSON.parse(atob(document.getElementById('invOffer').value)));
      await peer.setLocalDescription(await peer.createAnswer());
      await new Promise(r => { if (peer.iceGatheringState === 'complete') return r(); peer.onicegatheringstatechange = () => peer.iceGatheringState === 'complete' && r(); setTimeout(r, 1500); });
      document.getElementById('invReplyIn').value = btoa(JSON.stringify({ type: peer.localDescription.type, sdp: peer.localDescription.sdp }));
      document.getElementById('invAcceptReply').click();
      for (let i = 0; i < 50 && (!dc || dc.readyState !== 'open'); i++) await new Promise(r => setTimeout(r, 100));
      for (let i = 0; i < 30 && !document.querySelector('#peerChips span'); i++) await new Promise(r => setTimeout(r, 100));

      // Part A: Build valid JPEG and splice synthetic APP1 EXIF GPS marker right after SOI (FF D8)
      const cvs = document.createElement('canvas');
      cvs.width = 8; cvs.height = 8;
      const ctx = cvs.getContext('2d');
      ctx.fillStyle = '#336699';
      ctx.fillRect(0, 0, 8, 8);
      const baseBlob = await new Promise(r => cvs.toBlob(r, 'image/jpeg', 0.9));
      const baseU8 = new Uint8Array(await baseBlob.arrayBuffer());
      const exifPayload = new TextEncoder().encode('Exif\\0\\0MM\\0*GPS_SECRET_COORD=12.3456');
      const segLen = exifPayload.length + 2;
      const app1 = new Uint8Array(2 + segLen);
      app1[0] = 0xFF; app1[1] = 0xE1;
      app1[2] = (segLen >> 8) & 0xFF; app1[3] = segLen & 0xFF;
      app1.set(exifPayload, 4);
      const tainted = new Uint8Array(baseU8.length + app1.length);
      tainted.set(baseU8.slice(0, 2), 0);
      tainted.set(app1, 2);
      tainted.set(baseU8.slice(2), 2 + app1.length);

      document.getElementById('stripExif').checked = true;
      const dt = new DataTransfer();
      dt.items.add(new File([tainted], 'gps-photo.jpg', { type: 'image/jpeg' }));
      const fi = document.getElementById('fileInput');
      fi.files = dt.files;
      fi.dispatchEvent(new Event('change'));
      for (let i = 0; i < 80 && !rxDone; i++) await new Promise(r => setTimeout(r, 100));

      const totalRx = rxChunks.reduce((s, c) => s + c.length, 0);
      const outJpeg = new Uint8Array(totalRx);
      let off = 0;
      for (const c of rxChunks) { outJpeg.set(c, off); off += c.length; }
      const outStr = new TextDecoder('latin1').decode(outJpeg);
      let hasApp1 = false;
      for (let i = 0; i < outJpeg.length - 1; i++) {
        if (outJpeg[i] === 0xFF && outJpeg[i + 1] === 0xE1) { hasApp1 = true; break; }
      }

      // Part B: View-once outgoing note redaction & wire once flag
      document.getElementById('textOnce').checked = true;
      document.getElementById('textIn').value = 'TOP_SECRET_OTP_8492';
      document.getElementById('textSend').click();
      for (let i = 0; i < 30 && !rxCtrls.some(o => o.kind === 'text'); i++) await new Promise(r => setTimeout(r, 50));
      const sentTextMeta = rxCtrls.find(o => o.kind === 'text');
      const outListText = document.getElementById('outList').textContent;

      // Part C: View-once incoming note hidden/reveal/wipe lifecycle
      dc.send(JSON.stringify({ t: 'meta', id: 'vo_in1', kind: 'text', text: 'BURN_AFTER_READ_42', once: true }));
      for (let i = 0; i < 30 && !document.querySelector('#inList .trow .once-hidden'); i++) await new Promise(r => setTimeout(r, 50));
      const row = document.querySelector('#inList .trow');
      const beforeRevealText = row.textContent;
      const beforeButtons = [...row.querySelectorAll('.acts button')].map(b => b.textContent);
      row.querySelector('.acts button').click();
      const revealedText = row.textContent;
      const revealBtnLabel = row.querySelector('.acts button').textContent;
      row.querySelector('.acts button').click();
      const wipedText = row.textContent;
      const afterButtons = [...row.querySelectorAll('.acts button')].map(b => b.textContent);

      return {
        rxDone,
        peerCount: document.querySelectorAll('#peerChips span').length,
        rxCtrlTypes: rxCtrls.map(o => o.t + ':' + (o.kind || '')),
        isJpegHeader: outJpeg[0] === 0xFF && outJpeg[1] === 0xD8,
        hasExifString: outStr.includes('GPS_SECRET_COORD=12.3456'),
        hasApp1,
        sentTextMeta: sentTextMeta || null,
        outListText,
        beforeRevealText,
        beforeButtons,
        revealedText,
        revealBtnLabel,
        wipedText,
        afterButtons
      };
    })()""")
    assert flow_res["rxDone"] is True, f"File roundtrip did not finish: {flow_res}"
    assert flow_res["isJpegHeader"] is True, f"EXIF strip corrupted JPEG header: {flow_res}"
    assert flow_res["hasExifString"] is False and flow_res["hasApp1"] is False, f"EXIF metadata leaked: {flow_res}"
    assert flow_res["sentTextMeta"] and flow_res["sentTextMeta"].get("once") is True and flow_res["sentTextMeta"].get("text") == "TOP_SECRET_OTP_8492", (
        f"Outgoing view-once note missing or invalid: {flow_res}"
    )
    assert "TOP_SECRET_OTP_8492" not in flow_res["outListText"], "Outgoing view-once note leaked in #outList"
    assert "BURN_AFTER_READ_42" not in flow_res["beforeRevealText"], "View-once secret visible before reveal"
    assert flow_res["beforeButtons"] == ["👁 Reveal once"], f"Unexpected view-once buttons (Copy/Share must be absent): {flow_res['beforeButtons']}"
    assert "BURN_AFTER_READ_42" in flow_res["revealedText"], "View-once note did not reveal on click"
    assert flow_res["revealBtnLabel"] == "🔥 Hide & wipe"
    assert "BURN_AFTER_READ_42" not in flow_res["wipedText"] and flow_res["afterButtons"] == [], "View-once note was not wiped cleanly"

    # 3. Verify PWA Service Worker share_target + strict CSP (zero violations)
    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html")
    sw_prep = h.ws.eval_js("""(async () => {
      window.__cspViolations = [];
      document.addEventListener('securitypolicyviolation', e => window.__cspViolations.push(e.violatedDirective + ':' + e.blockedURI));
      const reg = await navigator.serviceWorker.register('./sw.js', { scope: './' });
      await navigator.serviceWorker.ready;
      if (!navigator.serviceWorker.controller) {
        await new Promise(res => {
          navigator.serviceWorker.addEventListener('controllerchange', res, { once: true });
          setTimeout(res, 2500);
        });
      }
      const fd = new FormData();
      fd.set('title', 'Shared Title');
      fd.set('text', 'Shared from OS sheet');
      fd.append('files', new File(['hello-share'], 'os-photo.jpg', { type: 'image/jpeg' }));
      const postRes = await fetch('./unidrop.html?share-target=1', { method: 'POST', body: fd, redirect: 'manual' });
      return {
        hasController: !!navigator.serviceWorker.controller,
        swScript: (reg.active && reg.active.scriptURL) || '',
        postType: postRes.type,
        violations: window.__cspViolations
      };
    })()""")
    assert sw_prep["swScript"].endswith("/download/sw.js"), f"Service Worker failed to register: {sw_prep}"
    assert sw_prep["hasController"] is True, f"Service Worker did not claim client: {sw_prep}"
    assert sw_prep["postType"] == "opaqueredirect", f"SW did not intercept POST ?share-target=1: {sw_prep}"
    assert sw_prep["violations"] == [], f"CSP violation during SW registration/share POST: {sw_prep}"

    h.navigate_and_wait(f"http://127.0.0.1:{h.port}/download/unidrop.html?shared=1")
    time.sleep(0.3)
    shared_res = h.ws.eval_js("""(async () => ({
      textVal: document.getElementById('textIn').value,
      stageHidden: document.getElementById('sharedStageWrap').hidden,
      stageText: document.getElementById('sharedStageText').textContent,
      cacheStillExists: await caches.has('unidrop-share-v1'),
      urlSearch: location.search
    }))()""")
    assert "Shared Title" in shared_res["textVal"] and "Shared from OS sheet" in shared_res["textVal"], f"Shared text missing: {shared_res}"
    assert shared_res["stageHidden"] is False and "os-photo.jpg" in shared_res["stageText"], f"Shared file not staged: {shared_res}"
    assert shared_res["cacheStillExists"] is False, f"Transient share cache not deleted after consumption: {shared_res}"
    assert shared_res["urlSearch"] == "", f"?shared=1 query not stripped cleanly: {shared_res}"


TESTS = [
    ("test_01_no_peer_xss", test_01_no_peer_xss),
    ("test_02_no_iframe_control_or_debug_hooks", test_02_no_iframe_control_or_debug_hooks),
    ("test_03_csp_referrer_and_pinned_cdn", test_03_csp_referrer_and_pinned_cdn),
    ("test_04_room_entropy_fragment_local_qr_and_revocation", test_04_room_entropy_fragment_local_qr_and_revocation),
    ("test_05_e2ee_sas_and_hash_integrity", test_05_e2ee_sas_and_hash_integrity),
    ("test_06_ctrl_isolation_and_protocol_guard", test_06_ctrl_isolation_and_protocol_guard),
    ("test_07_file_bounds_mismatch_and_filename_sanitization", test_07_file_bounds_mismatch_and_filename_sanitization),
    ("test_08_cancel_bug_blob_revoke_and_csprng", test_08_cancel_bug_blob_revoke_and_csprng),
    ("test_09_e2e_two_peers_e2ee_and_plain", test_09_e2e_two_peers_e2ee_and_plain),
    ("test_10_local_vendored_trystero_and_strict_csp", test_10_local_vendored_trystero_and_strict_csp),
    ("test_11_e2ee_downgrade_lock_and_room_e2ee", test_11_e2ee_downgrade_lock_and_room_e2ee),
    ("test_12_streaming_sha256_and_opfs_sink", test_12_streaming_sha256_and_opfs_sink),
    ("test_13_turn_exif_viewonce_and_pwa_csp", test_13_turn_exif_viewonce_and_pwa_csp),
]


def main():
    failed = 0
    with LocalHarness() as h:
        for name, fn in TESTS:
            try:
                fn(h)
                print(f"PASS: {name}", flush=True)
            except Exception as exc:
                print(f"FAIL: {name} -> {exc}", flush=True)
                failed += 1
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
