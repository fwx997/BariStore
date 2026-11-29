"""The page's server: 127.0.0.1 only, one port. The page (ui.html), a JSON
API, and the live video (hls.py) that a-Shell's `play` and the page's own
Picture in Picture read."""

import json
import os
import random
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, lab, port=0):
        self.lab = lab
        self.quit = threading.Event()
        super().__init__(("127.0.0.1", port), Handler)
        self.port = self.server_address[1]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "BariStoreLab"

    def log_message(self, fmt, *args):
        pass

    # -- helpers ----------------------------------------------------------------

    def _send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj))

    def _host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost", "[::1]")

    # -- GET --------------------------------------------------------------------

    def do_GET(self):
        lab = self.server.lab
        path = self.path.split("?")[0]
        if not self._host_ok():
            return self._send(403, "bad host", "text/plain")
        try:
            if path in ("/", "/index.html"):
                with open(os.path.join(HERE, "ui.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if path == "/api/state":
                return self._json(lab.state())
            if path == "/api/pairing.plist":
                file = os.path.join(lab.dir, "pairing.plist")
                if not os.path.exists(file):
                    return self._send(404, "no pairing yet", "text/plain")
                with open(file, "rb") as f:
                    return self._send(200, f.read(), "application/x-plist",
                                      {"Content-Disposition": "attachment; filename=pairing.plist"})
            if path == "/api/pairing-remote-only.plist":
                file = os.path.join(lab.dir, "pairing-remote-only.plist")
                if not os.path.exists(file):
                    return self._send(404, "no pairing yet", "text/plain")
                with open(file, "rb") as f:
                    return self._send(200, f.read(), "application/x-plist",
                                      {"Content-Disposition": "attachment; filename=PairingFile_RemoteRP.plist"})
            if path == "/api/results.json":
                return self._send(200, json.dumps(lab.results, indent=1), "application/json",
                                  {"Content-Disposition": "attachment; filename=baristore-lab-results.json"})
            if path in ("/api/log.txt", "/api/report.txt"):
                return self._send(200, lab.report(), "text/plain; charset=utf-8")
            if path.startswith("/pip/"):
                return self._pip(path[5:])
        except Exception as e:  # a page must never crash the lab
            return self._send(500, "error: %s" % e, "text/plain")
        self._send(404, "not found", "text/plain")

    def _pip(self, name):
        stream = self.server.lab.pip.stream
        if stream is None:
            return self._send(404, "no stream", "text/plain")
        agent = self.headers.get("User-Agent")
        if name in ("live.m3u8", "master.m3u8"):
            if name == "master.m3u8":
                from . import hls
                text = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=3000000,RESOLUTION=%dx%d\nlive.m3u8\n" % (hls.W, hls.H)
            else:
                text = stream.playlist()
            self.server.lab.pip.note_request(name, agent, 200)
            return self._send(200, text, "application/vnd.apple.mpegurl")
        m = re.fullmatch(r"seg(\d+)\.ts", name)
        if m:
            data = stream.segment(int(m.group(1)))
            if data is not None:
                self.server.lab.pip.note_request(name, agent, 200)
                return self._send(200, data, "video/MP2T")
        self.server.lab.pip.note_request(name, agent, 404)
        self._send(404, "no such segment", "text/plain")

    # -- POST -------------------------------------------------------------------

    def do_POST(self):
        lab = self.server.lab
        path = self.path.split("?")[0]
        if not self._host_ok() or self.headers.get("X-Lab") != "1":
            return self._send(403, "forbidden", "text/plain")
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        except (ValueError, OSError):
            return self._send(400, "bad request", "text/plain")
        try:
            if path == "/api/start":
                run = lab.start(body.get("experiment", ""), body.get("options") or {})
                return self._json({"ok": True, "run": run.id})
            if path == "/api/stop":
                lab.stop()
                return self._json({"ok": True})
            if path == "/api/probe":
                return self._json({"ok": lab.probe()})
            if path == "/api/scan":
                lab.scan(body.get("ip", ""))
                return self._json({"ok": True})
            if path == "/api/verdict":
                return self._json({"ok": lab.set_verdict(body.get("run", ""), body.get("verdict"),
                                                         body.get("note", ""))})
            if path == "/api/display":
                with lab.board.lock:
                    for k in lab.board.channels:
                        if k in (body.get("channels") or {}):
                            lab.board.channels[k] = bool(body["channels"][k])
                    if body.get("pip_mode") in ("web", "http", "file", "off"):
                        lab.board.pip_mode = body["pip_mode"]
                    if "pip_audio" in body:
                        lab.board.pip_audio = bool(body["pip_audio"])
                return self._json({"ok": True})
            if path == "/api/pin":
                return self._json({"ok": lab.submit_pin(str(body.get("pin", "")))})
            if path == "/api/test-code":
                if body.get("clear"):
                    lab.board.set("idle")
                else:
                    lab.board.set("code", body.get("code") or "%06d" % random.SystemRandom().randrange(10 ** 6))
                return self._json({"ok": True})
            if path == "/api/pip":
                if body.get("action") == "stop":
                    lab.pip.stop()
                    return self._json({"ok": True})
                played = lab.pip.start(self.server.port, body.get("mode", "http"), lab.board.pip_audio)
                return self._json({"ok": True, "played": played})
            if path == "/api/quit":
                self.server.quit.set()
                return self._json({"ok": True})
        except Exception as e:
            return self._json({"ok": False, "error": str(e)}, 500)
        self._send(404, "not found", "text/plain")
