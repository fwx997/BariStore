"""Where the pairing code goes. a-Shell cannot post a notification, and the
code must reach the user while Settings is in front, so there are several
channels, each switchable on the page:

* pip        Picture in Picture, started with every run (owner: it must show
             the code the moment it is made and keep a-Shell running in the
             background): `web`, the page's own canvas video (ui.html, started
             by the tap on Start); `http` / `file`, a live video (hls.py)
             that a-Shell's `play` shows.
* say        the digits spoken (`say`), off by default.
* terminal   big digits in a-Shell's window, off by default (Settings enters
             the code on a number pad, so the pasteboard is no channel).

The board is what every channel shows: a state (waiting, code, paired...), the
code, a line of text."""

import os
import threading
import time

from . import hls

STATES = {
    "idle": ("idle", [("BARISTORE LAB", 3), ("NO CODE YET", 3)]),
    "waiting": ("idle", [("WAITING FOR", 3), ("SETTINGS", 4)]),
    "connected": ("idle", [("DEVICE", 4), ("CONNECTED", 4)]),
    "pin": ("idle", [("THE DEVICE", 4), ("WANTS A CODE", 4)]),
    "wrong": ("bad", [("WRONG CODE", 4), ("A NEW ONE COMES", 2)]),
    "paired": ("ok", [("PAIRED", 6)]),
    "failed": ("bad", [("FAILED", 6)]),
}


class Board:
    def __init__(self, log):
        self.log = log
        self.lock = threading.Lock()
        self.state = "idle"
        self.code = ""
        self.text = ""
        self.stamp = time.time()
        self.channels = {"say": False, "terminal": False}
        self.pip_mode = "web"
        self.pip_audio = True
        self.say_lock = threading.Lock()

    def snapshot(self):
        with self.lock:
            lines, tone = self._lines()
            return {"state": self.state, "code": self.code, "text": self.text, "stamp": self.stamp,
                    "channels": dict(self.channels), "pip_mode": self.pip_mode, "lines": lines, "tone": tone}

    def _lines(self):
        if self.state == "code":
            code = self.code
            return [("PAIRING CODE", 3), (code, 8), ("TYPE IT IN SETTINGS", 2)], "code"
        tone, lines = STATES.get(self.state, STATES["idle"])
        lines = list(lines)
        if self.text:
            lines.append((self.text[:24], 2))
        return lines, tone

    def pip_lines(self):
        """For hls.Stream: ([(text, scale)], tone)."""
        with self.lock:
            lines, tone = self._lines()
        return lines, tone

    def set(self, state, code="", text=""):
        with self.lock:
            self.state, self.code, self.text, self.stamp = state, code, text, time.time()
            channels = dict(self.channels)
        if state == "code":
            threading.Thread(target=self._announce_code, args=(code, channels), daemon=True).start()

    def _announce_code(self, code, channels):
        spaced = " ".join(code)
        if channels.get("terminal"):
            self._terminal(code)
        if channels.get("say"):
            self._say(spaced)

    def _terminal(self, code):
        try:
            print("\a\n  PAIRING CODE:  %s %s\n" % (code[:3], code[3:]), flush=True)
        except Exception:
            pass

    def _say(self, spaced):
        if not self.say_lock.acquire(False):
            return
        try:
            rc = os.system('say "%s"' % spaced.replace(" ", ", "))
            if rc:
                self.log("say: exit status %s" % rc)
        except Exception as e:
            self.log("say: failed: %s" % e)
        finally:
            self.say_lock.release()


class Pip:
    """The live video and the `play` that shows it."""

    def __init__(self, board, data_dir, log):
        self.board = board
        self.dir = data_dir
        self.log = log
        self.stream = None
        self.port = None
        self.played = None
        self.mode = None
        self.requests = []
        self.counts = {"playlist": 0, "segment": 0}

    def running(self):
        return self.stream is not None

    def note_request(self, name, agent, status):
        """What fetched the stream (the player's own User-Agent says
        AppleCoreMedia): the proof that `play` got as far as the server."""
        kind = "segment" if name.endswith(".ts") else "playlist"
        self.counts[kind] += 1
        self.requests.append("%s %s %s %s" % (time.strftime("%H:%M:%S"), name, status, (agent or "")[:60]))
        del self.requests[:-12]

    def start(self, port, mode="http", audio=True):
        """Starts the stream and tells a-Shell to play it. mode `http`: a local
        playlist file that points at the page's server; `file`: playlist and
        segments written as files, which `play` opens directly."""
        self.stop()
        self.port, self.mode = port, mode
        self.requests, self.counts = [], {"playlist": 0, "segment": 0}
        self.stream = hls.Stream(self.board.pip_lines, audio=audio)
        self.stream.start()
        os.makedirs(self.dir, exist_ok=True)
        if mode == "file":
            target = self._file_mode()
        else:
            target = os.path.join(self.dir, "pip.m3u8")
            with open(target, "w") as f:
                f.write("#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=3000000,RESOLUTION=%dx%d\n"
                        "http://127.0.0.1:%d/pip/live.m3u8\n" % (hls.W, hls.H, port))
        rc = os.system('play "%s"' % target)
        self.played = {"file": target, "status": rc, "at": time.time()}
        self.log("pip: play %s -> %s" % (target, rc))
        return self.played

    def _file_mode(self):
        d = os.path.join(self.dir, "pip")
        os.makedirs(d, exist_ok=True)
        stream = self.stream

        def writer():
            written = set()
            while stream is self.stream and not stream.stop_flag.is_set():
                try:
                    with stream.lock:
                        segs = dict(stream.segments)
                    for k, data in segs.items():
                        if k not in written:
                            with open(os.path.join(d, "seg%d.ts" % k), "wb") as f:
                                f.write(data)
                            written.add(k)
                    for k in [k for k in written if k not in segs]:
                        try:
                            os.remove(os.path.join(d, "seg%d.ts" % k))
                        except OSError:
                            pass
                        written.discard(k)
                    text = stream.playlist()
                    tmp = os.path.join(d, "live.m3u8.tmp")
                    with open(tmp, "w") as f:
                        f.write(text)
                    os.replace(tmp, os.path.join(d, "live.m3u8"))
                except Exception as e:
                    self.log("pip: writing the files failed: %s" % e)
                time.sleep(SEGMENT_POLL)

        threading.Thread(target=writer, daemon=True).start()
        return os.path.join(d, "live.m3u8")

    def stop(self):
        if self.stream:
            self.stream.stop()
        self.stream = None
        self.played = None


SEGMENT_POLL = 0.25
