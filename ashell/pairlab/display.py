"""Where the pairing code goes. a-Shell cannot post a notification, and the
code must reach the user while Settings is in front, so there are several
channels, each switchable on the page:

* pip        a live video (hls.py) played by a-Shell's `play`, taken into
             Picture in Picture; it also keeps a-Shell running in the
             background. Its picture follows the board at once.
* clipboard  the code on the pasteboard (`pbcopy`), to paste into Settings.
* say        the digits spoken (`say`).
* terminal   big digits in a-Shell's window.
* page       the page's own overlay and web Picture in Picture (ui.html).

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
        self.channels = {"pip": True, "clipboard": True, "say": True, "terminal": True}
        self.say_lock = threading.Lock()

    def snapshot(self):
        with self.lock:
            return {"state": self.state, "code": self.code, "text": self.text, "stamp": self.stamp,
                    "channels": dict(self.channels), "lines": self._lines()[0], "tone": self._lines()[1]}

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
        if channels.get("clipboard"):
            self._clipboard(code)
        if channels.get("say"):
            self._say(spaced)

    def _terminal(self, code):
        try:
            print("\a\n  PAIRING CODE:  %s %s\n" % (code[:3], code[3:]), flush=True)
        except Exception:
            pass

    def _clipboard(self, code):
        try:
            with os.popen("pbcopy", "w") as p:
                p.write(code)
            self.log("clipboard: the code is on the pasteboard")
        except Exception:
            try:
                os.system("echo %s | pbcopy" % code)
                self.log("clipboard: the code is on the pasteboard (echo | pbcopy)")
            except Exception as e:
                self.log("clipboard: pbcopy failed: %s" % e)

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

    def running(self):
        return self.stream is not None

    def start(self, port, mode="http", audio=True):
        """Starts the stream and tells a-Shell to play it. mode `http`: a local
        playlist file that points at the page's server; `file`: playlist and
        segments written as files, which `play` opens directly."""
        self.stop()
        self.port, self.mode = port, mode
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
