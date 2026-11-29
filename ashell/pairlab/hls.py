"""A live video of the pairing code, for Picture in Picture.

a-Shell sends no notifications, and the code must be in front of the user
over Settings. a-Shell's `play` command opens an AVPlayerViewController, which
can go to Picture in Picture and keeps the app running in the background
(a-Shell's Info.plist has the audio background mode and AVAudioSession is set
to playback at launch). `play` takes a file; a local .m3u8 playlist file that
points at `http://127.0.0.1:<port>/live.m3u8` makes it play this live stream.

No encoder is needed: every frame is an H.264 IDR picture made of I_PCM
macroblocks (raw samples; Baseline profile, CAVLC), wrapped in MPEG-TS, with
a silent MPEG-1 layer 3 audio track so iOS treats it as media playing in the
background. The picture is a few lines of text in a 5x7 bitmap font. Only the
frames' content changes with the state, and each state's frame is made once.
"""

import math
import threading
import time

W, H = 320, 176
MBW, MBH = W // 16, H // 16
SEGMENT = 0.5            # seconds per segment
FPS = 4
WINDOW = 8               # segments in the playlist
START_PTS = 90000 * 10

FONT = {
    "0": " ### |#   #|#  ##|# # #|##  #|#   #| ### ", "1": "  #  | ##  |  #  |  #  |  #  |  #  | ### ",
    "2": " ### |#   #|    #|   # |  #  | #   |#####", "3": " ### |#   #|    #|  ## |    #|#   #| ### ",
    "4": "   # |  ## | # # |#  # |#####|   # |   # ", "5": "#####|#    |#### |    #|    #|#   #| ### ",
    "6": "  ## | #   |#    |#### |#   #|#   #| ### ", "7": "#####|    #|   # |  #  | #   | #   | #   ",
    "8": " ### |#   #|#   #| ### |#   #|#   #| ### ", "9": " ### |#   #|#   #| ####|    #|   # | ##  ",
    "A": " ### |#   #|#   #|#####|#   #|#   #|#   #", "B": "#### |#   #|#   #|#### |#   #|#   #|#### ",
    "C": " ### |#   #|#    |#    |#    |#   #| ### ", "D": "#### |#   #|#   #|#   #|#   #|#   #|#### ",
    "E": "#####|#    |#    |#### |#    |#    |#####", "F": "#####|#    |#    |#### |#    |#    |#    ",
    "G": " ### |#   #|#    |# ###|#   #|#   #| ####", "H": "#   #|#   #|#   #|#####|#   #|#   #|#   #",
    "I": " ### |  #  |  #  |  #  |  #  |  #  | ### ", "J": "  ###|   # |   # |   # |   # |#  # | ##  ",
    "K": "#   #|#  # |# #  |##   |# #  |#  # |#   #", "L": "#    |#    |#    |#    |#    |#    |#####",
    "M": "#   #|## ##|# # #|# # #|#   #|#   #|#   #", "N": "#   #|##  #|# # #|#  ##|#   #|#   #|#   #",
    "O": " ### |#   #|#   #|#   #|#   #|#   #| ### ", "P": "#### |#   #|#   #|#### |#    |#    |#    ",
    "Q": " ### |#   #|#   #|#   #|# # #|#  # | ## #", "R": "#### |#   #|#   #|#### |# #  |#  # |#   #",
    "S": " ####|#    |#    | ### |    #|    #|#### ", "T": "#####|  #  |  #  |  #  |  #  |  #  |  #  ",
    "U": "#   #|#   #|#   #|#   #|#   #|#   #| ### ", "V": "#   #|#   #|#   #|#   #|#   #| # # |  #  ",
    "W": "#   #|#   #|#   #|# # #|# # #|## ##|#   #", "X": "#   #|#   #| # # |  #  | # # |#   #|#   #",
    "Y": "#   #|#   #| # # |  #  |  #  |  #  |  #  ", "Z": "#####|    #|   # |  #  | #   |#    |#####",
    ".": "     |     |     |     |     | ##  | ##  ", ":": "     | ##  | ##  |     | ##  | ##  |     ",
    "-": "     |     |     |#####|     |     |     ", "!": "  #  |  #  |  #  |  #  |  #  |     |  #  ",
    "?": " ### |#   #|    #|   # |  #  |     |  #  ", " ": "     |     |     |     |     |     |     ",
    ",": "     |     |     |     | ##  |  #  | #   ", "'": " ##  |  #  | #   |     |     |     |     ",
    "/": "    #|    #|   # |  #  | #   |#    |#    ", "(": "   # |  #  | #   | #   | #   |  #  |   # ",
    ")": " #   |  #  |   # |   # |   # |  #  | #   ", "+": "     |  #  |  #  |#####|  #  |  #  |     ",
}
_GLYPHS = {c: [row for row in rows.split("|")] for c, rows in FONT.items()}

# (Y, U, V) of the background and the text per state.
TONES = {
    "idle": ((28, 128, 128), (235, 128, 128)),
    "code": ((40, 150, 112), (235, 128, 128)),
    "ok": ((52, 100, 100), (235, 128, 128)),
    "bad": ((44, 112, 170), (235, 128, 128)),
}


def text_width(text, scale):
    return len(text) * 6 * scale - scale


def render(lines, tone="idle"):
    """YUV 4:2:0 planes (Y, U, V as bytes) of lines [(text, scale)], centred."""
    (by, bu, bv), (ty, tu, tv) = TONES.get(tone, TONES["idle"])
    luma = [bytearray([by]) * W for _ in range(H)]
    mask = [bytearray(W) for _ in range(H)]
    total = sum(7 * s + 2 * s for _, s in lines) - 2 * lines[-1][1] if lines else 0
    y = max(0, (H - total) // 2)
    for text, scale in lines:
        text = text.upper()
        while text_width(text, scale) > W - 8 and len(text) > 1:
            text = text[:-1]
        x0 = (W - text_width(text, scale)) // 2 // 2 * 2
        for ci, ch in enumerate(text):
            glyph = _GLYPHS.get(ch, _GLYPHS["?"])
            for ry, row in enumerate(glyph):
                for rx, bit in enumerate(row):
                    if bit != "#":
                        continue
                    px = x0 + ci * 6 * scale + rx * scale
                    for dy in range(scale):
                        yy = y + ry * scale + dy
                        if 0 <= yy < H:
                            luma[yy][px:px + scale] = bytes([ty]) * scale
                            mask[yy][px:px + scale] = b"\x01" * scale
        y += 9 * scale
    u, v = bytearray(), bytearray()
    for yy in range(0, H, 2):
        for xx in range(0, W, 2):
            on = mask[yy][xx] or mask[yy][xx + 1] or mask[yy + 1][xx] or mask[yy + 1][xx + 1]
            u.append(tu if on else bu)
            v.append(tv if on else bv)
    return b"".join(bytes(r) for r in luma), bytes(u), bytes(v)


# --- H.264 ----------------------------------------------------------------------


class _Bits:
    def __init__(self):
        self.value = 0
        self.count = 0

    def u(self, n, v):
        self.value = (self.value << n) | (v & ((1 << n) - 1))
        self.count += n

    def ue(self, v):
        v += 1
        n = v.bit_length()
        self.u(n - 1, 0)
        self.u(n, v)

    def se(self, v):
        self.ue(2 * v - 1 if v > 0 else -2 * v)

    def trailing(self):
        self.u(1, 1)
        if self.count % 8:
            self.u(8 - self.count % 8, 0)

    def bytes(self):
        return self.value.to_bytes(self.count // 8, "big")


def _escape(rbsp):
    out = bytearray()
    zeros = 0
    for b in rbsp:
        if zeros >= 2 and b <= 3:
            out.append(3)
            zeros = 0
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


def _nal(header, rbsp):
    return b"\x00\x00\x00\x01" + bytes((header,)) + _escape(rbsp)


def sps():
    b = _Bits()
    b.u(8, 66)          # Baseline
    b.u(8, 0xC0)        # constraint_set0/1
    b.u(8, 30)          # level 3.0
    b.ue(0)             # sps id
    b.ue(0)             # log2_max_frame_num_minus4
    b.ue(2)             # pic_order_cnt_type 2: output order is decode order
    b.ue(1)             # max_num_ref_frames
    b.u(1, 0)           # gaps_in_frame_num_allowed
    b.ue(MBW - 1)
    b.ue(MBH - 1)
    b.u(1, 1)           # frame_mbs_only
    b.u(1, 1)           # direct_8x8_inference
    b.u(1, 0)           # no cropping
    b.u(1, 0)           # no VUI
    b.trailing()
    return _nal(0x67, b.bytes())


def pps():
    b = _Bits()
    b.ue(0); b.ue(0)    # pps id, sps id
    b.u(1, 0)           # CAVLC
    b.u(1, 0)           # no bottom field pic order
    b.ue(0)             # one slice group
    b.ue(0); b.ue(0)    # reference counts
    b.u(1, 0)           # weighted_pred
    b.u(2, 0)           # weighted_bipred
    b.se(0); b.se(0); b.se(0)
    b.u(1, 1)           # deblocking_filter_control_present
    b.u(1, 0)           # constrained_intra_pred
    b.u(1, 0)           # redundant_pic_cnt_present
    b.trailing()
    return _nal(0x68, b.bytes())


_SPS, _PPS = sps(), pps()
_AUD = _nal(0x09, bytes((0xF0,)))


def idr(planes, idr_id):
    """One access unit: AUD, SPS, PPS and an IDR slice of I_PCM macroblocks."""
    y, u, v = planes
    b = _Bits()
    b.ue(0)             # first_mb_in_slice
    b.ue(7)             # I slice
    b.ue(0)             # pps id
    b.u(4, 0)           # frame_num
    b.ue(idr_id & 0xFFFF)
    b.u(1, 0)           # no_output_of_prior_pics
    b.u(1, 0)           # long_term_reference
    b.se(0)             # slice_qp_delta
    b.ue(1)             # disable_deblocking_filter_idc
    out = bytearray()
    first = True
    for my in range(MBH):
        for mx in range(MBW):
            if first:
                b.ue(25)        # mb_type I_PCM
                if b.count % 8:
                    b.u(8 - b.count % 8, 0)
                out += b.bytes()
                first = False
            else:
                out += b"\x0d\x00"      # ue(25) and its alignment: 0000 11010 0000000
            for r in range(16):
                o = (my * 16 + r) * W + mx * 16
                out += y[o:o + 16]
            for plane in (u, v):
                for r in range(8):
                    o = (my * 8 + r) * (W // 2) + mx * 8
                    out += plane[o:o + 8]
    out.append(0x80)
    return _AUD + _SPS + _PPS + _nal(0x65, bytes(out))


# --- MPEG-TS ----------------------------------------------------------------------

VIDEO_PID, AUDIO_PID, PMT_PID = 0x100, 0x101, 0x1000

# One silent AAC-LC frame (44.1 kHz, stereo) as ADTS: the body is what
# ffmpeg's encoder makes of silence (every frame after the first is these six
# bytes).
AAC_FRAME = bytes.fromhex("fff1508001bffc") + bytes.fromhex("211004608c1c")
AUDIO_FRAME_PTS = 1024 * 90000 / 44100


def _crc32(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if crc & 0x80000000 else (crc << 1) & 0xFFFFFFFF
    return crc


def _section(table_id, body):
    sec = bytes((table_id,)) + (0xB000 | (len(body) + 4)).to_bytes(2, "big") + body
    return b"\x00" + sec + _crc32(sec).to_bytes(4, "big")


PAT = _section(0x00, (1).to_bytes(2, "big") + b"\xc1\x00\x00" + (1).to_bytes(2, "big")
               + (0xE000 | PMT_PID).to_bytes(2, "big"))
PMT = _section(0x02, (1).to_bytes(2, "big") + b"\xc1\x00\x00" + (0xE000 | VIDEO_PID).to_bytes(2, "big")
               + b"\xf0\x00" + b"\x1b" + (0xE000 | VIDEO_PID).to_bytes(2, "big") + b"\xf0\x00"
               + b"\x0f" + (0xE000 | AUDIO_PID).to_bytes(2, "big") + b"\xf0\x00")


def _pts(ts, marker):
    return bytes((marker << 4 | ((ts >> 30) & 7) << 1 | 1, (ts >> 22) & 0xFF, ((ts >> 15) & 0x7F) << 1 | 1,
                  (ts >> 7) & 0xFF, (ts & 0x7F) << 1 | 1))


def _pes(stream_id, pts, payload, bounded):
    head = bytes((0x80, 0x80, 5)) + _pts(pts, 2)
    length = len(head) + len(payload) if bounded else 0
    return b"\x00\x00\x01" + bytes((stream_id,)) + length.to_bytes(2, "big") + head + payload


class Mux:
    def __init__(self):
        self.cc = {}

    def _packets(self, pid, data, pcr=None):
        """`data` cut into 188-byte TS packets of one PID; the first carries
        payload_unit_start and, if given, a PCR (90 kHz units)."""
        out = bytearray()
        i, n, first = 0, len(data), True
        while True:
            with_pcr = first and pcr is not None
            take = min(n - i, 176 if with_pcr else 184)
            cc = self.cc.get(pid, 0)
            self.cc[pid] = (cc + 1) & 15
            need_af = with_pcr or take < 184
            head = bytes((0x47, (0x40 if first else 0) | (pid >> 8), pid & 0xFF, (0x30 if need_af else 0x10) | cc))
            if need_af:
                length = 183 - take
                if length == 0:
                    af = b"\x00"
                else:
                    body = bytearray((0x10 if with_pcr else 0x00,))
                    if with_pcr:
                        body += (((pcr & ((1 << 33) - 1)) << 15) | 0x7E00).to_bytes(6, "big")
                    body += b"\xff" * (length - len(body))
                    af = bytes((length,)) + bytes(body)
                out += head + af + data[i:i + take]
            else:
                out += head + data[i:i + take]
            i += take
            first = False
            if i >= n:
                break
        return bytes(out)

    def segment(self, frames, audio):
        """frames: [(pts, access unit)], audio: [(pts, AAC frame)] -> TS bytes."""
        out = bytearray()
        out += self._packets(0, PAT)
        out += self._packets(PMT_PID, PMT)
        events = [(pts, 0, au) for pts, au in frames] + [(pts, 1, fr) for pts, fr in audio]
        for pts, kind, data in sorted(events, key=lambda e: (e[0], e[1])):
            if kind == 0:
                out += self._packets(VIDEO_PID, _pes(0xE0, pts, data, False), pcr=max(0, pts - 9000))
            else:
                out += self._packets(AUDIO_PID, _pes(0xC0, pts, data, True))
        return bytes(out)


# --- the live stream --------------------------------------------------------------


class Stream:
    """Segments made in real time from whatever `lines()` says now."""

    def __init__(self, lines, audio=True):
        self.lines = lines          # () -> ([(text, scale)], tone)
        self.audio = audio
        self.mux = Mux()
        self.segments = {}          # sequence -> bytes
        self.next = 0
        self.lock = threading.Lock()
        self.stop_flag = threading.Event()
        self.thread = None
        self.frame_cache = (None, None)
        self.idr_id = 0
        self.started = None
        self.served = 0
        self.last_request = 0.0

    def _frame(self):
        key = repr(self.lines())
        if self.frame_cache[0] != key:
            lines, tone = self.lines()
            self.frame_cache = (key, render(lines, tone))
        return self.frame_cache[1]

    def _make(self, k):
        t0 = START_PTS + int(k * SEGMENT * 90000)
        planes = self._frame()
        frames = []
        for f in range(int(SEGMENT * FPS)):
            self.idr_id += 1
            frames.append((t0 + int(f * 90000 / FPS), idr(planes, self.idr_id)))
        audio = []
        if self.audio:
            n = math.ceil(t0 / AUDIO_FRAME_PTS)
            while n * AUDIO_FRAME_PTS < t0 + SEGMENT * 90000:
                audio.append((int(n * AUDIO_FRAME_PTS), AAC_FRAME))
                n += 1
        data = self.mux.segment(frames, audio)
        with self.lock:
            self.segments[k] = data
            for old in [s for s in self.segments if s < k - WINDOW - 2]:
                del self.segments[old]

    def start(self):
        if self.thread:
            return
        # A few segments ready at once, so a player can start at once.
        for k in range(0, 4):
            self._make(k)
        self.next = 4
        self.started = time.time() - 4 * SEGMENT
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stop_flag.is_set():
            due = self.started + self.next * SEGMENT
            wait = due - time.time()
            if wait > 0 and self.stop_flag.wait(wait):
                break
            try:
                self._make(self.next)
            except Exception:
                pass
            self.next += 1

    def stop(self):
        self.stop_flag.set()

    def playlist(self):
        self.last_request = time.time()
        with self.lock:
            last = max(self.segments)
            first = max(min(self.segments), last - WINDOW + 1)
        lines = ["#EXTM3U", "#EXT-X-VERSION:3", "#EXT-X-TARGETDURATION:1", "#EXT-X-MEDIA-SEQUENCE:%d" % first]
        for k in range(first, last + 1):
            lines.append("#EXTINF:%.3f," % SEGMENT)
            lines.append("seg%d.ts" % k)
        return "\n".join(lines) + "\n"

    def segment(self, k):
        with self.lock:
            data = self.segments.get(k)
        if data is not None:
            self.served += 1
        return data
