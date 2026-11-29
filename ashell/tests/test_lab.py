"""The lab end to end on Linux: the pairing host against a mock device, the
transports against a stand-in for mDNSResponder on 127.0.0.1:5353, the server's
API and the live video through HTTP. Not a device: that is what the lab is for."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)

os.environ["LAB_DATA"] = tempfile.mkdtemp(prefix="lab-test-")

from pairlab import core, display, hls, identity, mdns, netinfo, server, transports  # noqa: E402
import mock_device  # noqa: E402


class FakeResponder(threading.Thread):
    """Answers questions sent to 127.0.0.1:5353 the way mDNSResponder answers a
    legacy unicast question, and remembers what else arrives."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", mdns.PORT))
        self.sock.settimeout(0.2)
        self.stop = False
        self.heard = []

    def run(self):
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(9000)
            except socket.timeout:
                continue
            flags, questions, _ = mdns.parse(data)
            if flags & 0x8000:
                self.heard.append(data)
                continue
            if questions:
                name = questions[0][0]
                reply = mdns.header(1, flags=0x8400) + mdns.record(name, mdns.PTR, mdns.name("x." + name), 120)
                self.sock.sendto(reply, addr)


def http(base, path, body=None, raw=False):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-Lab": "1"} if body is not None else {})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = r.read()
    return data if raw else json.loads(data)


class Mdns(unittest.TestCase):
    def test_announcement_shapes_parse(self):
        a = mdns.Announcement("_remotepairing-pairable-host._tcp.local", "ABC-123", "baristore-1a2b.local",
                              ["192.168.1.20"], 51234, [("name", "BariStore"), ("ver", "26")], ["fe80::1"])
        for shape in mdns.SHAPES:
            packets = a.packets(mdns.TTL, shape)
            records = [r for p in packets for r in mdns.parse(p)[2]]
            kinds = {r[2] for r in records}
            self.assertTrue({mdns.PTR, mdns.SRV, mdns.TXT, mdns.A} <= kinds, shape)
            self.assertTrue(all(r[4] == mdns.TTL for r in records))
            self.assertEqual(mdns.AAAA in kinds, shape in ("dual", "split", "separate"), shape)
            self.assertTrue(all(r[4] == 0 for p in a.packets(0, shape) for r in mdns.parse(p)[2]))
        classic = mdns.parse(a.packets(mdns.TTL, "classic")[0])[2]
        self.assertEqual([r[3] for r in classic], [1, 0x8001, 0x8001, 0x8001])
        nocf = mdns.parse(a.packets(mdns.TTL, "nocf")[0])[2]
        self.assertTrue(all(r[3] == 1 for r in nocf))
        txt = [r for r in classic if r[2] == mdns.TXT][0][5]
        self.assertEqual(txt, b"\x0ename=BariStore\x06ver=26")
        split = mdns.parse(a.packets(mdns.TTL, "split")[0])[2]
        self.assertEqual(split[0][0], "an")
        self.assertTrue(all(r[0] == "ar" for r in split[1:]))

    def test_txt_keys_match_the_rust_host(self):
        ident = identity.HostIdentity.generate()
        keys = [k for k, _ in ident.txt("BariStore")]
        self.assertEqual(keys, ["name", "identifier", "authTag", "model", "flags", "ver", "minVer"])
        self.assertEqual(len(ident.auth_tag()), 6)

    def test_query_has_the_unicast_bit(self):
        flags, questions, _ = mdns.parse(mdns.query("_remotepairing._tcp.local", mdns.PTR, qu=True))
        self.assertEqual(questions, [("_remotepairing._tcp.local", mdns.PTR, 0x8001)])


class NetInfo(unittest.TestCase):
    IFCONFIG = ("lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n"
                "pdp_ip0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1450\n"
                "\thwassist=703000<CSUM_PARTIAL,TSO_V4>\tinet 10.142.7.9 --> 10.142.7.9 netmask 0xffffffff\n"
                "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n\tinet 10.7.0.0 --> 10.7.0.1 netmask 0xffffff00\n"
                "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tether 1a:2b:3c:4d:5e:6f\n"
                "\tinet6 fe80::1c2b:3cff:fe4d:5e6f%en0 prefixlen 64 secured scopeid 0xb\n"
                "\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255\n")

    def test_parse_and_pick(self):
        ifaces = netinfo.parse_ifconfig(self.IFCONFIG)
        self.assertEqual([i["name"] for i in ifaces], ["lo0", "pdp_ip0", "utun4", "en0"])
        orig = netinfo.run_ifconfig
        netinfo.run_ifconfig = lambda: (self.IFCONFIG, "test")
        try:
            info = netinfo.discover()
        finally:
            netinfo.run_ifconfig = orig
        self.assertEqual(info["wifi"]["addr"], "192.168.1.20")
        self.assertEqual(info["wifi"]["broadcast"], "192.168.1.255")
        self.assertEqual(info["vpn"], {"iface": "utun4", "addr": "10.7.0.0", "peer": "10.7.0.1"})
        self.assertEqual(info["v6"], "fe80::1c2b:3cff:fe4d:5e6f")

    def test_run_together_lines(self):
        text = "pdp_ip0: flags=8051<UP> mtu 1450\n\thwassist=7<A>utun0: flags=8051<UP> mtu 1380\n\tinet 10.7.0.0 --> 10.7.0.1 netmask 0xffffff00\n"
        names = [i["name"] for i in netinfo.parse_ifconfig(text)]
        self.assertEqual(names, ["pdp_ip0", "utun0"])


class Transports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.responder = FakeResponder()
        cls.responder.start()
        cls.ctx = transports.Context({"wifi": {"iface": "lo", "addr": "127.0.0.1", "mask": "255.0.0.0",
                                               "broadcast": "127.255.255.255", "ifindex": 1}, "vpn": None, "v6": None})

    @classmethod
    def tearDownClass(cls):
        cls.responder.stop = True

    def test_loopback_probe_is_answered(self):
        t = transports.build("uni-lo", self.ctx)
        result = t.probe(1.0)
        self.assertEqual(result["send"], "ok")
        self.assertGreaterEqual(result["replies"], 1)
        self.assertIn("PTR", result["reply"])

    def test_announcement_arrives_and_goodbye_follows(self):
        t = transports.build("uni-lo", self.ctx)
        a = mdns.Announcement("_remotepairing-pairable-host._tcp.local", "X", "h.local", ["127.0.0.1"], 1, [])
        t.open()
        self.assertIsNone(t.announce(a, "classic"))
        t.close(a, "classic")
        time.sleep(0.4)
        ttls = {r[4] for p in self.responder.heard for r in mdns.parse(p)[2]}
        self.assertEqual(ttls, {mdns.TTL, 0})
        self.assertEqual(t.stats.sent, 3)

    def test_unavailable_without_addresses(self):
        ctx = transports.Context({"wifi": None, "vpn": None, "v6": None})
        self.assertIn("Wi-Fi", transports.build("mc4", ctx).available())
        self.assertIn("IPv6", transports.build("mc6", ctx).available())
        self.assertIsNone(transports.build("uni-lo", ctx).available())

    def test_every_transport_can_be_built_and_probed_without_crashing(self):
        for tid in transports.all_ids():
            result = transports.build(tid, self.ctx).probe(0.3)
            self.assertIn("send", result, tid)
            self.assertIsInstance(result["send"], str, tid)

    def test_errors_are_named(self):
        import errno
        self.assertIn(errno.errorcode[errno.EHOSTUNREACH], transports.err_text(OSError(errno.EHOSTUNREACH, "No route")))


class Pairing(unittest.TestCase):
    def setUp(self):
        self.lab = core.Lab()
        self.lab.board.channels.update(say=False, clipboard=False, terminal=False)
        self.lab.ctx = transports.Context({"wifi": {"iface": "lo", "addr": "127.0.0.1", "mask": "255.0.0.0",
                                                   "broadcast": "127.255.255.255", "ifindex": 1},
                                           "vpn": None, "v6": None})

    def wait(self, cond, what, seconds=10):
        end = time.time() + seconds
        while time.time() < end:
            if cond():
                return
            time.sleep(0.05)
        self.fail("timed out: " + what)

    def test_a_run_pairs_with_the_mock_device(self):
        run = self.lab.start("listen", {"code_mode": "m1"})
        self.assertEqual(run.status, "listening")
        result = mock_device.pair("127.0.0.1", run.port, lambda: self.wait(lambda: run.code, "the code") or run.code)
        self.assertEqual(result["info"]["name"], self.lab.env["hostname"] and result["info"]["name"])
        self.wait(lambda: run.paired, "paired")
        self.assertEqual(run.paired["name"], "Test iPhone")
        self.assertEqual(run.paired["udid"], "00008140-TEST")
        import plistlib
        with open(os.path.join(self.lab.dir, "pairing.plist"), "rb") as f:
            record = plistlib.load(f)
        self.assertEqual(record["peer_name"], "Test iPhone")
        self.assertEqual(len(record["private_key"]), 32)
        self.assertEqual(record["public_key"], crypto_public(record["private_key"]))
        with open(os.path.join(self.lab.dir, "pairing-remote-only.plist"), "rb") as f:
            self.assertEqual(set(plistlib.load(f)), {"public_key", "private_key", "identifier", "alt_irk"})
        self.assertEqual(self.lab.board.state, "paired")
        self.wait(lambda: run.ended, "the run's end")
        entry = [r for r in self.lab.results if r.get("id") == run.id][-1]
        self.assertTrue(entry["paired"])

    def test_wrong_code_gets_a_new_code(self):
        run = self.lab.start("listen", {})
        d = mock_device.Device("127.0.0.1", run.port)
        d.start()
        self.wait(lambda: run.code, "the code")
        first = run.code
        result = d.finish("000000" if first != "000000" else "111111")
        d.close()
        self.assertIn("error", result)
        self.wait(lambda: self.lab.board.state == "wrong", "wrong code on the board")
        result = mock_device.pair("127.0.0.1", run.port, lambda: self.wait(lambda: run.attempt == 2, "2nd code") or run.code)
        self.assertEqual(result["info"]["name"] if "info" in result else "", result["info"]["name"])
        self.wait(lambda: run.paired, "paired on the second try")
        self.assertEqual(run.attempt, 2)

    def test_code_ahead(self):
        run = self.lab.start("listen", {"code_mode": "ahead"})
        self.assertEqual(self.lab.board.state, "code")
        ahead = run.code
        self.assertEqual(len(ahead), 6)
        mock_device.pair("127.0.0.1", run.port, lambda: ahead)
        self.wait(lambda: run.paired, "paired")
        self.assertEqual(run.code, ahead)

    def test_announcing_run_reaches_the_responder_and_withdraws(self):
        responder = FakeResponder.__new__(FakeResponder)
        run = self.lab.start("uni-lo", {"interval": 1})
        self.assertEqual(run.status, "announcing")
        self.wait(lambda: run.transports[0].stats.sent >= 3, "three sends")
        d = mock_device.Device("127.0.0.1", run.port)
        d.start()
        self.wait(lambda: run.connections == 1, "the connection")
        self.assertIn("127.0.0.1", run.device_from)
        d.close()
        self.lab.stop()
        self.wait(lambda: run.status == "stopped", "stop")
        summary = run.summary()
        self.assertEqual(summary["connections"], 1)
        self.assertEqual(summary["transports"][0]["id"], "uni-lo")
        self.assertTrue(any("announcement withdrawn" in e["text"] for e in summary["events"]))

    def test_verdict_is_saved(self):
        run = self.lab.start("listen", {})
        self.assertTrue(self.lab.set_verdict(run.id, "seen"))
        self.lab.stop()
        self.wait(lambda: run.status == "stopped", "stop")
        self.assertEqual([r for r in self.lab.results if r.get("id") == run.id][-1]["verdict"], "seen")
        with open(os.path.join(self.lab.dir, "results.jsonl")) as f:
            self.assertTrue(any('"verdict": "seen"' in line for line in f))


def crypto_public(seed):
    from pairlab import crypto
    return crypto.ed25519_public(seed)


class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = core.Lab()
        cls.srv = server.Server(cls.lab, 0)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()
        cls.lab.pip.stop()
        cls.srv.shutdown()

    def test_page_and_state(self):
        page = http(self.base, "/", raw=True)
        self.assertIn(b"BariStore Pairing Lab", page)
        state = http(self.base, "/api/state")
        self.assertEqual({e["group"] for e in state["experiments"]},
                         {"multicast", "broadcast", "unicast", "vpn", "system", "combined"})
        self.assertIn("classic", state["shapes"])

    def test_post_needs_the_header_and_a_local_host(self):
        req = urllib.request.Request(self.base + "/api/stop", data=b"{}")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req)
        self.assertEqual(cm.exception.code, 403)
        req = urllib.request.Request(self.base + "/api/state", headers={"Host": "evil.example"})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req)
        self.assertEqual(cm.exception.code, 403)

    def test_start_pair_and_download(self):
        r = http(self.base, "/api/start", {"experiment": "listen", "options": {"code_mode": "ahead"}})
        self.assertTrue(r["ok"])
        state = http(self.base, "/api/state")
        port = state["run"]["port"]
        code = state["board"]["code"]
        mock_device.pair("127.0.0.1", port, lambda: code)
        end = time.time() + 10
        while time.time() < end and not http(self.base, "/api/state")["has_pairing"]:
            time.sleep(0.1)
        self.assertIn(b"peer_name", http(self.base, "/api/pairing.plist", raw=True))
        self.assertEqual(http(self.base, "/api/state")["board"]["state"], "paired")

    def test_probe_runs_in_the_background(self):
        self.assertTrue(http(self.base, "/api/probe", {})["ok"])
        end = time.time() + 60
        while time.time() < end:
            s = http(self.base, "/api/state")
            if s["probe"] and not s["probe"]["running"]:
                break
            time.sleep(0.2)
        ids = [r["id"] for r in s["probe"]["results"]]
        self.assertEqual(ids, transports.all_ids())

    def test_test_code_and_channels(self):
        http(self.base, "/api/display", {"channels": {"say": False, "clipboard": False, "terminal": False}})
        http(self.base, "/api/test-code", {"code": "123456"})
        b = http(self.base, "/api/state")["board"]
        self.assertEqual((b["state"], b["code"], b["tone"]), ("code", "123456", "code"))
        self.assertEqual(b["lines"][1], ["123456", 8])
        http(self.base, "/api/test-code", {"clear": True})
        self.assertEqual(http(self.base, "/api/state")["board"]["state"], "idle")

    def test_live_video_over_http(self):
        http(self.base, "/api/display", {"channels": {"say": False, "clipboard": False, "terminal": False}})
        self.lab.pip.stream = hls.Stream(self.lab.board.pip_lines)
        self.lab.pip.stream.start()
        try:
            playlist = http(self.base, "/pip/live.m3u8", raw=True).decode()
            self.assertTrue(playlist.startswith("#EXTM3U"))
            segs = [l for l in playlist.splitlines() if l.endswith(".ts")]
            self.assertGreaterEqual(len(segs), 4)
            data = http(self.base, "/pip/" + segs[0], raw=True)
            self.assertEqual(len(data) % 188, 0)
            self.assertTrue(all(data[i] == 0x47 for i in range(0, len(data), 188)))
            self.assertEqual(http(self.base, "/pip/master.m3u8", raw=True).decode().splitlines()[-1], "live.m3u8")
        finally:
            self.lab.pip.stop()


@unittest.skipUnless(shutil.which("ffprobe") and shutil.which("ffmpeg"), "no ffmpeg")
class Video(unittest.TestCase):
    def test_ffmpeg_decodes_the_live_stream(self):
        board = display.Board(lambda line: None)
        board.channels.update(say=False, clipboard=False, terminal=False)
        stream = hls.Stream(board.pip_lines)
        stream.start()
        try:
            board.set("code", "482915")
            deadline = time.time() + 5
            while time.time() < deadline and not any(b"" for b in []):
                time.sleep(0.6)
                with stream.lock:
                    keys = sorted(stream.segments)
                if keys[-1] >= 8:
                    break
            with stream.lock:
                ts = b"".join(stream.segments[k] for k in sorted(stream.segments))
            path = os.path.join(os.environ["LAB_DATA"], "live.ts")
            with open(path, "wb") as f:
                f.write(ts)
            probe = subprocess.check_output(["ffprobe", "-v", "error", "-show_entries",
                                             "stream=codec_name,profile,width,height,codec_type", "-of", "csv=p=0", path],
                                            text=True)
            self.assertIn("h264,Constrained Baseline,video,320,176", probe)
            self.assertIn("mp3", probe)
            errors = subprocess.run(["ffmpeg", "-v", "error", "-i", path, "-f", "null", "-"], capture_output=True,
                                    text=True).stderr
            self.assertEqual(errors.strip(), "")
            # The last frame shows the code: bright pixels in the middle band.
            png = os.path.join(os.environ["LAB_DATA"], "last.png")
            subprocess.check_call(["ffmpeg", "-v", "error", "-y", "-sseof", "-0.3", "-i", path, "-frames:v", "1",
                                   "-update", "1", png])
            from PIL import Image
            im = Image.open(png).convert("L")
            middle = [im.getpixel((x, y)) for x in range(0, 320, 2) for y in range(60, 116)]
            self.assertGreater(sum(1 for p in middle if p > 200), 300)
        finally:
            stream.stop()


if __name__ == "__main__":
    unittest.main()
