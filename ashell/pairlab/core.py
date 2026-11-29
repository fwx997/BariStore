"""The lab itself: the network as this device sees it, the runs (an
announcement plus a pairing listener), probes, the board, the results."""

import json
import os
import platform
import random
import select
import socket
import sys
import threading
import time

from . import VERSION, controller, crypto, diag, display, experiments, identity, mdns, netinfo, pairing, transports

DISPLAY_NAME_DEFAULT = "BariStore"
DEFAULTS = {"shape": "classic", "addr": "auto", "custom_addr": "", "interval": 5, "name": DISPLAY_NAME_DEFAULT,
            "code_mode": "m1", "port": 0, "ip": "", "ttl": mdns.TTL}


def data_dir():
    """Next to the lab's own files: where it was installed is writable (in
    a-Shell `~` is the read-only app container)."""
    if os.environ.get("LAB_DATA"):
        return os.environ["LAB_DATA"]
    here = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
    for d in (here, os.path.join(os.path.expanduser("~"), "Documents", "BariStore", "data")):
        try:
            os.makedirs(d, exist_ok=True)
            return d
        except OSError:
            continue
    return here


class Log:
    def __init__(self, path):
        self.path = path
        self.lines = []
        self.lock = threading.Lock()

    def __call__(self, text):
        line = "%s %s" % (time.strftime("%H:%M:%S"), text)
        with self.lock:
            self.lines.append(line)
            del self.lines[:-300]
            try:
                with open(self.path, "a") as f:
                    f.write(line + "\n")
            except OSError:
                pass

    def tail(self, n=120):
        with self.lock:
            return list(self.lines[-n:])


def env_info():
    info = {"python": sys.version.split()[0], "platform": platform.platform(), "machine": platform.machine(),
            "crypto": crypto.BACKEND, "home": os.path.expanduser("~"), "cwd": os.getcwd(),
            "a_shell": bool(os.environ.get("APPDIR")), "hostname": netinfo.hostname(), "lab": VERSION}
    try:
        info["ios"] = str(platform.ios_ver().release) if hasattr(platform, "ios_ver") and platform.ios_ver().release \
            else ""
    except Exception:
        info["ios"] = ""
    try:
        import ctypes  # noqa: F401
        info["ctypes"] = True
    except ImportError:
        info["ctypes"] = False
    return info


def new_code():
    return "%06d" % random.SystemRandom().randrange(1000000)


class Run:
    """One experiment started: a listener for the device, transports that
    announce, and the pairing conversations that follow."""

    def __init__(self, lab, exp, options):
        self.lab, self.exp, self.options = lab, exp, options
        self.id = time.strftime("%Y%m%d-%H%M%S")
        self.started = time.time()
        self.status = "starting"
        self.events = []
        self.transports = []
        self.listener = None
        self.port = 0
        self.stop_flag = threading.Event()
        self.thread = None
        self.connections = 0
        self.device_from = []
        self.paired = None
        self.code = ""
        self.attempt = 0
        self.verdict = None
        self.note = ""
        self.announcement = None
        self.rounds = 0
        self.ended = None
        self.cache = None
        self._cache_busy = False
        self._cache_due = 0.0
        self.pin = None
        self.pin_event = threading.Event()

    # -- events ---------------------------------------------------------------

    def event(self, kind, text):
        self.events.append({"t": round(time.time() - self.started, 1), "kind": kind, "text": text})
        del self.events[:-300]
        self.lab.log("[%s] %s" % (self.exp["id"], text))

    # -- set up ---------------------------------------------------------------

    def _addresses(self):
        ctx, o = self.lab.ctx, self.options
        vpn = ctx.vpn_peer
        mode = o["addr"]
        if mode == "custom":
            return [a.strip() for a in o["custom_addr"].replace(",", " ").split() if a.strip()]
        if mode == "vpn":
            return [vpn]
        if mode == "both":
            return ([ctx.ip] if ctx.ip else []) + [vpn]
        if mode == "wifi":
            return [ctx.ip] if ctx.ip else []
        return [ctx.ip] if ctx.ip else [vpn]

    def start(self):
        lab, o = self.lab, self.options
        self.identity = identity.HostIdentity.load_or_create(os.path.join(lab.dir, "host.plist"))
        if self.exp.get("mode") == "dial":
            self.status = "dialling"
            lab.board.set("waiting", text="dial")
            self.thread = threading.Thread(target=self._dial, daemon=True)
            self.thread.start()
            return
        self.listener = self._listen(int(o["port"] or 0))
        self.port = self.listener.getsockname()[1]
        for tid in self.exp["transports"]:
            t = transports.build(tid, lab.ctx)
            why = t.available()
            if why:
                self.event("warn", "%s skipped: %s" % (t.title, why))
                continue
            try:
                t.open()
            except OSError as e:
                self.event("err", "%s: cannot open: %s" % (t.title, transports.err_text(e)))
                t.stats.fail("open failed: " + transports.err_text(e))
            self.transports.append(t)
        if self.exp["transports"] and not any(t.opened or t.id == "dnssd" for t in self.transports):
            self.event("err", "nothing could be opened: the announcement cannot go out")
        addrs = self._addresses()
        v6 = [lab.ctx.v6] if lab.ctx.v6 and o["shape"] == "dual" else []
        label = "baristore-" + self.identity.identifier.lower().replace("-", "")[:8]
        self.announcement = mdns.Announcement(
            identity.SERVICE_TYPE + ".local", self.identity.identifier,
            label + ".local", addrs, self.port, self.identity.txt(o["name"]), v6)
        self.event("info", "listening on port %d; A record %s; shape %s" % (self.port, ", ".join(addrs) or "none",
                                                                           o["shape"]))
        if o["code_mode"] == "ahead":
            self._issue_code(ahead=True)
        else:
            lab.board.set("waiting", text=self.exp["id"])
        self.status = "announcing" if self.transports else "listening"
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _listen(self, port):
        """A TCP listener on every address (IPv6 dual-stack when this device
        has IPv6, else IPv4), on `port` or a random port in 49200-61199."""
        ports = [port] if port else [random.randint(49200, 61199) for _ in range(30)]
        last = None
        for p in ports:
            if p == 62078:
                continue
            for family in (socket.AF_INET6, socket.AF_INET):
                s = None
                try:
                    s = socket.socket(family, socket.SOCK_STREAM)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    if family == socket.AF_INET6:
                        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                        s.bind(("::", p))
                    else:
                        s.bind(("0.0.0.0", p))
                    s.listen(4)
                    s.setblocking(False)
                    return s
                except OSError as e:
                    last = e
                    if s is not None:
                        s.close()
        raise OSError("cannot listen: %s" % transports.err_text(last))

    # -- the loop ---------------------------------------------------------------

    def _announce(self):
        o = self.options
        self.rounds += 1
        summary = []
        for t in self.transports:
            if not t.opened and t.id != "dnssd":
                continue
            err = t.announce(self.announcement, o["shape"], int(o["ttl"]))
            summary.append("%s %s" % (t.id, err or "ok"))
        if summary and (self.rounds <= 3 or self.rounds % 6 == 0):
            self.event("send", "round %d: %s" % (self.rounds, "; ".join(summary)))

    def _loop(self):
        interval = max(1.0, float(self.options["interval"]))
        due = 0.0
        quick = 0
        try:
            while not self.stop_flag.is_set():
                now = time.time()
                if self.transports and now >= due:
                    self._announce()
                    quick += 1
                    due = now + (0.4 if quick < 3 else interval)
                if (self.transports and quick >= 3 and not self._cache_busy and now >= self._cache_due
                        and self.announcement.addresses):
                    self._cache_busy = True
                    self._cache_due = now + 8
                    threading.Thread(target=self._check_cache, daemon=True).start()
                for t in self.transports:
                    try:
                        heard = t.poll(self.announcement, self.options["shape"], 0.0)
                    except Exception as e:
                        heard = []
                        t.stats.fail("poll: %s" % e)
                    for data, addr in heard or []:
                        if data in [p for p in self.announcement.packets(int(self.options["ttl"]),
                                                                          self.options["shape"])]:
                            continue
                        self.event("rx", "%s heard %s from %s" % (t.id, mdns.describe(data), addr[0]))
                try:
                    ready = select.select([self.listener], [], [], 0.2)[0]
                except (OSError, ValueError):
                    break
                if ready:
                    try:
                        conn, addr = self.listener.accept()
                    except OSError:
                        continue
                    self.connections += 1
                    self.device_from.append(addr[0])
                    self.status = "connected"
                    self.event("ok", "the device connected from %s (connection %d)" % (addr[0], self.connections))
                    self.lab.board.set("connected")
                    threading.Thread(target=self._session, args=(conn, addr, self.connections), daemon=True).start()
        finally:
            self._close()

    def _dial(self):
        """The other way round: connect to the device's pairing service and
        pair as the controller. The code it asks for comes through the page."""
        lab, o = self.lab, self.options
        ctx = lab.ctx
        port = int(o["port"] or 49152)
        hosts = [ctx.vpn_peer, "10.7.0.1", ctx.ip, "127.0.0.1"]
        hosts = [h for h in dict.fromkeys(hosts) if h]
        c = controller.Controller(self.identity, o["name"], lambda t: self.event("pair", t))
        try:
            c.connect(hosts, port)
            salt, big_b = c.start()
            self.status = "needs_pin"
            lab.board.set("pin")
            self.event("code", "the device asks for a code: type the one it shows below")
            if not self.pin_event.wait(300):
                raise controller.DialError("no code typed within 5 minutes")
            if self.stop_flag.is_set():
                raise controller.DialError("stopped")
            self.status = "dialling"
            peer = c.finish(self.pin, salt, big_b)
            self._paired(peer)
        except controller.DialError as e:
            self.event("err", str(e))
            lab.board.set("failed", text="dial")
        except (OSError, ValueError) as e:
            self.event("err", "dial: %s" % e)
            lab.board.set("failed", text="dial")
        finally:
            c.close()
            if not self.paired:
                self.status = "stopped"
            self.ended = time.time()
            lab.finish(self)

    def _check_cache(self):
        """Resolves our made-up host name: an answer means mDNSResponder took
        the announcement into its cache (mdns.resolve)."""
        host = self.announcement.host
        ok, detail = mdns.resolve(host, 2.5)
        text = ("resolved to %s" % ", ".join(detail)) if ok else "not resolved: %s" % detail
        if self.cache is None or self.cache["ok"] != ok:
            self.event("ok" if ok else "warn", "mDNSResponder cache: %s %s" % (host, text))
        self.cache = {"ok": ok, "detail": text, "at": time.time()}
        self._cache_busy = False

    def _issue_code(self, ahead=False):
        self.code = new_code()
        self.attempt += 1
        self.lab.board.set("code", self.code)
        self.event("code", "pairing code %s %s (try %d)" % (self.code[:3], self.code[3:], self.attempt))
        return self.code

    def _session(self, conn, addr, number):
        conn.setblocking(True)
        conn.settimeout(300)
        host = pairing.PairableHost(conn, self.identity, self.options["name"],
                                    lambda line: self.event("pair", line))

        def issue():
            if self.options["code_mode"] == "ahead" and self.code:
                self.event("code", "the code shown ahead stands: %s %s" % (self.code[:3], self.code[3:]))
                return self.code
            return self._issue_code()

        try:
            peer = host.accept(issue)
        except pairing.WrongCode:
            self.event("err", "wrong code typed on the device")
            if self.options["code_mode"] == "ahead":
                self._issue_code(ahead=True)
                self.lab.board.set("wrong")
                time.sleep(2)
                self.lab.board.set("code", self.code)
            else:
                self.lab.board.set("wrong")
        except (pairing.PairError, OSError, ValueError) as e:
            self.event("err", "connection %d ended: %s" % (number, e))
        else:
            self._paired(peer)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _paired(self, peer):
        lab = self.lab
        os.makedirs(lab.dir, exist_ok=True)
        full = identity.record_xml(self.identity, peer)
        identity.write_private(os.path.join(lab.dir, "pairing.plist"), full)
        identity.write_private(os.path.join(lab.dir, "pairing-remote-only.plist"),
                               identity.remote_only_xml(self.identity))
        self.paired = {"name": peer.name, "model": peer.model, "udid": peer.udid, "at": time.time()}
        self.status = "paired"
        self.event("ok", "PAIRED with %s (%s); pairing.plist written to %s" % (peer.name, peer.model, lab.dir))
        lab.board.set("paired", text=peer.name)
        self.stop_flag.set()

    def _close(self):
        for t in self.transports:
            try:
                t.close(self.announcement, self.options["shape"])
            except Exception:
                pass
        if self.listener:
            try:
                self.listener.close()
            except OSError:
                pass
        if self.transports:
            self.event("info", "announcement withdrawn")
        if self.status not in ("paired",):
            self.status = "stopped"
        self.ended = time.time()
        self.lab.finish(self)

    def stop(self):
        self.stop_flag.set()
        self.pin_event.set()
        if self.thread:
            self.thread.join(5)

    # -- reporting --------------------------------------------------------------

    def summary(self):
        return {"id": self.id, "experiment": self.exp["id"], "title": self.exp["title"], "options": self.options,
                "status": self.status, "port": self.port, "started": self.started, "ended": self.ended,
                "addresses": self.announcement.addresses if self.announcement else [],
                "connections": self.connections, "device_from": sorted(set(self.device_from)),
                "paired": self.paired, "code": self.code, "verdict": self.verdict, "note": self.note,
                "cache": self.cache, "needs_pin": self.status == "needs_pin",
                "transports": [{"id": t.id, "title": t.title, "target": t.target(), "opened": t.opened,
                                **t.stats.as_dict()} for t in self.transports],
                "events": self.events[-60:]}


class Lab:
    def __init__(self):
        self.dir = data_dir()
        os.makedirs(self.dir, exist_ok=True)
        self.log = Log(os.path.join(self.dir, "lab.log"))
        self.board = display.Board(self.log)
        self.pip = display.Pip(self.board, self.dir, self.log)
        self.env = env_info()
        self.lock = threading.RLock()
        self.run = None
        self.probing = False
        self.probes = None
        self.server_port = 0
        self.results = self._load_results()
        self.info = {}
        self.ctx = None
        self.scan()

    # -- network ----------------------------------------------------------------

    def scan(self, ip=""):
        self.info = netinfo.discover()
        self.ctx = transports.Context(self.info, ip or None)
        w, v = self.info.get("wifi"), self.info.get("vpn")
        self.log("network: Wi-Fi %s, LocalDevVPN %s, IPv6 %s (ifconfig via %s)" % (
            (w or {}).get("addr", "none"), (v or {}).get("addr", "off"), self.info.get("v6") or "none",
            self.info.get("how")))

    def net_summary(self):
        i = self.info
        return {"wifi": i.get("wifi"), "vpn": i.get("vpn"), "v6": i.get("v6"), "route": i.get("route"),
                "how": i.get("how"), "interfaces": [{"name": x["name"], "inet": [
                    e["addr"] + (" -> " + e["peer"] if e["peer"] else "") for e in x["inet"]],
                    "inet6": x["inet6"][:3]} for x in i.get("interfaces", []) if x["inet"] or x["inet6"]]}

    # -- experiments ------------------------------------------------------------

    def _probe_by_id(self):
        out = {}
        for r in (self.probes or {}).get("results", []):
            out[r["id"]] = r
        return out

    def catalogue(self):
        probed = self._probe_by_id()
        out = []
        for e in experiments.catalogue(self.ctx):
            reasons = []
            usable = 0
            for tid in e["transports"]:
                why = transports.build(tid, self.ctx).available()
                if why:
                    reasons.append("%s: %s" % (tid, why))
                else:
                    usable += 1
            item = dict(e)
            item["usable"] = usable if e["transports"] else 1
            item["unavailable"] = "; ".join(reasons) if e["transports"] and not usable else ""
            item["partial"] = "; ".join(reasons) if e["transports"] and usable else ""
            p = probed.get(e["id"]) if len(e["transports"]) == 1 else None
            item["probe"] = p
            item["through"] = bool(p and (p.get("replies") or p.get("cache_ok")))
            out.append(item)
        return out

    def start(self, experiment_id, options):
        with self.lock:
            if self.run and self.run.status in ("starting", "announcing", "listening", "connected", "dialling",
                                                "needs_pin"):
                self.run.stop()
            o = dict(DEFAULTS)
            o.update({k: v for k, v in (options or {}).items() if k in DEFAULTS})
            if o["shape"] not in mdns.SHAPES:
                o["shape"] = "classic"
            self.ctx = transports.Context(self.info, o["ip"] or None)
            run = Run(self, experiments.get(self.ctx, experiment_id), o)
            self.run = run
            try:
                run.start()
            except OSError as e:
                run.event("err", str(e))
                run.status = "stopped"
                run.ended = time.time()
            self._auto_pip()
            return run

    def _auto_pip(self):
        """Every run starts the live video when `play` is the chosen
        Picture in Picture (the web one starts from the tap on Start): it
        shows the code the moment it is made and keeps a-Shell running behind
        Settings."""
        mode = self.board.pip_mode
        if mode in ("http", "file") and not self.pip.running() and self.server_port:
            threading.Thread(target=self.pip.start, args=(self.server_port, mode, self.board.pip_audio),
                             daemon=True).start()

    def stop(self):
        with self.lock:
            if self.run:
                self.run.stop()
                self.board.set("idle")

    def submit_pin(self, pin):
        with self.lock:
            if self.run and self.run.status == "needs_pin" and pin.strip():
                self.run.pin = pin.strip()
                self.run.pin_event.set()
                return True
        return False

    def finish(self, run):
        self._save(run)

    def set_verdict(self, run_id, verdict, note=""):
        with self.lock:
            for run in [self.run] if self.run else []:
                if run.id == run_id:
                    run.verdict, run.note = verdict, note
                    self._save(run, replace=True)
                    return True
            for r in self.results:
                if r.get("id") == run_id:
                    r["verdict"], r["note"] = verdict, note
                    self._rewrite()
                    return True
        return False

    # -- probe --------------------------------------------------------------------

    def probe(self):
        with self.lock:
            if self.probing:
                return False
            self.probing = True
        threading.Thread(target=self._probe, daemon=True).start()
        return True

    def _probe_one(self, tid, ctx):
        t = transports.build(tid, ctx)
        try:
            r = t.probe()
        except Exception as e:
            r = {"id": tid, "title": t.title, "target": t.target(), "send": "error: %s" % e, "replies": 0,
                 "echo": 0, "reply": "", "ms": None, "cache": "", "cache_ok": None}
        self.log("probe %s: %s; answered %s; cache %s" % (tid, r["send"], r["replies"] or "no", r["cache"] or "-"))
        return r

    def _probe(self):
        """Every transport at once (a few at a time), then the measurements
        that are not announcements."""
        ctx = self.ctx
        ids = transports.all_ids(ctx)
        results = {}
        self.probes = {"running": True, "results": [], "diag": {}, "started": time.time(), "total": len(ids)}

        def work(tid):
            results[tid] = self._probe_one(tid, ctx)
            self.probes["results"] = [results[i] for i in ids if i in results]

        try:
            queue = list(ids)
            lock = threading.Lock()

            def worker():
                while True:
                    with lock:
                        if not queue:
                            return
                        tid = queue.pop(0)
                    work(tid)

            threads = [threading.Thread(target=worker, daemon=True) for _ in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            for name, fn in (("vpn", lambda: diag.vpn(ctx)), ("device", lambda: diag.device_services(ctx)),
                             ("rx", lambda: diag.multicast_receive(ctx))):
                try:
                    self.probes["diag"][name] = fn()
                except Exception as e:
                    self.probes["diag"][name] = {"id": name, "error": str(e)}
                self.log("diag %s: %s" % (name, json.dumps(self.probes["diag"][name])[:300]))
        finally:
            self.probes["running"] = False
            self.probes["ended"] = time.time()
            self.probing = False
            self._append({"type": "probe", "ts": time.time(), "net": self.net_brief(),
                          "results": self.probes["results"], "diag": self.probes["diag"]})

    # -- results ------------------------------------------------------------------

    def _path(self):
        return os.path.join(self.dir, "results.jsonl")

    def _load_results(self):
        out = []
        try:
            with open(self._path()) as f:
                for line in f:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass
        except OSError:
            pass
        return out[-200:]

    def _append(self, entry):
        self.results.append(entry)
        try:
            with open(self._path(), "a") as f:
                f.write(json.dumps(entry) + "\n")
        except OSError:
            pass

    def _rewrite(self):
        try:
            with open(self._path(), "w") as f:
                for r in self.results:
                    f.write(json.dumps(r) + "\n")
        except OSError:
            pass

    def net_brief(self):
        w, v = self.info.get("wifi") or {}, self.info.get("vpn") or {}
        return {"wifi": w.get("addr"), "iface": w.get("iface"), "vpn": "%s %s -> %s" % (
            v.get("iface"), v.get("addr"), v.get("peer")) if v else None, "v6": self.info.get("v6")}

    def _save(self, run, replace=False):
        entry = run.summary()
        entry.update({"type": "run", "ts": time.time(), "net": self.net_brief()})
        entry["events"] = entry["events"][-30:]
        for i, r in enumerate(self.results):
            if r.get("id") == run.id and r.get("type") == "run":
                self.results[i] = entry
                self._rewrite()
                return
        self._append(entry)

    def report(self):
        """Everything worth sending back, as text: the device, the network,
        the last probe, the runs and the log."""
        lines = ["BariStore Pairing Lab %s" % VERSION, "", "ENVIRONMENT", json.dumps(self.env), "",
                 "NETWORK", json.dumps(self.net_summary(), indent=1), ""]
        probe = self.probes
        if probe:
            lines.append("LAST PROBE")
            for r in probe.get("results", []):
                lines.append("  %-26s send: %s | answered: %s%s | echo %s | cache: %s" % (
                    r["id"], r["send"], r["replies"], (" (" + r["reply"] + ")") if r["reply"] else "",
                    r["echo"], r.get("cache") or "-"))
            for name, d in (probe.get("diag") or {}).items():
                lines.append("  %s: %s" % (name, json.dumps(d)))
            lines.append("")
        lines.append("RUNS")
        for r in self.results:
            if r.get("type") != "run":
                continue
            lines.append("- %s %s | %s | verdict %s | connections %s | paired %s | cache %s" % (
                r["id"], r["experiment"], r["status"], r.get("verdict"), r["connections"], bool(r["paired"]),
                (r.get("cache") or {}).get("detail", "-")))
            for t in r.get("transports", []):
                lines.append("    %s: sent %s failed %s %s %s" % (t["id"], t["sent"], t["failed"], t["last_error"],
                                                                t["rx_last"]))
            for e in r.get("events", [])[-8:]:
                lines.append("    %ss %s" % (e["t"], e["text"]))
        lines += ["", "PIP", json.dumps({"mode": self.board.pip_mode, "requests": self.pip.requests,
                                          "counts": self.pip.counts, "played": self.pip.played}), "",
                  "LOG"] + self.log.tail(200)
        return "\n".join(lines)

    # -- state ----------------------------------------------------------------------

    def state(self):
        run = self.run.summary() if self.run else None
        return {"version": VERSION, "env": self.env, "net": self.net_summary(), "experiments": self.catalogue(),
                "groups": [{"id": g[0], "title": g[1], "text": g[2]} for g in experiments.GROUPS],
                "shapes": mdns.SHAPES, "defaults": DEFAULTS, "run": run, "probe": self.probes,
                "probing": self.probing, "board": self.board.snapshot(),
                "pip": {"running": self.pip.running(), "played": self.pip.played, "mode": self.pip.mode,
                        "counts": self.pip.counts, "requests": self.pip.requests},
                "results": self.results[-40:], "log": self.log.tail(100), "data_dir": self.dir,
                "has_pairing": os.path.exists(os.path.join(self.dir, "pairing.plist"))}
