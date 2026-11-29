"""Every way we try to get an announcement to the device's own mDNSResponder.

a-Shell has no multicast entitlement and declares no Bonjour service types
(a-Shell.entitlements, Info.plist), so the usual way, a send to
224.0.0.251:5353, is refused by iOS (device, 2026-11-29: EHOSTUNREACH, also
for 255.255.255.255 and IPv6 multicast). What iOS did let through, and
mDNSResponder answered (Probe): the subnet's broadcast address and unicast
to the device's own addresses. Each transport here is another way: other
destinations (broadcast, every address of every interface, IPv6, the
LocalDevVPN tunnel, which hands a datagram to 10.7.0.1 back to this device),
other socket set-ups (bound to the interface, packet info, connected, bound
to the Wi-Fi address, from port 5353), the system's own Bonjour API
(DNSServiceRegister through ctypes) and raw IP.

That a datagram reaches mDNSResponder does not make Settings list the host:
an unsolicited response that did not arrive as a multicast may be ignored.
So `probe` also announces a made-up host name through each transport and asks
the system to resolve it (`mdns.resolve`): an answer means the announcement
entered mDNSResponder's cache. That is the column to look at.

A transport is opened, sent the announcement again and again, and closed (the
goodbye goes out then)."""

import errno
import os
import select
import socket
import struct
import sys
import time

from . import mdns

IP_BOUND_IF = 25        # Darwin: <netinet/in.h>
IPV6_BOUND_IF = 125     # Darwin: <netinet6/in6.h>
IP_PKTINFO = 26 if sys.platform == "darwin" else getattr(socket, "IP_PKTINFO", 8)


def err_text(e):
    code = getattr(e, "errno", None)
    name = errno.errorcode.get(code, "")
    text = getattr(e, "strerror", None) or str(e)
    return ("%s (%s) %s" % (name, code, text)).strip() if code else text


class Stats:
    def __init__(self):
        self.sent = 0
        self.failed = 0
        self.errors = {}
        self.rx = 0
        self.rx_last = ""
        self.last_error = ""

    def ok(self, n=1):
        self.sent += n

    def fail(self, text):
        self.failed += 1
        self.last_error = text
        self.errors[text] = self.errors.get(text, 0) + 1

    def as_dict(self):
        return {"sent": self.sent, "failed": self.failed, "errors": dict(self.errors),
                "rx": self.rx, "rx_last": self.rx_last, "last_error": self.last_error}


class Context:
    """What the transports need to know about this device's network."""

    def __init__(self, info, ip=None):
        self.info = info
        wifi = info.get("wifi") or {}
        self.ip = ip or wifi.get("addr")
        self.mask = wifi.get("mask") or "255.255.255.0"
        self.broadcast = wifi.get("broadcast")
        if ip and ip != wifi.get("addr"):
            self.broadcast = None
        self.iface = wifi.get("iface") or "en0"
        self.ifindex = wifi.get("ifindex") or 0
        self.v6 = info.get("v6")
        vpn = info.get("vpn") or {}
        peer = vpn.get("peer")
        self.vpn_peer = peer if peer and peer != vpn.get("addr") else "10.7.0.1"
        self.vpn_addr = vpn.get("addr")
        self.inets = list(info.get("inets") or [])
        self.inet6s = list(info.get("inet6s") or [])
        if not self.broadcast and self.ip:
            self.broadcast = ".".join(self.ip.split(".")[:3] + ["255"])
        if not self.ifindex:
            self.ifindex = _index(self.iface)


def _index(name):
    try:
        return socket.if_nametoindex(name)
    except (OSError, ValueError, AttributeError):
        return 0


class Transport:
    id = ""
    title = ""
    summary = ""
    group = "unicast"
    needs = ()

    def __init__(self, ctx):
        self.ctx = ctx
        self.stats = Stats()
        self.sock = None
        self.opened = False

    def available(self):
        """Why this transport cannot run here, or None."""
        return None

    def target(self):
        return ""

    def open(self):
        raise NotImplementedError

    def announce(self, announcement, shape, ttl=mdns.TTL):
        raise NotImplementedError

    def poll(self, announcement, shape, timeout=0.0):
        return []

    def probe(self, timeout=1.4):
        raise NotImplementedError

    def close(self, announcement=None, shape="classic"):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self.opened = False


def _empty_probe(t):
    return {"id": t.id, "title": t.title, "target": t.target(), "send": None, "replies": 0, "echo": 0,
            "reply": "", "ms": None, "cache": "", "cache_ok": None}


class Udp(Transport):
    """A UDP socket and destinations. Spec keys: family (4|6), dest (a kind
    below, or {"addr", "scope"}), src_port (0 = any), bind_ip (bind to the
    Wi-Fi address), if_mode (multicast_if | bound_if | none), join,
    broadcast, pktinfo (sendmsg with IP_PKTINFO), connect, respond (answer
    questions that reach the socket)."""

    def __init__(self, ctx, spec):
        super().__init__(ctx)
        self.spec = spec
        self.id, self.title, self.summary = spec["id"], spec["title"], spec["summary"]
        self.group = spec.get("group", "unicast")
        self.needs = spec.get("needs", ())
        self.dests = []

    # -- destinations ---------------------------------------------------------

    def _destinations(self):
        d, c, v6 = self.spec["dest"], self.ctx, self.spec["family"] == 6
        if isinstance(d, dict):
            if v6:
                return [(d["addr"], mdns.PORT, 0, d.get("scope", 0))]
            return [(d["addr"], mdns.PORT)]
        table = {
            "group": [(mdns.GROUP6, mdns.PORT, 0, c.ifindex)] if v6 else [(mdns.GROUP, mdns.PORT)],
            "allhosts": [("224.0.0.1", mdns.PORT)],
            "limited": [("255.255.255.255", mdns.PORT)],
            "subnet": [(c.broadcast, mdns.PORT)] if c.broadcast else [],
            "wifi": [(c.ip, mdns.PORT)] if c.ip else [],
            "loopback": [("127.0.0.1", mdns.PORT)],
            "self6": [(c.v6, mdns.PORT, 0, c.ifindex)] if c.v6 else [],
            "vpn": [(c.vpn_peer, mdns.PORT)],
            "vpn-default": [("10.7.0.1", mdns.PORT)],
        }
        return table.get(d, [])

    def available(self):
        for need in self.needs:
            if need == "wifi" and not self.ctx.ip:
                return "no Wi-Fi IPv4 address found (join Wi-Fi, or type the address in Options)"
            if need == "v6" and not self.ctx.v6:
                return "no IPv6 link-local address found on en0"
        if not self._destinations():
            return "no destination address"
        return None

    def target(self):
        out = []
        for d in self._destinations():
            out.append(("[%s]:%d" % (d[0], d[1])) if self.spec["family"] == 6 else "%s:%d" % d[:2])
        return ", ".join(out)

    # -- socket ---------------------------------------------------------------

    def open(self):
        spec, c = self.spec, self.ctx
        v6 = spec["family"] == 6
        self.dests = self._destinations()
        s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
        self.sock = s
        try:
            s.setblocking(False)
            if spec.get("src_port"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, "SO_REUSEPORT"):
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            if spec.get("broadcast"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            mode = spec.get("if_mode", "multicast_if")
            multicast = spec["dest"] in ("group", "allhosts")
            if multicast or spec.get("broadcast") and mode == "bound_if":
                if v6:
                    if multicast:
                        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
                        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
                    if mode == "bound_if" and c.ifindex:
                        s.setsockopt(socket.IPPROTO_IPV6, IPV6_BOUND_IF, c.ifindex)
                    elif c.ifindex:
                        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, c.ifindex)
                else:
                    if multicast:
                        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
                        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
                    if mode == "bound_if" and c.ifindex:
                        s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, c.ifindex)
                    elif multicast and c.ip:
                        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(c.ip))
            if spec.get("bind_ip") and c.ip:
                s.bind((c.ip, spec.get("src_port", 0)))
            elif spec.get("src_port"):
                s.bind(("::" if v6 else "", spec["src_port"]))
            if spec.get("join"):
                if v6:
                    mreq = socket.inet_pton(socket.AF_INET6, mdns.GROUP6) + struct.pack("@I", c.ifindex)
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
                else:
                    mreq = socket.inet_aton(mdns.GROUP) + socket.inet_aton(c.ip or "0.0.0.0")
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            if spec.get("connect") and self.dests:
                s.setblocking(True)
                s.connect(self.dests[0])
                s.setblocking(False)
        except OSError:
            self.close()
            raise
        self.opened = True

    def _send_one(self, data, dest):
        s = self.sock
        if self.spec.get("connect"):
            return s.send(data)
        if self.spec.get("pktinfo") and self.ctx.ifindex and self.spec["family"] == 4:
            info = struct.pack("=I4s4s", self.ctx.ifindex, socket.inet_aton(self.ctx.ip or "0.0.0.0"),
                               socket.inet_aton(dest[0]))
            return s.sendmsg([data], [(socket.IPPROTO_IP, IP_PKTINFO, info)], 0, dest)
        return s.sendto(data, dest)

    def _send(self, data):
        """Sends to every destination; the first error is returned."""
        first = None
        for dest in self.dests:
            try:
                try:
                    self._send_one(data, dest)
                except BlockingIOError:
                    select.select([], [self.sock], [], 1.0)
                    self._send_one(data, dest)
                self.stats.ok()
            except OSError as e:
                text = err_text(e)
                self.stats.fail(text)
                first = first or text
        return first

    def announce(self, announcement, shape, ttl=mdns.TTL):
        """Sends the announcement; returns the first error, or None."""
        first = None
        for packet in announcement.packets(ttl, shape):
            err = self._send(packet)
            first = first or err
        return first

    def recv(self, timeout=0.0):
        out = []
        end = time.time() + timeout
        while self.sock is not None:
            left = max(0.0, end - time.time())
            try:
                ready = select.select([self.sock], [], [], left)[0]
            except (OSError, ValueError):
                break
            if not ready:
                break
            try:
                data, addr = self.sock.recvfrom(9000)
            except (BlockingIOError, OSError):
                break
            out.append((data, addr))
            self.stats.rx += 1
            self.stats.rx_last = "%s from %s" % (mdns.describe(data), addr[0])
            if time.time() >= end:
                break
        return out

    def poll(self, announcement, shape, timeout=0.0):
        """Reads what arrived; answers questions about our service when this
        transport responds, to the one who asked (a unicast answer: a send to
        the group is refused). Returns the packets heard, as (data, addr)."""
        if self.sock is None or not (self.spec.get("src_port") or self.spec.get("join")
                                      or self.spec.get("bind_ip")):
            return []
        heard = self.recv(timeout)
        if self.spec.get("respond"):
            mine = [m.lower() for m in (announcement.service, announcement.full, announcement.host)]
            for data, addr in heard:
                try:
                    flags, questions, _ = mdns.parse(data)
                except Exception:
                    continue
                if flags & 0x8000 or not any(n.lower().rstrip(".") in mine for n, _, _ in questions):
                    continue
                self.stats.rx_last = "question for us from %s: %s" % (addr[0], mdns.describe(data))
                for packet in announcement.packets(mdns.TTL, shape):
                    try:
                        self.sock.sendto(packet, addr)
                        self.stats.ok()
                    except OSError as e:
                        self.stats.fail("answer to %s: %s" % (addr[0], err_text(e)))
                self.announce(announcement, shape)
        return heard

    def probe(self, timeout=1.4):
        """A question to this destination (does mDNSResponder answer it?), then
        a made-up host announced the same way and resolved (did it take the
        announcement into its cache?)."""
        result = _empty_probe(self)
        why = self.available()
        if why:
            result["send"] = "n/a: " + why
            return result
        try:
            self.open()
        except OSError as e:
            result["send"] = "open failed: " + err_text(e)
            return result
        try:
            self._probe(result, timeout)
        finally:
            self.close()
        return result

    def _probe(self, result, timeout):
        sent = []
        t0 = time.time()
        for qname in ("_services._dns-sd._udp.local", "_remotepairing._tcp.local"):
            q = mdns.query(qname, mdns.PTR, qu=True)
            sent.append(q)
            err = self._send(q)
            if err:
                result["send"] = err
                return
        result["send"] = "ok"
        end = t0 + timeout
        while time.time() < end:
            for data, addr in self.recv(min(0.2, max(0.0, end - time.time()))):
                if data in sent:
                    result["echo"] += 1
                    continue
                try:
                    flags, _, records = mdns.parse(data)
                except Exception:
                    continue
                if flags & 0x8000:
                    result["replies"] += 1
                    if not result["reply"]:
                        result["reply"] = "%s from %s" % (mdns.describe(data), addr[0])
                        result["ms"] = int((time.time() - t0) * 1000)
        cache_probe(self, result)

    def close(self, announcement=None, shape="classic"):
        if announcement is not None and self.sock is not None:
            for _ in range(2):
                self.announce(announcement, shape, ttl=0)
        super().close()


def cache_probe(t, result):
    """Announces a made-up host through `t` and resolves its name."""
    label = "bp-%s.local" % os.urandom(4).hex()
    ip = t.ctx.ip or "192.0.2.1"
    a = mdns.Announcement("_baristore-probe._tcp.local", "probe-" + label[3:11], label, [ip], 9, [("p", "1")])
    for _ in range(2):
        t.announce(a, "classic", ttl=120)
    time.sleep(0.25)
    ok, detail = mdns.resolve(label, 2.5)
    result["cache_ok"] = ok
    result["cache"] = ("resolved to %s" % ", ".join(detail)) if ok else ("not resolved: %s" % detail)
    t.announce(a, "classic", ttl=0)


class RawIp(Transport):
    id = "rawip"
    title = "Raw IP socket to 224.0.0.251"
    summary = ("A SOCK_RAW socket with our own IP and UDP headers: no entitlement is needed for the "
               "send, but iOS lets only root open one (device: EPERM).")
    group = "system"
    needs = ("wifi",)

    def available(self):
        return None if self.ctx.ip else "no Wi-Fi IPv4 address found"

    def target(self):
        return "%s:%d (raw)" % (mdns.GROUP, mdns.PORT)

    def open(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
        self.sock = s
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        except OSError:
            self.close()
            raise
        self.opened = True

    def _frame(self, payload):
        src, dst = socket.inet_aton(self.ctx.ip), socket.inet_aton(mdns.GROUP)
        udp = struct.pack(">HHHH", mdns.PORT, mdns.PORT, 8 + len(payload), 0) + payload
        total = 20 + len(udp)
        # BSD (Darwin) wants the length and fragment fields in host order.
        length = struct.pack("=H", total) if sys.platform == "darwin" else struct.pack(">H", total)
        head = bytes((0x45, 0)) + length + struct.pack(">HH", 0, 0) + bytes((255, 17)) + b"\0\0" + src + dst
        s = sum(struct.unpack(">10H", head))
        s = (s & 0xFFFF) + (s >> 16)
        s = (s & 0xFFFF) + (s >> 16)
        return head[:10] + struct.pack(">H", ~s & 0xFFFF) + head[12:] + udp

    def announce(self, announcement, shape, ttl=mdns.TTL):
        first = None
        for packet in announcement.packets(ttl, shape):
            try:
                self.sock.sendto(self._frame(packet), (mdns.GROUP, 0))
                self.stats.ok()
            except OSError as e:
                self.stats.fail(err_text(e))
                first = first or err_text(e)
        return first

    def probe(self, timeout=1.4):
        result = _empty_probe(self)
        try:
            self.open()
            err = self.announce(mdns.Announcement("_probe._tcp.local", "x", "x.local", [self.ctx.ip], 1, []),
                                "classic")
            result["send"] = err or "ok"
        except OSError as e:
            result["send"] = "open failed: " + err_text(e)
        self.close()
        return result

    def close(self, announcement=None, shape="classic"):
        if announcement is not None and self.sock is not None:
            self.announce(announcement, shape, ttl=0)
        super().close()


# The destinations and socket set-ups. The first four are what rootshell's
# BariStore does (siboot's announcement, device-proven there with Apple's
# multicast entitlement).
UDP_SPECS = [
    dict(id="mc4", group="multicast", title="IPv4 multicast", summary="224.0.0.251:5353 from an ordinary UDP "
         "socket, IP_MULTICAST_IF set to the Wi-Fi address: what BariStore does in rootshell, which has Apple's "
         "multicast entitlement. Device (a-Shell): EHOSTUNREACH.", family=4, dest="group", needs=("wifi",)),
    dict(id="mc4-bound", group="multicast", title="IPv4 multicast, as a responder", summary="Bound to port 5353 "
         "with SO_REUSEPORT, joined to the group, answering questions about BariStore (to whoever asked, by "
         "unicast: a send to the group is refused). Also shows the questions Settings sends while it looks for a "
         "host, if this socket may receive them.", family=4, dest="group", src_port=5353, join=True, respond=True,
         needs=("wifi",)),
    dict(id="mc4-boundif", group="multicast", title="IPv4 multicast, bound to the interface",
         summary="IP_BOUND_IF on en0 instead of IP_MULTICAST_IF.", family=4, dest="group", if_mode="bound_if",
         needs=("wifi",)),
    dict(id="mc4-pktinfo", group="multicast", title="IPv4 multicast, with packet info",
         summary="sendmsg with IP_PKTINFO naming en0 and the Wi-Fi address as source: no routing lookup.",
         family=4, dest="group", pktinfo=True, needs=("wifi",)),
    dict(id="mc4-allhosts", group="multicast", title="224.0.0.1 (all hosts), port 5353",
         summary="The all-hosts group every interface has joined: a socket bound to 5353 gets it without "
                 "joining anything. Still multicast, so likely the same refusal.", family=4, dest="allhosts",
         needs=("wifi",)),
    dict(id="mc6", group="multicast", title="IPv6 multicast", summary="[ff02::fb]:5353 on en0, scoped by "
         "interface index. The device also browses over IPv6.", family=6, dest="group", needs=("v6",)),
    dict(id="bc-limited", group="broadcast", title="Broadcast 255.255.255.255", summary="SO_BROADCAST to the "
         "limited broadcast address, port 5353. Device: EHOSTUNREACH.", family=4, dest="limited", broadcast=True),
    dict(id="bc-limited-boundif", group="broadcast", title="Broadcast 255.255.255.255, bound to en0",
         summary="The same with IP_BOUND_IF: the refusal may be the lack of a route for the limited broadcast "
                 "address.", family=4, dest="limited", broadcast=True, if_mode="bound_if", needs=("wifi",)),
    dict(id="bc-limited-pktinfo", group="broadcast", title="Broadcast 255.255.255.255, with packet info",
         summary="sendmsg with IP_PKTINFO naming en0.", family=4, dest="limited", broadcast=True, pktinfo=True,
         needs=("wifi",)),
    dict(id="bc-subnet", group="broadcast", title="Subnet broadcast", summary="The Wi-Fi subnet's own broadcast "
         "address (from ifconfig), port 5353. Device: sends, and mDNSResponder answers.", family=4, dest="subnet",
         broadcast=True, needs=("wifi",)),
    dict(id="bc-5353", group="broadcast", title="Broadcast from port 5353", summary="Subnet broadcast from a "
         "socket bound to 5353 (SO_REUSEPORT), so the datagram looks like a responder's. Our own datagram "
         "comes back to the socket.", family=4, dest="subnet", broadcast=True, src_port=5353, needs=("wifi",)),
    dict(id="bc-subnet-srcbound", group="broadcast", title="Subnet broadcast, from the Wi-Fi address",
         summary="Bound to the Wi-Fi address first, so the source address is certain.", family=4, dest="subnet",
         broadcast=True, bind_ip=True, needs=("wifi",)),
    dict(id="bc-subnet-connect", group="broadcast", title="Subnet broadcast, connected socket",
         summary="connect() to the broadcast address, then send: another code path in the kernel.", family=4,
         dest="subnet", broadcast=True, connect=True, needs=("wifi",)),
    dict(id="bc-subnet-boundif", group="broadcast", title="Subnet broadcast, bound to en0",
         summary="IP_BOUND_IF on en0.", family=4, dest="subnet", broadcast=True, if_mode="bound_if",
         needs=("wifi",)),
    dict(id="uni-wifi", group="unicast", title="Unicast to this device's Wi-Fi address", summary="Straight to the "
         "device's own address, port 5353. Device: sends, and mDNSResponder answers.", family=4, dest="wifi",
         needs=("wifi",)),
    dict(id="uni-wifi-5353", group="unicast", title="Unicast from port 5353", summary="Same, from a socket bound "
         "to 5353.", family=4, dest="wifi", src_port=5353, needs=("wifi",)),
    dict(id="uni-wifi-srcbound", group="unicast", title="Unicast, from the Wi-Fi address", summary="Bound to the "
         "Wi-Fi address first.", family=4, dest="wifi", bind_ip=True, needs=("wifi",)),
    dict(id="uni-wifi-connect", group="unicast", title="Unicast, connected socket", summary="connect() then send.",
         family=4, dest="wifi", connect=True, needs=("wifi",)),
    dict(id="uni-lo", group="unicast", title="Unicast to 127.0.0.1", summary="Loopback, port 5353: mDNSResponder "
         "listens on all addresses (its answer comes from 127.0.0.1, which is not on the local subnet, so it may "
         "ignore an unsolicited response from there).", family=4, dest="loopback"),
    dict(id="uni6", group="unicast", title="Unicast to this device's IPv6 link-local", summary="[fe80::…%en0]:5353, "
         "the device's own.", family=6, dest="self6", needs=("v6",)),
    dict(id="vpn", group="vpn", title="Through LocalDevVPN (10.7.0.1)", summary="LocalDevVPN swaps source and "
         "destination of every IPv4 packet for 10.7.0.1, so a datagram to 10.7.0.1:5353 comes back as one from "
         "10.7.0.1 to this device, on the tunnel interface. Needs LocalDevVPN connected; the A record can then say "
         "10.7.0.1 too.", family=4, dest="vpn-default"),
    dict(id="vpn-5353", group="vpn", title="Through LocalDevVPN, from port 5353", summary="Same, from a socket "
         "bound to 5353, so the reflected datagram is a response from 10.7.0.1:5353.", family=4,
         dest="vpn-default", src_port=5353),
]


def specs(ctx):
    """UDP_SPECS plus what this device's addresses add: a unicast to each of
    its own IPv4 and IPv6 addresses, and LocalDevVPN's own peer address."""
    out = list(UDP_SPECS)
    known = {ctx.ip}
    for iface, addr in ctx.inets:
        if addr in known:
            continue
        known.add(addr)
        if addr.startswith("10.7."):
            out.append(dict(id="vpn-self:%s" % addr, group="vpn", title="To the tunnel's own address %s (%s)" %
                            (addr, iface), summary="Unicast to the address LocalDevVPN gave this device.", family=4,
                            dest={"addr": addr}))
        else:
            out.append(dict(id="uni4:%s:%s" % (iface, addr), group="unicast", title="Unicast to %s (%s)" %
                            (addr, iface), summary="Unicast to one more address of this device, from "
                            "another interface.", family=4, dest={"addr": addr}))
    if ctx.vpn_peer != "10.7.0.1":
        out.append(dict(id="vpn-peer", group="vpn", title="Through LocalDevVPN (peer %s)" % ctx.vpn_peer,
                        summary="The tunnel's own peer address, as ifconfig shows it.", family=4,
                        dest="vpn"))
    seen6 = set()
    for iface, addr in ctx.inet6s:
        plain = addr.split("%")[0]
        if plain in seen6 or plain == ctx.v6:
            continue
        seen6.add(plain)
        scope = _index(addr.split("%")[1]) if "%" in addr else (_index(iface) if plain.lower().startswith("fe80")
                                                                   else 0)
        out.append(dict(id="uni6:%s:%s" % (iface, plain), group="unicast",
                        title="Unicast to [%s] (%s)" % (plain, iface), summary="IPv6, one more address of this "
                        "device (link-local, global or unique-local).", family=6,
                        dest={"addr": plain, "scope": scope}))
    out.append(dict(id="uni6-lo", group="unicast", title="Unicast to ::1", summary="IPv6 loopback.", family=6,
                    dest={"addr": "::1", "scope": 0}))
    return out


def build(transport_id, ctx):
    from . import dnssd
    for spec in specs(ctx):
        if spec["id"] == transport_id:
            return Udp(ctx, spec)
    if transport_id == "rawip":
        return RawIp(ctx)
    if transport_id == "dnssd":
        return dnssd.DnsSd(ctx)
    raise KeyError(transport_id)


def all_ids(ctx):
    return [s["id"] for s in specs(ctx)] + ["rawip", "dnssd"]
