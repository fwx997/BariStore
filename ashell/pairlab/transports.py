"""Every way we try to get an announcement to the device's own mDNSResponder.

a-Shell has no multicast entitlement and declares no Bonjour service types
(a-Shell.entitlements, Info.plist, read 2026-11-29), so the usual way, a send
to 224.0.0.251:5353, may be refused by iOS (EHOSTUNREACH). Each transport here
is another way: other destinations (broadcast, the device's own address, the
LocalDevVPN tunnel, which hands a datagram to 10.7.0.1 back to this device),
other socket set-ups, the system's own Bonjour API (DNSServiceRegister through
ctypes) and raw IP. Which one works on a given device, only that device says.

A transport is opened, sent the announcement again and again, and closed (the
goodbye goes out then). `probe` sends a question mDNSResponder answers, which
shows whether a datagram sent this way reaches it at all."""

import errno
import select
import socket
import struct
import sys
import time

from . import mdns

IP_BOUND_IF = 25        # Darwin: <netinet/in.h>
IPV6_BOUND_IF = 125     # Darwin: <netinet6/in6.h>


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
        self.vpn_peer = vpn.get("peer") or "10.7.0.1"
        self.vpn_addr = vpn.get("addr")
        if not self.broadcast and self.ip:
            self.broadcast = ".".join(self.ip.split(".")[:3] + ["255"])
        if not self.ifindex:
            try:
                self.ifindex = socket.if_nametoindex(self.iface)
            except (OSError, ValueError, AttributeError):
                self.ifindex = 0


class Transport:
    id = ""
    title = ""
    summary = ""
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
        return None

    def probe(self, timeout=1.5):
        raise NotImplementedError

    def close(self, announcement=None, shape="classic"):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self.opened = False


class Udp(Transport):
    """A UDP socket and a destination. Spec keys: family (4|6), dest, src_port
    (0 = any), if_mode (multicast_if | bound_if | none), join, broadcast,
    respond (answer questions that reach the socket)."""

    def __init__(self, ctx, spec):
        super().__init__(ctx)
        self.spec = spec
        self.id, self.title, self.summary = spec["id"], spec["title"], spec["summary"]
        self.needs = spec.get("needs", ())
        self.dest = None

    # -- destination ----------------------------------------------------------

    def _destination(self):
        d, c, v6 = self.spec["dest"], self.ctx, self.spec["family"] == 6
        if d == "group":
            return (mdns.GROUP6, mdns.PORT, 0, c.ifindex) if v6 else (mdns.GROUP, mdns.PORT)
        if d == "limited":
            return ("255.255.255.255", mdns.PORT)
        if d == "subnet":
            return (c.broadcast, mdns.PORT) if c.broadcast else None
        if d == "wifi":
            return (c.ip, mdns.PORT) if c.ip else None
        if d == "loopback":
            return ("127.0.0.1", mdns.PORT)
        if d == "self6":
            return (c.v6, mdns.PORT, 0, c.ifindex) if c.v6 else None
        if d == "vpn":
            return (c.vpn_peer, mdns.PORT)
        return None

    def available(self):
        for need in self.needs:
            if need == "wifi" and not self.ctx.ip:
                return "no Wi-Fi IPv4 address found (join Wi-Fi, or type the address in Options)"
            if need == "v6" and not self.ctx.v6:
                return "no IPv6 link-local address found on en0"
        if self._destination() is None:
            return "no destination address"
        return None

    def target(self):
        d = self._destination()
        if not d:
            return ""
        return ("[%s]:%d" % (d[0], d[1])) if self.spec["family"] == 6 else "%s:%d" % d[:2]

    # -- socket ---------------------------------------------------------------

    def open(self):
        spec, c = self.spec, self.ctx
        v6 = spec["family"] == 6
        self.dest = self._destination()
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
            if spec["dest"] == "group":
                if v6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
                    if mode == "bound_if" and c.ifindex:
                        s.setsockopt(socket.IPPROTO_IPV6, IPV6_BOUND_IF, c.ifindex)
                    elif c.ifindex:
                        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, c.ifindex)
                else:
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
                    if mode == "bound_if" and c.ifindex:
                        s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, c.ifindex)
                    elif c.ip:
                        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(c.ip))
            if spec.get("src_port"):
                s.bind(("::" if v6 else "", spec["src_port"]))
            if spec.get("join"):
                if v6:
                    mreq = socket.inet_pton(socket.AF_INET6, mdns.GROUP6) + struct.pack("@I", c.ifindex)
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
                else:
                    mreq = socket.inet_aton(mdns.GROUP) + socket.inet_aton(c.ip or "0.0.0.0")
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except OSError:
            self.close()
            raise
        self.opened = True

    def _send(self, data):
        try:
            self.sock.sendto(data, self.dest)
            self.stats.ok()
            return None
        except BlockingIOError:
            select.select([], [self.sock], [], 1.0)
            return self._send(data)
        except OSError as e:
            text = err_text(e)
            self.stats.fail(text)
            return text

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
        while True:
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
        transport responds. Returns the packets heard, as (data, addr)."""
        if self.sock is None or not (self.spec.get("src_port") or self.spec.get("join")):
            return []
        heard = self.recv(timeout)
        if self.spec.get("respond"):
            for data, addr in heard:
                try:
                    _, questions, _ = mdns.parse(data)
                except Exception:
                    continue
                mine = (announcement.service, announcement.full, announcement.host)
                if any(n.lower().rstrip(".") in [m.lower() for m in mine] for n, _, _ in questions):
                    self.announce(announcement, shape)
        return heard

    def probe(self, timeout=1.5):
        """A question to this destination; whether mDNSResponder answers it."""
        result = {"id": self.id, "title": self.title, "target": self.target(), "send": None,
                  "replies": 0, "echo": 0, "reply": "", "ms": None}
        why = self.available()
        if why:
            result["send"] = "n/a: " + why
            return result
        try:
            self.open()
        except OSError as e:
            result["send"] = "open failed: " + err_text(e)
            return result
        sent = []
        t0 = time.time()
        for qname in ("_services._dns-sd._udp.local", "_remotepairing._tcp.local"):
            q = mdns.query(qname, mdns.PTR, qu=True)
            sent.append(q)
            err = self._send(q)
            if err:
                result["send"] = err
                break
        else:
            result["send"] = "ok"
        if result["send"] == "ok":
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
        self.close()
        return result

    def close(self, announcement=None, shape="classic"):
        if announcement is not None and self.sock is not None:
            for _ in range(2):
                self.announce(announcement, shape, ttl=0)
        super().close()


class RawIp(Transport):
    id = "rawip"
    title = "Raw IP socket to 224.0.0.251"
    summary = ("A SOCK_RAW socket with our own IP and UDP headers: no entitlement is needed for the "
               "send, but iOS lets only root open one (expected: EPERM).")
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

    def probe(self, timeout=1.5):
        result = {"id": self.id, "title": self.title, "target": self.target(), "send": None,
                  "replies": 0, "echo": 0, "reply": "", "ms": None}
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
    dict(id="mc4", title="IPv4 multicast", summary="224.0.0.251:5353 from an ordinary UDP socket, "
         "IP_MULTICAST_IF set to the Wi-Fi address: what BariStore does in rootshell, which has Apple's multicast "
         "entitlement. Without it iOS may answer EHOSTUNREACH.", family=4, dest="group", needs=("wifi",)),
    dict(id="mc4-bound", title="IPv4 multicast, as a responder", summary="Bound to port 5353 with SO_REUSEPORT, "
         "joined to the group and answering questions about BariStore, like a real mDNS responder. Also shows the "
         "questions Settings sends while it looks for a host (if this socket may receive them).", family=4,
         dest="group", src_port=5353, join=True, respond=True, needs=("wifi",)),
    dict(id="mc4-boundif", title="IPv4 multicast, bound to the interface", summary="IP_BOUND_IF on en0 instead of "
         "IP_MULTICAST_IF, so the datagram leaves by Wi-Fi even if the default route is cellular.", family=4,
         dest="group", if_mode="bound_if", needs=("wifi",)),
    dict(id="mc6", title="IPv6 multicast", summary="[ff02::fb]:5353 on en0, scoped by interface index. The device "
         "also browses over IPv6.", family=6, dest="group", needs=("v6",)),
    dict(id="bc-limited", title="Broadcast 255.255.255.255", summary="SO_BROADCAST to the limited broadcast address, "
         "port 5353. Broadcast needs no group membership; every host on the link, this device included, gets a copy.",
         family=4, dest="limited", broadcast=True),
    dict(id="bc-subnet", title="Subnet broadcast", summary="The Wi-Fi subnet's own broadcast address (from ifconfig), "
         "port 5353.", family=4, dest="subnet", broadcast=True, needs=("wifi",)),
    dict(id="bc-5353", title="Broadcast from port 5353", summary="Subnet broadcast from a socket bound to 5353 "
         "(SO_REUSEPORT), so the datagram looks like a responder's.", family=4, dest="subnet", broadcast=True,
         src_port=5353, needs=("wifi",)),
    dict(id="uni-wifi", title="Unicast to this device's Wi-Fi address", summary="Straight to the device's own "
         "address, port 5353: a unicast send needs no multicast entitlement, and mDNSResponder takes responses "
         "that arrive on 5353.", family=4, dest="wifi", needs=("wifi",)),
    dict(id="uni-wifi-5353", title="Unicast from port 5353", summary="Same, from a socket bound to 5353.", family=4,
         dest="wifi", src_port=5353, needs=("wifi",)),
    dict(id="uni-lo", title="Unicast to 127.0.0.1", summary="Loopback, port 5353: mDNSResponder listens on all "
         "addresses.", family=4, dest="loopback"),
    dict(id="uni6", title="Unicast to this device's IPv6 link-local", summary="[fe80::…%en0]:5353, the device's own.",
         family=6, dest="self6", needs=("v6",)),
    dict(id="vpn", title="Through LocalDevVPN (10.7.0.1)", summary="LocalDevVPN swaps source and destination of every "
         "IPv4 packet for 10.7.0.1, so a datagram to 10.7.0.1:5353 comes back as one from 10.7.0.1 to this device, on "
         "the tunnel interface. Needs LocalDevVPN connected; the A record can then say 10.7.0.1 too.", family=4,
         dest="vpn"),
    dict(id="vpn-5353", title="Through LocalDevVPN, from port 5353", summary="Same, from a socket bound to 5353, so "
         "the reflected datagram is a response from 10.7.0.1:5353.", family=4, dest="vpn", src_port=5353),
]


def build(transport_id, ctx):
    from . import dnssd
    for spec in UDP_SPECS:
        if spec["id"] == transport_id:
            return Udp(ctx, spec)
    if transport_id == "rawip":
        return RawIp(ctx)
    if transport_id == "dnssd":
        return dnssd.DnsSd(ctx)
    raise KeyError(transport_id)


def all_ids():
    return [s["id"] for s in UDP_SPECS] + ["rawip", "dnssd"]
