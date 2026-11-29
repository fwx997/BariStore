"""mDNS packets (RFC 6762, RFC 6763): the pairable host's announcement in the
shapes we try, queries, and a parser for tests and replies.

The device's own mDNSResponder takes an announcement into its cache and
Settings lists "Pair with <name>" from there (device-proven for the `classic`
shape by siboot's rootshell pairing and BariStore's rootshell build, which
sent it to 224.0.0.251:5353)."""

import socket
import struct

GROUP = "224.0.0.251"
GROUP6 = "ff02::fb"
PORT = 5353
TTL = 75 * 60

A, PTR, TXT, AAAA, SRV, NSEC, ANY = 1, 12, 16, 28, 33, 47, 255
TYPE_NAMES = {A: "A", PTR: "PTR", TXT: "TXT", AAAA: "AAAA", SRV: "SRV", NSEC: "NSEC", ANY: "ANY"}

SHAPES = {
    "classic": "PTR, SRV, TXT and A in one response, cache-flush on SRV/TXT/A (what siboot and BariStore send)",
    "split": "PTR as the answer, SRV, TXT and A as additional records (how mDNSResponder announces)",
    "dual": "classic plus an AAAA record per IPv6 address",
    "nocf": "classic without cache-flush bits",
    "separate": "the four records each in a datagram of its own",
    "meta": "classic plus the service type enumeration (_services._dns-sd._udp.local)",
}


def name(n):
    out = bytearray()
    for label in n.rstrip(".").split("."):
        raw = label.encode()[:63]
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def record(owner, kind, rdata, ttl, unique=False):
    return (name(owner) + struct.pack(">HHIH", kind, 1 | (0x8000 if unique else 0), ttl, len(rdata)) + rdata)


def header(answers, additional=0, flags=0x8400, questions=0):
    return struct.pack(">HHHHHH", 0, flags, questions, answers, 0, additional)


class Announcement:
    def __init__(self, service, instance, host, addresses, port, txt, addresses6=()):
        self.service = service            # _remotepairing-pairable-host._tcp.local
        self.instance = instance          # the host identity's identifier
        self.host = host                  # <label>.local, what the SRV points at
        self.addresses = list(addresses)  # IPv4 strings
        self.addresses6 = list(addresses6)
        self.port = port
        self.txt = list(txt)

    @property
    def full(self):
        return "%s.%s" % (self.instance, self.service)

    def _records(self, ttl, unique):
        full = self.full
        srv = struct.pack(">HHH", 0, 0, self.port) + name(self.host)
        txt = b""
        for k, v in self.txt:
            entry = ("%s=%s" % (k, v)).encode()[:255]
            txt += bytes((len(entry),)) + entry
        ptr = record(self.service, PTR, name(full), ttl, False)
        srv_r = record(full, SRV, srv, ttl, unique)
        txt_r = record(full, TXT, txt, ttl, unique)
        addr = [record(self.host, A, socket.inet_aton(ip), ttl, unique) for ip in self.addresses]
        addr6 = [record(self.host, AAAA, socket.inet_pton(socket.AF_INET6, ip), ttl, unique)
                 for ip in self.addresses6]
        return ptr, srv_r, txt_r, addr, addr6

    def packets(self, ttl=TTL, shape="classic"):
        """The datagrams of one announcement. TTL 0 is the goodbye."""
        ptr, srv, txt, addr, addr6 = self._records(ttl, shape != "nocf")
        if shape == "split":
            extra = [srv, txt] + addr + addr6
            return [header(1, len(extra)) + ptr + b"".join(extra)]
        if shape == "separate":
            return [header(1) + r for r in [ptr, srv, txt] + addr + addr6]
        records = [ptr, srv, txt] + addr
        if shape == "dual":
            records += addr6
        if shape == "meta":
            records.insert(0, record("_services._dns-sd._udp.local", PTR, name(self.service), ttl, False))
        return [header(len(records)) + b"".join(records)]


def query(qname, qtype=PTR, qu=True, ident=0):
    """A question; `qu` asks for a unicast answer (the top bit of the class)."""
    return (struct.pack(">HHHHHH", ident, 0, 1, 0, 0, 0) + name(qname)
            + struct.pack(">HH", qtype, 1 | (0x8000 if qu else 0)))


def _read_name(p, i):
    labels = []
    jumped = False
    end = None
    for _ in range(128):
        if i >= len(p):
            raise ValueError("truncated name")
        n = p[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 == 0xC0:
            if end is None:
                end = i + 2
            i = ((n & 0x3F) << 8) | p[i + 1]
            jumped = True
            continue
        labels.append(p[i + 1:i + 1 + n].decode("utf-8", "replace"))
        i += 1 + n
    return ".".join(labels), (end if jumped and end is not None else i)


def parse(p):
    """(flags, questions, records): questions are (name, type, class), records
    (section, owner, type, class, ttl, rdata) with section 'an'|'ns'|'ar'."""
    if len(p) < 12:
        raise ValueError("short packet")
    ident, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", p[:12])
    i = 12
    questions = []
    for _ in range(qd):
        n, i = _read_name(p, i)
        t, c = struct.unpack(">HH", p[i:i + 4])
        i += 4
        questions.append((n, t, c))
    records = []
    for section, count in (("an", an), ("ns", ns), ("ar", ar)):
        for _ in range(count):
            n, i = _read_name(p, i)
            t, c, ttl, ln = struct.unpack(">HHIH", p[i:i + 10])
            i += 10
            records.append((section, n, t, c, ttl, p[i:i + ln]))
            i += ln
    return flags, questions, records


def describe(p):
    """One line for the log: what a packet carries."""
    try:
        flags, questions, records = parse(p)
    except Exception:
        return "%d bytes, not DNS" % len(p)
    parts = ["%s %s" % (TYPE_NAMES.get(t, t), n) for n, t, _ in questions]
    parts += ["%s %s" % (TYPE_NAMES.get(r[2], r[2]), r[1]) for r in records]
    return ("response" if flags & 0x8000 else "query") + ": " + "; ".join(parts[:6])


def resolve(host, timeout=2.5):
    """Asks the system to resolve `host` (a .local name): mDNSResponder
    answers from its cache when an announcement of ours was taken into it,
    else it multicasts a question nobody answers. (True, [addresses]) or
    (False, why)."""
    import threading
    out = {}

    def work():
        try:
            out["addrs"] = sorted({r[4][0] for r in socket.getaddrinfo(host, None, socket.AF_INET)})
        except OSError as e:
            out["error"] = str(e)

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    if out.get("addrs"):
        return True, out["addrs"]
    return False, out.get("error") or "no answer in %.1f s" % timeout
