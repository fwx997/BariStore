"""Measurements that are not announcements.

* multicast_receive: can this app receive multicast at all? It binds 5353,
  joins the group and makes mDNSResponder send a question (resolving a made-up
  .local name), which it multicasts and which is also looped back to the
  sockets of this device that joined. If it is heard, a responder in this
  process can answer Settings' own questions (by unicast), which is how mDNS
  is meant to work; if not, receiving is refused like sending.
* vpn: LocalDevVPN's reflection, the way BariStore's own check does it (a
  datagram from port P to 10.7.0.1:P comes back to the same socket) and for
  TCP (a connect to 10.7.0.1:P reaches a listener of ours on P). A device
  connecting to an A record of 10.7.0.1 would arrive this way.
* device_services: the device's RemotePairing service (49152) at the addresses
  it could be reached by, and what it answers to a host's handshake."""

import json
import os
import random
import select
import socket
import struct
import threading
import time

from . import mdns
from .transports import err_text


def multicast_receive(ctx, seconds=3.5):
    out = {"id": "rx", "title": "Receiving multicast", "bind": "", "join": "", "join6": "", "heard": 0,
           "from": [], "own_query": False, "sample": ""}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        try:
            s.bind(("", mdns.PORT))
            out["bind"] = "ok"
        except OSError as e:
            out["bind"] = err_text(e)
            return out
        try:
            mreq = socket.inet_aton(mdns.GROUP) + socket.inet_aton(ctx.ip or "0.0.0.0")
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            out["join"] = "ok"
        except OSError as e:
            out["join"] = err_text(e)
        s6 = None
        if ctx.ifindex:
            try:
                s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, "SO_REUSEPORT"):
                    s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                s6.bind(("::", mdns.PORT))
                s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
                              socket.inet_pton(socket.AF_INET6, mdns.GROUP6) + struct.pack("@I", ctx.ifindex))
                out["join6"] = "ok"
            except OSError as e:
                out["join6"] = err_text(e)
                if s6:
                    s6.close()
                s6 = None
        label = "lab-rx-%s.local" % os.urandom(3).hex()
        threading.Thread(target=lambda: mdns.resolve(label, seconds), daemon=True).start()
        socks = [x for x in (s, s6) if x is not None]
        sources = []
        end = time.time() + seconds
        while time.time() < end:
            ready = select.select(socks, [], [], max(0.0, end - time.time()))[0]
            for sock in ready:
                try:
                    data, addr = sock.recvfrom(9000)
                except OSError:
                    continue
                out["heard"] += 1
                if addr[0] not in sources:
                    sources.append(addr[0])
                try:
                    _, questions, _ = mdns.parse(data)
                    if any(label in q[0] for q in questions):
                        out["own_query"] = True
                except Exception:
                    pass
                if not out["sample"]:
                    out["sample"] = "%s from %s" % (mdns.describe(data), addr[0])
        out["from"] = sources[:6]
        if s6:
            s6.close()
    finally:
        s.close()
    return out


def vpn(ctx):
    """LocalDevVPN's reflection for UDP and TCP, for 10.7.0.1 and for the
    peer ifconfig names (when it differs)."""
    out = {"id": "vpn", "title": "LocalDevVPN reflection", "interface": "", "checks": []}
    vpn_info = ctx.info.get("vpn")
    out["interface"] = ("%s %s → %s" % (vpn_info["iface"], vpn_info["addr"], vpn_info["peer"])) if vpn_info \
        else "none seen in ifconfig"
    for peer in dict.fromkeys(["10.7.0.1", ctx.vpn_peer]):
        # UDP: from port P to peer:P, back to the same socket.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp = "no echo"
        try:
            s.bind(("", 0))
            port = s.getsockname()[1]
            token = os.urandom(8)
            for _ in range(2):
                try:
                    s.sendto(token, (peer, port))
                except OSError as e:
                    udp = "send: " + err_text(e)
                    break
                if select.select([s], [], [], 0.6)[0]:
                    data, addr = s.recvfrom(100)
                    udp = "echo from %s" % addr[0] if data == token else "something else came back"
                    break
        finally:
            s.close()
        # TCP: a connect to peer:P reaches our listener on P.
        tcp = "no connection"
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("", 0))
            srv.listen(2)
            port = srv.getsockname()[1]
            c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c.settimeout(2.0)
            try:
                c.connect((peer, port))
                srv.settimeout(1.0)
                conn, addr = srv.accept()
                tcp = "accepted from %s:%d" % addr[:2]
                conn.close()
            except OSError as e:
                tcp = err_text(e)
            finally:
                c.close()
        finally:
            srv.close()
        out["checks"].append({"peer": peer, "udp": udp, "tcp": tcp, "ok": udp.startswith("echo")})
    return out


def _frame(value, seq=0):
    body = json.dumps({"message": {"plain": {"_0": value}}, "originatedBy": "host", "sequenceNumber": seq},
                      separators=(",", ":")).encode()
    return b"RPPairing" + len(body).to_bytes(2, "big") + body


def read_frame(sock, timeout=2.0):
    sock.settimeout(timeout)
    head = b""
    while len(head) < 11:
        chunk = sock.recv(11 - len(head))
        if not chunk:
            raise EOFError("closed")
        head += chunk
    if head[:9] != b"RPPairing":
        raise ValueError("not RPPairing: %r" % head[:9])
    n = int.from_bytes(head[9:], "big")
    body = b""
    while len(body) < n:
        chunk = sock.recv(n - len(body))
        if not chunk:
            raise EOFError("closed")
        body += chunk
    return json.loads(body)


def device_services(ctx, ports=(49152,)):
    """Connects to the device's RemotePairing service at every address it
    could be reached by and sends a host's handshake (pair-setup, not
    pair-verify): what it answers says whether it takes a host dialling it."""
    hosts = [("LocalDevVPN peer", ctx.vpn_peer)]
    if ctx.vpn_peer != "10.7.0.1":
        hosts.append(("10.7.0.1", "10.7.0.1"))
    if ctx.ip:
        hosts.append(("Wi-Fi address", ctx.ip))
    hosts.append(("loopback", "127.0.0.1"))
    out = {"id": "device", "title": "The device's RemotePairing service", "results": []}
    for label, host in hosts:
        for port in ports:
            r = {"host": host, "label": label, "port": port, "result": ""}
            try:
                s = socket.create_connection((host, port), timeout=1.5)
            except OSError as e:
                r["result"] = err_text(e)
                out["results"].append(r)
                continue
            try:
                s.sendall(_frame({"request": {"_0": {"handshake": {"_0": {
                    "hostOptions": {"attemptPairVerify": False}, "wireProtocolVersion": 26}}}}}))
                reply = read_frame(s, 2.0)
                inner = (reply.get("message", {}).get("plain", {}).get("_0", {}).get("response", {})
                         .get("_1", {}).get("handshake", {}).get("_0", {}))
                r["result"] = "answered: " + json.dumps({k: inner.get(k) for k in
                                                         ("wireProtocolVersion", "deviceOptions", "peerDeviceInfo")
                                                         if k in inner} or reply)[:400]
                r["answered"] = True
            except (OSError, EOFError, ValueError) as e:
                r["result"] = "connected, no handshake answer: %s" % (err_text(e) if isinstance(e, OSError) else e)
            finally:
                s.close()
            out["results"].append(r)
    return out
