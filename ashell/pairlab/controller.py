"""Pairing the other way round: this program dials the device's RemotePairing
service (through LocalDevVPN's 10.7.0.1, the Wi-Fi address or loopback) and
does pair-setup as the controller, the side that types the code. Needs no
announcement at all. Whether the device takes it, and where its code is shown,
is what the experiment finds out: every step it answers is logged."""

import base64
import json
import os
import socket

from . import crypto, diag, opack, srp, tlv8
from .identity import MODEL, WIRE_VERSION, Peer
from .transports import err_text


class DialError(Exception):
    pass


class Controller:
    def __init__(self, identity, name, log):
        self.identity, self.name, self.log = identity, name, log
        self.sock = None
        self.seq = 0

    def connect(self, hosts, port):
        last = "no address to try"
        for host in hosts:
            try:
                self.sock = socket.create_connection((host, port), timeout=3)
                self.log("connected to %s:%d" % (host, port))
                return host
            except OSError as e:
                last = "%s:%d: %s" % (host, port, err_text(e))
                self.log("cannot connect: " + last)
        raise DialError(last)

    def _send(self, value):
        self.sock.sendall(diag._frame(value, self.seq))
        self.seq += 1

    def _recv(self, timeout=15):
        try:
            return diag.read_frame(self.sock, timeout)["message"]["plain"]["_0"]
        except (OSError, EOFError, ValueError, KeyError) as e:
            raise DialError("no answer: %s" % (err_text(e) if isinstance(e, OSError) else e))

    def _send_tlv(self, entries):
        self._send({"event": {"_0": {"pairingData": {"_0": {
            "data": base64.b64encode(tlv8.encode(entries)).decode(), "startNewSession": True,
            "kind": "setupManualPairing"}}}}})

    def _recv_tlv(self, timeout=15):
        msg = self._recv(timeout)
        event = (msg.get("event") or {}).get("_0") if isinstance(msg, dict) else None
        data = ((event or {}).get("pairingData") or {}).get("_0", {}).get("data") if isinstance(event, dict) else None
        if not isinstance(data, str):
            raise DialError("expected pairing data, got %s" % json.dumps(msg)[:300])
        return tlv8.decode(base64.b64decode(data))

    def handshake(self):
        self._send({"request": {"_0": {"handshake": {"_0": {
            "hostOptions": {"attemptPairVerify": False}, "wireProtocolVersion": WIRE_VERSION}}}}})
        reply = self._recv(8)
        inner = (reply.get("response", {}).get("_1", {}).get("handshake", {}).get("_0", {})
                 if isinstance(reply, dict) else {})
        self.log("handshake answer: %s" % json.dumps(inner or reply)[:500])
        return inner

    def start(self):
        """Handshake and M1; returns M2's (salt, B) or raises with what the device said."""
        self.handshake()
        self._send_tlv([(tlv8.STATE, b"\x01"), (tlv8.METHOD, b"\x00")])
        m2 = self._recv_tlv()
        if tlv8.ERROR in m2:
            raise DialError("the device refused pair-setup (TLV error %s)" % m2[tlv8.ERROR].hex())
        if tlv8.SALT not in m2 or tlv8.PUBLIC_KEY not in m2:
            raise DialError("M2 without a salt or key: %s" % {k: v.hex()[:20] for k, v in m2.items()})
        self.log("M2 received: the device wants a code")
        return m2[tlv8.SALT], m2[tlv8.PUBLIC_KEY]

    def finish(self, code, salt, big_b):
        x = srp.x_with_user(salt, b"Pair-Setup", code.encode())
        client = srp.Client()
        session = client.process(b"Pair-Setup", salt, big_b, x)
        self._send_tlv([(tlv8.STATE, b"\x03"), (tlv8.PUBLIC_KEY, client.public()),
                        (tlv8.PROOF, session.client_proof)])
        m4 = self._recv_tlv()
        if tlv8.ERROR in m4:
            raise DialError("wrong code (TLV error %s)" % m4[tlv8.ERROR].hex())
        if not srp.same(m4.get(tlv8.PROOF, b""), session.server_proof):
            raise DialError("the device's proof does not verify")
        key = crypto.hkdf_sha512(session.key, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
        device_x = crypto.hkdf_sha512(session.key, b"Pair-Setup-Controller-Sign-Salt",
                                      b"Pair-Setup-Controller-Sign-Info")
        ident = self.identity.identifier.encode()
        public = self.identity.public_key()
        info = opack.encode({"altIRK": self.identity.alt_irk, "name": self.name, "model": MODEL,
                             "accountID": self.identity.identifier, "remotepairing_udid": ""})
        plain = tlv8.encode([(tlv8.IDENTIFIER, ident), (tlv8.PUBLIC_KEY, public),
                             (tlv8.SIGNATURE, self.identity.sign(device_x + ident + public)), (tlv8.INFO, info)])
        self._send_tlv([(tlv8.STATE, b"\x05"),
                        (tlv8.ENCRYPTED_DATA, crypto.chacha_encrypt(key, b"\0\0\0\0PS-Msg05", plain))])
        m6 = self._recv_tlv()
        if tlv8.ENCRYPTED_DATA not in m6:
            raise DialError("M6 without data: %s" % {k: v.hex()[:20] for k, v in m6.items()})
        opened = tlv8.decode(crypto.chacha_decrypt(key, b"\0\0\0\0PS-Msg06", m6[tlv8.ENCRYPTED_DATA]))
        try:
            peer_info = opack.decode(opened[tlv8.INFO]) if tlv8.INFO in opened else {}
        except ValueError:
            peer_info = {}
        text = lambda k: peer_info.get(k) if isinstance(peer_info.get(k), str) else ""
        irk = peer_info.get("altIRK")
        return Peer(udid=text("remotepairing_udid"), identifier=opened.get(tlv8.IDENTIFIER, b"").decode(),
                    name=text("name"), model=text("model"), alt_irk=irk if isinstance(irk, bytes) else b"",
                    public_key=opened.get(tlv8.PUBLIC_KEY, b""))

    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None
