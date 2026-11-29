"""The system's own Bonjour: DNSServiceRegister through ctypes.

Everything else here is a raw datagram. This asks mDNSResponder itself to
publish `_remotepairing-pairable-host._tcp`, the way NSNetService and
NWListener do, which would need no entitlement. iOS 14+ answers
kDNSServiceErr_PolicyDenied (-65570) to a service type the app's Info.plist
does not list under NSBonjourServices, and a-Shell's lists none: this is here
to confirm that on a device (and to work if a-Shell ever lists it)."""

import select
import socket
import time

from . import mdns
from .transports import Stats, Transport

ERRORS = {
    0: "no error", -65537: "Unknown", -65538: "NoSuchName", -65539: "NoMemory", -65540: "BadParam",
    -65541: "BadReference", -65542: "BadState", -65543: "BadFlags", -65544: "Unsupported",
    -65545: "NotInitialized", -65547: "AlreadyRegistered", -65548: "NameConflict", -65549: "Invalid",
    -65550: "Firewall", -65551: "Incompatible", -65552: "BadInterfaceIndex", -65553: "Refused",
    -65555: "NoAuth", -65563: "ServiceNotRunning", -65569: "DefunctConnection",
    -65570: "PolicyDenied (the app's Info.plist lists no NSBonjourServices for this type)",
    -65571: "NotPermitted",
}


def _lib():
    import ctypes
    for opener in (lambda: ctypes.CDLL(None), lambda: ctypes.CDLL("/usr/lib/libSystem.B.dylib")):
        try:
            lib = opener()
            lib.DNSServiceRegister
            return ctypes, lib
        except (OSError, AttributeError):
            continue
    return ctypes, None


class DnsSd(Transport):
    id = "dnssd"
    title = "System Bonjour (DNSServiceRegister)"
    summary = ("Asks mDNSResponder to publish the service itself, through ctypes. No datagram of ours is involved; "
               "iOS refuses it (PolicyDenied) unless the app lists the service type in NSBonjourServices.")

    def __init__(self, ctx):
        super().__init__(ctx)
        self.ref = None
        self.result = None
        self._cb = None
        self._ctypes = None
        self._lib = None

    def available(self):
        try:
            import ctypes  # noqa: F401
        except ImportError:
            return "this Python has no ctypes"
        ctypes_, lib = _lib()
        if lib is None:
            return "DNSServiceRegister was not found (no dns_sd in this process)"
        return None

    def target(self):
        return "mDNSResponder (system Bonjour)"

    def open(self):
        self.opened = True

    def _register(self, announcement):
        ctypes, lib = _lib()
        self._ctypes, self._lib = ctypes, lib
        c = ctypes
        callback_type = c.CFUNCTYPE(None, c.c_void_p, c.c_uint32, c.c_int32, c.c_char_p, c.c_char_p, c.c_char_p,
                                    c.c_void_p)

        def callback(ref, flags, error, name, regtype, domain, context):
            self.result = (error, (name or b"").decode(), (regtype or b"").decode(), (domain or b"").decode())

        self._cb = callback_type(callback)
        lib.DNSServiceRegister.argtypes = [c.POINTER(c.c_void_p), c.c_uint32, c.c_uint32, c.c_char_p, c.c_char_p,
                                           c.c_char_p, c.c_char_p, c.c_uint16, c.c_uint16, c.c_char_p,
                                           callback_type, c.c_void_p]
        lib.DNSServiceRegister.restype = c.c_int32
        lib.DNSServiceRefSockFD.argtypes = [c.c_void_p]
        lib.DNSServiceRefSockFD.restype = c.c_int
        lib.DNSServiceProcessResult.argtypes = [c.c_void_p]
        lib.DNSServiceProcessResult.restype = c.c_int32
        lib.DNSServiceRefDeallocate.argtypes = [c.c_void_p]
        txt = b""
        for k, v in announcement.txt:
            entry = ("%s=%s" % (k, v)).encode()[:255]
            txt += bytes((len(entry),)) + entry
        ref = c.c_void_p()
        regtype = announcement.service[:-len(".local")] if announcement.service.endswith(".local") else \
            announcement.service
        err = lib.DNSServiceRegister(c.byref(ref), 0, 0, announcement.instance.encode(), regtype.encode(), None,
                                     None, socket.htons(announcement.port), len(txt), txt, self._cb, None)
        if err:
            return ERRORS.get(err, "error %d" % err)
        self.ref = ref
        return None

    def announce(self, announcement, shape, ttl=mdns.TTL):
        if self.ref is None:
            error = self._register(announcement)
            if error:
                self.stats.fail(error)
                return error
        return self._process(0.5)

    def _process(self, timeout):
        """Lets the system report the registration's outcome."""
        lib = self._lib
        fd = lib.DNSServiceRefSockFD(self.ref)
        end = time.time() + timeout
        while self.result is None and time.time() < end:
            if select.select([fd], [], [], max(0.0, end - time.time()))[0]:
                lib.DNSServiceProcessResult(self.ref)
        if self.result is None:
            return None  # no answer yet: registered, waiting
        error = self.result[0]
        if error:
            text = ERRORS.get(error, "error %d" % error)
            self.stats.fail(text)
            return text
        if not self.stats.sent:
            self.stats.ok()
            self.stats.rx_last = "registered as %s.%s%s" % (self.result[1], self.result[2], self.result[3])
        return None

    def poll(self, announcement, shape, timeout=0.0):
        if self.ref is not None and self.result is None:
            self._process(max(timeout, 0.01))
        return []

    def probe(self, timeout=1.5):
        result = {"id": self.id, "title": self.title, "target": self.target(), "send": None,
                  "replies": 0, "echo": 0, "reply": "", "ms": None}
        why = self.available()
        if why:
            result["send"] = "n/a: " + why
            return result
        probe = mdns.Announcement("_remotepairing-pairable-host._tcp.local", "baristore-probe", "x.local", [], 49999,
                                  [("name", "probe")])
        error = self.announce(probe, "classic")
        for _ in range(int(timeout / 0.25)):
            if error or self.result is not None:
                break
            error = self._process(0.25)
        if error:
            result["send"] = error
        elif self.result is not None:
            result["send"] = "ok"
            result["reply"] = "registered as %s.%s%s" % self.result[1:]
        else:
            result["send"] = "no answer from mDNSResponder"
        self.close()
        return result

    def close(self, announcement=None, shape="classic"):
        if self.ref is not None and self._lib is not None:
            try:
                self._lib.DNSServiceRefDeallocate(self.ref)
            except Exception:
                pass
            self.ref = None
        self.result = None
        self.opened = False
