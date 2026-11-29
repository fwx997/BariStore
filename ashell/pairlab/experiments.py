"""The catalogue: what the page lists. An experiment is a set of transports
(`transports.py`) that announce the pairable host; everything about the
announcement itself (its shape, which address the A record gives, how often it
is sent) is an option on top, the same for all of them."""

from . import transports

GROUPS = [
    ("multicast", "Multicast",
     "What siboot, Open Minis and BariStore in rootshell do. rootshell has Apple's multicast entitlement; a-Shell "
     "does not, so iOS may refuse these (the page shows the error)."),
    ("broadcast", "Broadcast",
     "Broadcast to port 5353. a-Shell's own `wol` command sends broadcast, so it may be allowed with Local Network "
     "access alone."),
    ("unicast", "Unicast to this device",
     "The device is also the receiver: its mDNSResponder takes responses that reach port 5353, whoever sent them."),
    ("vpn", "Through LocalDevVPN",
     "LocalDevVPN hands a packet for 10.7.0.1 back to this device, so a datagram of ours arrives as if a host on the "
     "tunnel had sent it. LocalDevVPN must be connected."),
    ("system", "System Bonjour and raw IP", "Not datagrams on a UDP socket."),
    ("combined", "Combined", "Several ways at the same time."),
]

_EXTRA = [
    dict(id="dnssd", group="system", transports=["dnssd"], title=transports.build("dnssd", None).title,
         summary=transports.build("dnssd", None).summary),
    dict(id="rawip", group="system", transports=["rawip"], title="Raw IP socket to 224.0.0.251",
         summary=transports.RawIp.summary),
    dict(id="shotgun-ent", group="combined", title="Everything that needs no entitlement",
         summary="Broadcast, unicast to this device and through LocalDevVPN, all at once, every round.",
         transports=["bc-limited", "bc-subnet", "uni-wifi", "uni-lo", "vpn", "vpn-5353", "uni-wifi-5353"]),
    dict(id="shotgun", group="combined", title="Everything",
         summary="Every transport above that can run here, all at once: if any one gets through, the entry shows.",
         transports=[i for i in transports.all_ids() if i != "rawip"]),
    dict(id="listen", group="combined", title="Listen only (no announcement)", transports=[],
         summary="Opens the pairing port and waits, announcing nothing: for an announcement made by something else "
                 "(the port is shown, and fixed with the Port option)."),
]


def catalogue():
    out = []
    group_of = {"mc4": "multicast", "mc4-bound": "multicast", "mc4-boundif": "multicast", "mc6": "multicast",
                "bc-limited": "broadcast", "bc-subnet": "broadcast", "bc-5353": "broadcast",
                "uni-wifi": "unicast", "uni-wifi-5353": "unicast", "uni-lo": "unicast", "uni6": "unicast",
                "vpn": "vpn", "vpn-5353": "vpn"}
    for spec in transports.UDP_SPECS:
        out.append(dict(id=spec["id"], group=group_of[spec["id"]], transports=[spec["id"]], title=spec["title"],
                        summary=spec["summary"]))
    out.extend(_EXTRA)
    order = {g[0]: i for i, g in enumerate(GROUPS)}
    out.sort(key=lambda e: order[e["group"]])
    return out


def get(experiment_id):
    for e in catalogue():
        if e["id"] == experiment_id:
            return e
    raise KeyError(experiment_id)
