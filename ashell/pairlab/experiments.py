"""The catalogue: what the page lists. An experiment is a set of transports
(`transports.py`) that announce the pairable host; everything about the
announcement itself (its shape, which address the A record gives, how often it
is sent) is an option on top, the same for all of them. The catalogue follows
this device's addresses (a unicast per interface address)."""

from . import transports

GROUPS = [
    ("multicast", "Multicast",
     "What siboot, Open Minis and BariStore in rootshell do. rootshell has Apple's multicast entitlement; a-Shell "
     "does not, and iOS refuses these (EHOSTUNREACH on the device)."),
    ("broadcast", "Broadcast",
     "Broadcast to port 5353. The subnet's broadcast address gets through; the limited one does not."),
    ("unicast", "Unicast to this device",
     "The device is also the receiver: its mDNSResponder takes datagrams that reach port 5353, whoever sent them."),
    ("vpn", "Through LocalDevVPN",
     "LocalDevVPN hands a packet for 10.7.0.1 back to this device, so a datagram of ours arrives as if a host on the "
     "tunnel had sent it. LocalDevVPN must be connected."),
    ("reverse", "The other way round",
     "No announcement: this program dials the device's own pairing service and pairs as the controller."),
    ("system", "System Bonjour and raw IP", "Not datagrams on a UDP socket."),
    ("combined", "Combined", "Several ways at the same time."),
]


def catalogue(ctx):
    out = []
    for spec in transports.specs(ctx):
        out.append(dict(id=spec["id"], group=spec["group"], transports=[spec["id"]], title=spec["title"],
                        summary=spec["summary"]))
    out.append(dict(id="dnssd", group="system", transports=["dnssd"], title=transports.build("dnssd", ctx).title,
                    summary=transports.build("dnssd", ctx).summary))
    out.append(dict(id="rawip", group="system", transports=["rawip"], title="Raw IP socket to 224.0.0.251",
                    summary=transports.RawIp.summary))
    out.append(dict(id="dial", group="reverse", transports=[], mode="dial", title="Dial the device's pairing service",
                    summary="Connects to the RemotePairing service (49152) through LocalDevVPN's 10.7.0.1, the Wi-Fi "
                            "address and loopback, does the handshake and pair-setup M1 and logs what the device "
                            "answers. If it asks for a code, type the one the device shows (Options: PIN). Its "
                            "answer is also in the Probe tab."))
    ids = [s["id"] for s in transports.specs(ctx)]
    out.append(dict(id="shotgun-ent", group="combined", title="Everything that is not multicast",
                    summary="Every broadcast, unicast and LocalDevVPN transport at once, every round.",
                    transports=[i for i in ids if not i.startswith(("mc4", "mc6"))]))
    out.append(dict(id="shotgun", group="combined", title="Everything",
                    summary="Every transport that can run here, all at once: if any one gets through, the entry "
                            "shows.", transports=ids + ["dnssd"]))
    out.append(dict(id="listen", group="combined", title="Listen only (no announcement)", transports=[],
                    summary="Opens the pairing port and waits, announcing nothing: for an announcement made by "
                            "something else (the port is shown, and fixed with the Port option)."))
    order = {g[0]: i for i, g in enumerate(GROUPS)}
    out.sort(key=lambda e: order[e["group"]])
    return out


def get(ctx, experiment_id):
    for e in catalogue(ctx):
        if e["id"] == experiment_id:
            return e
    raise KeyError(experiment_id)
