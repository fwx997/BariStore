"""What this device's network looks like from inside a-Shell: its interfaces
and addresses (from `ifconfig`, which a-Shell has, or sockets), the Wi-Fi
IPv4 address the announcement's A record needs, and LocalDevVPN's tunnel."""

import os
import re
import socket
import subprocess
import tempfile

VPN_PEER = "10.7.0.1"


def _hwassist_split(text):
    """Some ifconfig builds leave out the line break after `hwassist=…<…>`
    (rootshell's does): split such lines again."""
    lines = []
    for line in text.splitlines():
        while True:
            at = line.find("hwassist=")
            end = line.find(">", at) + 1 if at >= 0 else 0
            if at < 0 or end == 0 or end >= len(line):
                break
            lines.append(line[:end])
            line = line[end:]
        lines.append(line)
    return lines


def parse_ifconfig(text):
    """[{name, flags, inet: [{addr, peer, mask, broadcast}], inet6: [addr]}]"""
    ifaces = []
    cur = None
    for line in _hwassist_split(text):
        if line and not line[0].isspace():
            m = re.match(r"([\w.\-]+):\s*flags=\w+<([^>]*)>", line)
            if m:
                cur = {"name": m.group(1), "flags": m.group(2).split(","), "inet": [], "inet6": []}
                ifaces.append(cur)
            continue
        if cur is None:
            continue
        words = line.split()
        if not words:
            continue
        if words[0] == "inet" and len(words) > 1:
            entry = {"addr": words[1], "peer": None, "mask": None, "broadcast": None}
            if "-->" in words:
                entry["peer"] = words[words.index("-->") + 1]
            if "netmask" in words:
                mask = words[words.index("netmask") + 1]
                try:
                    entry["mask"] = socket.inet_ntoa(int(mask, 16).to_bytes(4, "big")) if mask.startswith("0x") else mask
                except (ValueError, OSError):
                    pass
            if "broadcast" in words:
                entry["broadcast"] = words[words.index("broadcast") + 1]
            cur["inet"].append(entry)
        elif words[0] == "inet6" and len(words) > 1:
            cur["inet6"].append(words[1])
    return ifaces


def run_ifconfig():
    """ifconfig's output, however this Python can run a-Shell's command."""
    attempts = []
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=10).stdout
        if out.strip():
            return out, "subprocess"
    except Exception as e:
        attempts.append("subprocess: %s" % e)
    try:
        with os.popen("ifconfig") as p:
            out = p.read()
        if out.strip():
            return out, "os.popen"
    except Exception as e:
        attempts.append("os.popen: %s" % e)
    try:
        path = os.path.join(tempfile.gettempdir(), "baristore-lab-ifconfig.txt")
        os.system("ifconfig > '%s'" % path)
        with open(path) as f:
            out = f.read()
        if out.strip():
            return out, "os.system"
    except Exception as e:
        attempts.append("os.system: %s" % e)
    return "", "; ".join(attempts) or "no output"


def _link_local(addr):
    return addr.startswith("169.254.") or addr.startswith("127.")


def _prefix_len(mask):
    try:
        return bin(int.from_bytes(socket.inet_aton(mask), "big")).count("1")
    except OSError:
        return 24


def _broadcast(addr, mask):
    try:
        a = int.from_bytes(socket.inet_aton(addr), "big")
        m = int.from_bytes(socket.inet_aton(mask), "big")
        return socket.inet_ntoa((a | (~m & 0xFFFFFFFF)).to_bytes(4, "big"))
    except OSError:
        return None


def route_address():
    """The address the system would send from towards the local network: a UDP
    connect sends nothing."""
    for target in ("192.168.1.1", "10.255.255.255", "172.16.0.1"):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((target, 9))
            addr = s.getsockname()[0]
            s.close()
            if addr != "0.0.0.0" and not _link_local(addr):
                return addr
        except OSError:
            pass
    return None


def discover():
    """A dict: interfaces, wifi {iface, addr, mask, broadcast, ifindex}, vpn
    {iface, addr, peer} (LocalDevVPN), v6 (en0's link-local), how."""
    text, how = run_ifconfig()
    ifaces = parse_ifconfig(text) if text else []
    info = {"how": how, "interfaces": ifaces, "wifi": None, "vpn": None, "v6": None, "route": route_address()}
    for i in ifaces:
        for e in i["inet"]:
            if _link_local(e["addr"]):
                continue
            if i["name"].startswith(("utun", "ipsec")):
                if e["peer"] == VPN_PEER or e["addr"].startswith("10.7.0."):
                    info["vpn"] = {"iface": i["name"], "addr": e["addr"], "peer": e["peer"] or VPN_PEER}
                continue
            if i["name"].startswith("pdp_ip") or i["name"] == "lo0":
                continue
            if info["wifi"] is None or i["name"] == "en0":
                mask = e["mask"] or "255.255.255.0"
                info["wifi"] = {"iface": i["name"], "addr": e["addr"], "mask": mask,
                                "broadcast": e["broadcast"] or _broadcast(e["addr"], mask)}
        if i["name"] == "en0" and info["v6"] is None:
            for a in i["inet6"]:
                if a.lower().startswith("fe80"):
                    info["v6"] = a.split("%")[0]
    if info["wifi"] is None and info["route"] and not info["route"].startswith("10.7."):
        info["wifi"] = {"iface": "?", "addr": info["route"], "mask": "255.255.255.0",
                        "broadcast": _broadcast(info["route"], "255.255.255.0")}
        info["how"] += " + route"
    if info["wifi"]:
        try:
            info["wifi"]["ifindex"] = socket.if_nametoindex(info["wifi"]["iface"])
        except (OSError, ValueError, AttributeError):
            info["wifi"]["ifindex"] = 0
    return info


def hostname():
    try:
        return socket.gethostname()
    except OSError:
        return ""
