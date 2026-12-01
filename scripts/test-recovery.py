"""Exercise the actual ARM64 CLI, loopback page, cancellation and retry under qemu."""
import json
import os
from pathlib import Path
import plistlib
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from urllib.parse import urlparse
import zipfile


def fixture(path):
    bundles = {"": "com.kdt.livecontainer", "Frameworks/SideStoreApp.framework/": "com.SideStore.SideStore",
               "Frameworks/SideInstallerApp.framework/": "com.frizzlem.sideinstaller"}
    with zipfile.ZipFile(path, "w") as out:
        for folder, bundle in bundles.items():
            out.writestr("Payload/LiveContainer.app/" + folder + "Info.plist", plistlib.dumps({
                "CFBundleIdentifier": bundle, "CFBundleVersion": "1.2.3", "CFBundleShortVersionString": "1",
            }))


def api(url, action=None, **fields):
    endpoint = "api/state" if action is None else "api/action"
    data = None if action is None else json.dumps({"action": action, **fields}).encode()
    with urllib.request.urlopen(url + endpoint, data, timeout=3) as res:
        return json.load(res)


def web_run(cli, env):
    proc = subprocess.Popen([*cli, "--web", "--cellular"], env=env, text=True, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for line in proc.stdout:
            match = re.search(r"http://127\.0\.0\.1:\d+/[a-f0-9]+/", line)
            if match:
                break
        else:
            raise AssertionError("missing installation URL")
        url = match.group()
        with urllib.request.urlopen(url, timeout=3) as res:
            assert "三合一安装" in res.read().decode()
        for _ in range(40):
            q = api(url)["question"]
            if q: break
            time.sleep(.1)
        assert q and q["title"] == "连接本机设备" and q["options"] == ["已关闭蜂窝数据，继续"]
        assert "临时关闭蜂窝数据" in q["message"]
        assert not api(url, "catalog_refresh")["ok"]
        duplicate = subprocess.run([*cli, "--terminal"], env=env, input="q\n", text=True, capture_output=True, timeout=10)
        assert duplicate.returncode and "另一个 BariStore" in duplicate.stderr
        api(url, "close")
        for _ in range(40):
            if api(url)["task"]["done"]: break
            time.sleep(.05)
        api(url, "seen")
        assert proc.wait(timeout=8) != 0
        with socket.socket() as probe:
            assert probe.connect_ex(("127.0.0.1", urlparse(url).port)) != 0
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)


def terminal_interrupt(cli, env, stop_signal):
    proc = subprocess.Popen([*cli, "--terminal", "--cellular"], env=env, text=True,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        # Reading a whole choice line proves the process reached the prompt.
        for line in proc.stdout:
            if "已关闭蜂窝数据，继续" in line:
                break
        else:
            raise AssertionError("terminal did not reach the requested cellular step")
        time.sleep(.2)
        proc.send_signal(stop_signal)
        assert proc.wait(timeout=5) != 0, "Signal must cancel the installation"
        assert "已取消安装" in proc.stderr.read()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        proc.stdin.close()


def managed_update(binary, env):
    env = {**env, "BARISTORE_MANAGED_RECOVERY": "1"}
    result = subprocess.run(["qemu-aarch64", binary, "update"], env=env, text=True,
                            capture_output=True, timeout=5)
    assert result.returncode and "本地 ZIP 更新 BariStore" in result.stderr


def main():
    binary = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        ipa = base / "triple.ipa"
        fixture(ipa)
        env = {**os.environ, "HOME": tmp, "BARISTORE_HOME": str(base / "profile")}
        cli = ["qemu-aarch64", binary, "--home", str(base / ".siboot"), "--ipa", str(ipa)]
        subprocess.run([*cli, "--check-package"], env=env, check=True, timeout=10)
        missing_pair = subprocess.run([*cli, "--terminal", "--pairing-file", str(base / "missing.plist")],
                                      env=env, input="", text=True, capture_output=True, timeout=10)
        assert missing_pair.returncode and "missing.plist" in missing_pair.stderr
        assert "选择网络" not in missing_pair.stdout and "临时关闭蜂窝数据" not in missing_pair.stdout
        web_run(cli, env)
        for stop_signal in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            terminal_interrupt(cli, env, stop_signal)
        managed_update(binary, env)
        repeat = subprocess.run([*cli, "--terminal", "--cellular"], env=env, input="q\n", text=True, capture_output=True, timeout=10)
        assert repeat.returncode and "已取消安装" in repeat.stderr and "另一个 BariStore" not in repeat.stderr
        invalid = base/"wrong.ipa"
        invalid.write_bytes(b"not an IPA")
        bad = subprocess.run([*cli[:4], "--ipa", str(invalid), "--check-package"], env=env, capture_output=True, timeout=10)
        assert bad.returncode
        subprocess.run(["qemu-aarch64",binary,"refresh"],env=env,check=True,timeout=10)
        print("ARM64 package, direct local path, opt-in cellular step, cancellation, signals, released port, exclusion, retry and managed update verified")


if __name__ == "__main__":
    main()
