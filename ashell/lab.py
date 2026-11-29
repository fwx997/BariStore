"""BariStore Pairing Lab, for a-Shell: python3 lab.py [--port N] [--browser internal|safari|none]

Starts the page on 127.0.0.1, opens it, and runs until Quit on the page or
Ctrl-C. Everything it keeps is in the data folder next to it."""

import argparse
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pairlab import VERSION, core, server  # noqa: E402


def open_page(url, browser):
    if browser == "none":
        return
    command = "internalbrowser" if browser == "internal" else "openurl"
    try:
        os.system('%s "%s"' % (command, url))
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--browser", choices=("internal", "safari", "none"),
                    default=os.environ.get("LAB_BROWSER", "internal"))
    args = ap.parse_args()
    lab = core.Lab()
    srv = server.Server(lab, args.port)
    lab.server_port = srv.port
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d/" % srv.port
    print("BariStore Pairing Lab %s" % VERSION)
    print("Page: %s" % url)
    print("Data: %s" % lab.dir)
    print("Ctrl-C or Quit on the page ends it.")
    sys.stdout.flush()
    open_page(url, args.browser)
    lab.probe()
    try:
        while not srv.quit.is_set():
            time.sleep(0.3)
    except KeyboardInterrupt:
        pass
    lab.stop()
    lab.pip.stop()
    srv.shutdown()
    print("Lab ended.")


if __name__ == "__main__":
    main()
