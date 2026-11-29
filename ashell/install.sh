#!/bin/sh
# BariStore Pairing Lab for a-Shell:
#   curl -fsSL https://raw.githubusercontent.com/barismd/BariStore/backup/ashell/install.sh | sh
# Downloads the lab into ~/baristore-lab, adds the `baristore-lab` alias to
# ~/.profile and starts it. Run the line again to update.
# (a-Shell's `sh` without -c is dash, so a piped script runs as it is.
# No `exit` here: in a-Shell it could close the window.)

BASE="${LAB_BASE:-https://raw.githubusercontent.com/barismd/BariStore/backup/ashell}"
DIR="$HOME/baristore-lab"
FILES="lab.py pairlab/__init__.py pairlab/tlv8.py pairlab/opack.py pairlab/siphash.py pairlab/crypto.py
pairlab/srp.py pairlab/identity.py pairlab/pairing.py pairlab/mdns.py pairlab/netinfo.py pairlab/transports.py
pairlab/dnssd.py pairlab/experiments.py pairlab/hls.py pairlab/display.py pairlab/core.py pairlab/server.py
pairlab/ui.html"

echo "BariStore Pairing Lab: downloading into $DIR"
mkdir -p "$DIR/pairlab" "$DIR/data"
ok=1
for f in $FILES; do
  if curl -fsSL -o "$DIR/$f" "$BASE/$f"; then
    :
  else
    echo "could not download $f"
    ok=0
  fi
done

if [ "$ok" = 1 ]; then
  if ! grep -q 'baristore-lab' "$HOME/.profile" 2>/dev/null; then
    echo "alias baristore-lab='python3 \$HOME/baristore-lab/lab.py'" >> "$HOME/.profile"
  fi
  echo "Installed. Next time: baristore-lab (or: python3 ~/baristore-lab/lab.py)"
  if [ -z "$LAB_NO_RUN" ]; then
    cd "$DIR" && python3 lab.py < /dev/null
  fi
else
  echo "Not installed: check the connection and run the line again."
fi
