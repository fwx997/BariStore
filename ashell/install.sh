#!/bin/sh
# BariStore Pairing Lab for a-Shell:
#   curl -fsSL https://raw.githubusercontent.com/barismd/BariStore/backup/ashell/install.sh | sh
# Downloads the lab into Documents/BariStore, adds the `baristore-lab` alias to
# Documents/.profile and starts it. Run the line again to update.
# (a-Shell's `sh` without -c is dash, so a piped script runs as it is.
# No `exit` here: in a-Shell it could close the window.)

BASE="${LAB_BASE:-https://raw.githubusercontent.com/barismd/BariStore/backup/ashell}"

# In a-Shell $HOME is the app's container, which is read-only: only Documents
# (where the terminal starts), Library and tmp can be written.
DIR=""
for base in "$LAB_DIR" "$HOME/Documents" "$PWD"; do
  [ -n "$base" ] || continue
  if [ -z "$DIR" ] && mkdir -p "$base/BariStore/pairlab" "$base/BariStore/data" 2>/dev/null; then
    DIR="$base/BariStore"
  fi
done
FILES="lab.py pairlab/__init__.py pairlab/tlv8.py pairlab/opack.py pairlab/siphash.py pairlab/crypto.py
pairlab/srp.py pairlab/identity.py pairlab/pairing.py pairlab/mdns.py pairlab/netinfo.py pairlab/transports.py
pairlab/dnssd.py pairlab/diag.py pairlab/controller.py pairlab/experiments.py pairlab/hls.py pairlab/display.py pairlab/core.py pairlab/server.py
pairlab/ui.html"

ok=1
if [ -z "$DIR" ]; then
  echo "No writable folder found: cd Documents and run the line again."
  ok=0
else
  echo "BariStore Pairing Lab: downloading into $DIR"
fi
for f in $FILES; do
  [ "$ok" = 1 ] || break
  if curl -fsSL -o "$DIR/$f" "$BASE/$f"; then
    :
  else
    echo "could not download $f"
    ok=0
  fi
done

if [ "$ok" = 1 ]; then
  PROFILE="$HOME/Documents/.profile"
  [ -d "$HOME/Documents" ] || PROFILE="$HOME/.profile"
  if ! grep -q 'baristore-lab' "$PROFILE" 2>/dev/null; then
    echo "alias baristore-lab='python3 $DIR/lab.py'" >> "$PROFILE" 2>/dev/null
  fi
  echo "Installed in $DIR. Next time: baristore-lab (or: python3 $DIR/lab.py)"
  if [ -z "$LAB_NO_RUN" ]; then
    cd "$DIR" && python3 lab.py < /dev/null
  fi
else
  echo "Not installed: check the connection and run the line again."
fi
