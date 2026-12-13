#!/bin/sh
# NetPanel installer — copies files into the user's home directory.
#
#   ./install.sh                  # panel only
#   ./install.sh --with-collector # panel + daily per-app collector service
#
# The collector needs a root systemd service (nethogs requires packet capture
# privileges). That step asks for the sudo password once.
set -eu

SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PREFIX="${NETPANEL_PREFIX:-$HOME/.local/share/netpanel}"
BIN_DIR="$HOME/.local/bin"
COLLECTOR_DIR="/usr/local/lib/netpanel"
COLLECTOR_DB_DIR="/var/lib/netpanel"
COLLECTOR_USER="${SUDO_USER:-$USER}"
COLLECTOR_GROUP=$(id -gn "$COLLECTOR_USER")

mkdir -p "$PREFIX" "$BIN_DIR"
install -m 0644 "$SRC/netpanel.py" "$PREFIX/netpanel.py"
install -m 0644 "$SRC/netpanel_collector.py" "$PREFIX/netpanel_collector.py"

cat > "$BIN_DIR/netpanel" <<EOF
#!/bin/sh
exec python3 "$PREFIX/netpanel.py" "\$@"
EOF
chmod 755 "$BIN_DIR/netpanel"

echo "NetPanel installed: $BIN_DIR/netpanel"
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "Note: $BIN_DIR is not in PATH; add it to your shell profile." ;;
esac

if [ "${1:-}" = "--with-collector" ]; then
  echo "Installing collector service (sudo password required)..."
  # The collector runs as root, so it must live in a root-owned directory.
  # Installing it under $HOME would let the desktop user replace code that
  # root later executes (local privilege escalation).
  sudo install -d -m 0755 -o root -g root "$COLLECTOR_DIR"
  sudo install -m 0644 -o root -g root "$SRC/netpanel.py" \
    "$COLLECTOR_DIR/netpanel.py"
  sudo install -m 0644 -o root -g root "$SRC/netpanel_collector.py" \
    "$COLLECTOR_DIR/netpanel_collector.py"

  # Create the database as the desktop user so the panel can read it, while
  # the root collector can still write to it. No other local user can read it.
  # Never overwrite an existing database on reinstall.
  sudo install -d -m 0700 -o "$COLLECTOR_USER" -g "$COLLECTOR_GROUP" \
    "$COLLECTOR_DB_DIR"
  if ! sudo test -f "$COLLECTOR_DB_DIR/usage.db"; then
    sudo install -m 0600 -o "$COLLECTOR_USER" -g "$COLLECTOR_GROUP" \
      /dev/null "$COLLECTOR_DB_DIR/usage.db"
  fi
  sudo chown "$COLLECTOR_USER:$COLLECTOR_GROUP" "$COLLECTOR_DB_DIR/usage.db"
  sudo chmod 0600 "$COLLECTOR_DB_DIR/usage.db"

  sudo install -m 0644 -o root -g root "$SRC/netpanel-collector.service" \
    /etc/systemd/system/netpanel-collector.service
  sudo systemctl daemon-reload
  sudo systemctl enable --now netpanel-collector.service
  echo "Collector enabled: sudo systemctl status netpanel-collector"
fi
