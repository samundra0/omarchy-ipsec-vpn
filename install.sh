#!/bin/sh
# Install Swanlink, the IPsec VPN terminal app: Arch, Debian/Ubuntu, and the RHEL
# family (RHEL, CentOS Stream, AlmaLinux, Rocky). On Omarchy, use the bar
# plugin instead (`omarchy plugin add`).
#
# The program goes to ~/.local/share/ipsec-vpn/app (its data dir keeps the
# name from before the rename) and the command to ~/.local/bin/swanlink; nothing outside your home changes until setup
# runs, and `swanlink uninstall` removes all of it again.
#
# Usage: ./install.sh [--no-setup]
set -eu
SRC="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}/ipsec-vpn"
APP="$DATA/app"
BIN="$HOME/.local/bin"

command -v python3 >/dev/null 2>&1 || {
  echo "Swanlink needs python3. Install it with your package manager first."; exit 1; }
python3 -c 'import sys, curses; sys.exit(sys.version_info < (3, 8))' 2>/dev/null || {
  echo "Swanlink needs Python 3.8 or newer with the curses module."; exit 1; }

# A fresh copy each time, so files removed upstream do not linger.
rm -rf "$APP.new"
mkdir -p "$APP.new" "$BIN"
cp -R "$SRC/ipsecctl" "$SRC/manifest.json" "$SRC/tui" "$SRC/system" "$SRC/extras" "$SRC/LICENSE" "$APP.new/"
find "$APP.new" -name __pycache__ -prune -exec rm -rf {} +
rm -rf "$APP"
mv "$APP.new" "$APP"
chmod +x "$APP/ipsecctl" "$APP/tui/swanlink" "$APP"/extras/strongswan/build*
ln -sfn "$APP/tui/swanlink" "$BIN/swanlink"

echo "Installed Swanlink to $APP"
echo "Command: $BIN/swanlink"
case ":$PATH:" in
  *":$BIN:"*) ;;
  *) echo "Note: $BIN is not on your PATH; add it, or run $BIN/swanlink" ;;
esac

if [ "${1:-}" != "--no-setup" ] && [ -t 0 ]; then
  printf '\nRun setup now (installs strongSwan with the two-factor patch, asks for sudo)? [Y/n] '
  read -r answer
  case "$answer" in
    n|N|no|No) echo "Later: swanlink setup" ;;
    *) exec "$BIN/swanlink" setup ;;
  esac
fi
