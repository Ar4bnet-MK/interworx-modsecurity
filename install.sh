#!/bin/bash
# Install InterWorx ModSecurity plugin + configure/integrate ModSecurity.
# Optionally install Fail2Ban plugin too for maximum security (WAF → ban).
#
# Usage:
#   ./install.sh [fresh|adopt|plugin-only|stack] [--with-fail2ban [/path/to/fail2ban-package-dir]]
#
#   stack              = fresh ModSecurity + fresh Fail2Ban (recommended)
#   fresh --with-fail2ban = same as stack when Fail2Ban package dir is found
#
# Run as root on an InterWorx server.
set -euo pipefail

if [[ $(id -u) -ne 0 ]]; then
  echo "Run as root" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLUGIN_SRC="$ROOT_DIR/plugin"
PLUGIN_DST="/usr/local/interworx/plugins/modsecurity"

MODE="fresh"
WITH_F2B=0
F2B_PKG_DIR=""

usage() {
  echo "Usage: $0 [fresh|adopt|plugin-only|stack] [--with-fail2ban [FAIL2BAN_PKG_DIR]]" >&2
  echo "  stack / --with-fail2ban  also install+configure Fail2Ban plugin (max security)" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    fresh|adopt|plugin-only|stack)
      MODE="$1"
      shift
      ;;
    --with-fail2ban)
      WITH_F2B=1
      shift
      if [[ $# -gt 0 && "$1" != -* ]]; then
        F2B_PKG_DIR="$1"
        shift
      fi
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      ;;
  esac
done

if [[ "$MODE" == "stack" ]]; then
  MODE="fresh"
  WITH_F2B=1
fi

if [[ ! -d /usr/local/interworx ]]; then
  echo "InterWorx not found at /usr/local/interworx" >&2
  exit 1
fi
if [[ ! -d "$PLUGIN_SRC" ]]; then
  echo "Missing plugin/ directory next to install.sh" >&2
  exit 1
fi

find_fail2ban_pkg() {
  local cand
  if [[ -n "$F2B_PKG_DIR" && -d "$F2B_PKG_DIR/plugin" && -f "$F2B_PKG_DIR/install.sh" ]]; then
    echo "$F2B_PKG_DIR"
    return 0
  fi
  for cand in \
    "$ROOT_DIR/../interworx-fail2ban-0.4.3" \
    "$ROOT_DIR/../interworx-fail2ban-0.4.2" \
    "$ROOT_DIR/../interworx-fail2ban-0.3.0" \
    "/root/iworx-fail2ban-release/interworx-fail2ban-0.4.3" \
    "/root/iworx-fail2ban-release/interworx-fail2ban-0.4.2" \
    "/root/iworx-fail2ban-release/interworx-fail2ban-0.3.0"
  do
    if [[ -d "$cand/plugin" && -f "$cand/install.sh" ]]; then
      echo "$cand"
      return 0
    fi
  done
  # unpacked next to this tarball extract
  for cand in "$ROOT_DIR"/../interworx-fail2ban-*/; do
    if [[ -d "${cand}plugin" && -f "${cand}install.sh" ]]; then
      echo "${cand%/}"
      return 0
    fi
  done
  return 1
}

echo "==> Installing ModSecurity plugin to $PLUGIN_DST"
mkdir -p "$PLUGIN_DST"
rsync -a --delete \
  --exclude '.git' \
  --exclude 'var/*' \
  "$PLUGIN_SRC/" "$PLUGIN_DST/"
mkdir -p "$PLUGIN_DST/var"
touch "$PLUGIN_DST/var/.gitkeep"
chown -R iworx:iworx "$PLUGIN_DST"
chown root:root "$PLUGIN_DST/bin/modsec-priv"
chmod 755 "$PLUGIN_DST/bin/modsec-priv" "$PLUGIN_DST/bin/modsec-ctl" \
  "$PLUGIN_DST/bin/smoke-test.sh" 2>/dev/null || true

echo "==> Installing MK branded security blocked page (403/406/429/503)"
bash "$ROOT_DIR/share/install-blocked-page.sh" "$ROOT_DIR/share/blocked.html"

echo "==> Enabling ModSecurity plugin in NodeWorx"
if [[ -x /home/interworx/bin/nodeworx.pex ]]; then
  /home/interworx/bin/nodeworx.pex -u -n -c Plugins -a edit --plugin_name modsecurity --status 1 || true
else
  echo "WARNING: nodeworx.pex not found; enable plugin manually in NodeWorx → Plugins"
fi

if [[ "$MODE" == "plugin-only" ]]; then
  echo "==> plugin-only: skipping ModSecurity package/configure"
else
  echo "==> Running ModSecurity setup ($MODE)"
  php "$PLUGIN_DST/bin/modsec-ctl" setup "$MODE"
fi

if [[ "$WITH_F2B" -eq 1 ]]; then
  echo
  echo "==> Maximum security: installing Fail2Ban plugin as well"
  if ! F2B_DIR="$(find_fail2ban_pkg)"; then
    echo "ERROR: Fail2Ban package directory not found." >&2
    echo "Unpack interworx-fail2ban-*.tar.gz next to this package, or pass:" >&2
    echo "  $0 $MODE --with-fail2ban /path/to/interworx-fail2ban-0.4.x" >&2
    exit 1
  fi
  echo "    Using Fail2Ban package: $F2B_DIR"
  bash "$F2B_DIR/install.sh" "$MODE"
else
  if [[ ! -d /usr/local/interworx/plugins/fail2ban ]]; then
    echo
    echo "NOTE: Fail2Ban plugin is not installed."
    echo "      For maximum security (ModSec denies → IP bans), re-run:"
    echo "        $0 stack"
    echo "      or:"
    echo "        $0 fresh --with-fail2ban /path/to/interworx-fail2ban-*"
  fi
fi

echo
echo "Install complete."
echo "Open: NodeWorx → Server → ModSecurity"
if [[ -d /usr/local/interworx/plugins/fail2ban ]]; then
  echo "Open: NodeWorx → Server → Fail2Ban"
fi
echo "CLI : php $PLUGIN_DST/bin/modsec-ctl status"
