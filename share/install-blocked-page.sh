#!/bin/bash
# Install MK branded security blocked page (AlmaLinux/httpd default replacement).
# Safe to run from any of: ModSecurity / Fail2Ban / SecureWorx install.sh
#
# Usage: install-blocked-page.sh [path-to-blocked.html]
set -euo pipefail

if [[ $(id -u) -ne 0 ]]; then
  echo "install-blocked-page.sh: run as root" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_HTML="${1:-}"
if [[ -z "$SRC_HTML" ]]; then
  if [[ -f "$SCRIPT_DIR/blocked.html" ]]; then
    SRC_HTML="$SCRIPT_DIR/blocked.html"
  elif [[ -f "$SCRIPT_DIR/share/blocked.html" ]]; then
    SRC_HTML="$SCRIPT_DIR/share/blocked.html"
  elif [[ -f "$SCRIPT_DIR/../share/blocked.html" ]]; then
    SRC_HTML="$SCRIPT_DIR/../share/blocked.html"
  elif [[ -f "$SCRIPT_DIR/assets/blocked.html" ]]; then
    SRC_HTML="$SCRIPT_DIR/assets/blocked.html"
  else
    echo "install-blocked-page.sh: blocked.html not found" >&2
    exit 1
  fi
fi

DEST_DIR="/usr/share/iworx-mk-security"
DEST_HTML="$DEST_DIR/blocked.html"
CONF="/etc/httpd/conf.d/00-iworx-mk-security.conf"
WELCOME="/etc/httpd/conf.d/welcome.conf"
NOINDEX="/usr/share/httpd/noindex/index.html"
TS="$(date +%Y%m%d%H%M%S)"

echo "==> MK Security blocked page → $DEST_HTML"
mkdir -p "$DEST_DIR"
install -m 0644 "$SRC_HTML" "$DEST_HTML"

# Backup + replace AlmaLinux / httpd test page
if [[ -e "$NOINDEX" || -L "$NOINDEX" ]]; then
  if [[ ! -e "${NOINDEX}.mk-bak" ]]; then
    cp -a "$NOINDEX" "${NOINDEX}.mk-bak" 2>/dev/null || true
  fi
  # Keep a dated backup once per run if content differs
  if [[ -f "$NOINDEX" && ! -L "$NOINDEX" ]]; then
    if ! cmp -s "$NOINDEX" "$DEST_HTML" 2>/dev/null; then
      cp -a "$NOINDEX" "${NOINDEX}.bak.${TS}" 2>/dev/null || true
    fi
  elif [[ -L "$NOINDEX" ]]; then
    cp -a "$NOINDEX" "${NOINDEX}.bak.${TS}" 2>/dev/null || true
  fi
  rm -f "$NOINDEX"
  ln -sfn "$DEST_HTML" "$NOINDEX"
  echo "    noindex → $DEST_HTML"
fi

# Also cover testpage target if present
if [[ -f /usr/share/testpage/index.html ]]; then
  if [[ ! -f /usr/share/testpage/index.html.mk-bak ]]; then
    cp -a /usr/share/testpage/index.html /usr/share/testpage/index.html.mk-bak
  fi
  if ! cmp -s /usr/share/testpage/index.html "$DEST_HTML" 2>/dev/null; then
    cp -a /usr/share/testpage/index.html "/usr/share/testpage/index.html.bak.${TS}" 2>/dev/null || true
    install -m 0644 "$DEST_HTML" /usr/share/testpage/index.html
  fi
fi

# Backup welcome.conf; disable overlapping Alias (ours lives in 00-iworx-mk-security.conf)
if [[ -f "$WELCOME" ]]; then
  if [[ ! -f "${WELCOME}.mk-bak" ]]; then
    cp -a "$WELCOME" "${WELCOME}.mk-bak"
  fi
  if grep -qE '^[[:space:]]*Alias[[:space:]]+/\.noindex\.html' "$WELCOME"; then
    sed -i 's|^[[:space:]]*Alias[[:space:]]\+/\.noindex\.html|# Alias /.noindex.html (managed by 00-iworx-mk-security.conf)\n# &|' "$WELCOME" || true
  fi
fi

cat > "$CONF" <<EOF
# MK Security — branded blocked / default security page
# Managed by ModSecurity by MK / Fail2Ban by MK / SecureWorx by MK installers.
# Do not edit by hand; re-run plugin install.sh to refresh.

Alias /iworx-mk-security/blocked.html ${DEST_HTML}
Alias /.noindex.html ${DEST_HTML}

<Directory ${DEST_DIR}>
    AllowOverride None
    Require all granted
</Directory>

# Server-wide error documents (ModSecurity 403, rate limits, etc.)
ErrorDocument 403 /iworx-mk-security/blocked.html
ErrorDocument 406 /iworx-mk-security/blocked.html
ErrorDocument 429 /iworx-mk-security/blocked.html
ErrorDocument 503 /iworx-mk-security/blocked.html
EOF
chmod 0644 "$CONF"
echo "    wrote $CONF"

if command -v apachectl >/dev/null 2>&1; then
  if apachectl -t; then
    if systemctl is-active --quiet httpd 2>/dev/null || systemctl is-active --quiet apache2 2>/dev/null; then
      apachectl graceful || systemctl reload httpd || true
      echo "    apache config OK + graceful reload"
    else
      echo "    apache config OK (httpd not active; skip reload)"
    fi
  else
    echo "WARNING: apachectl -t failed — left $CONF in place for review" >&2
    exit 1
  fi
else
  echo "WARNING: apachectl not found; page installed but Apache not reloaded" >&2
fi

echo "==> MK blocked page installed"
