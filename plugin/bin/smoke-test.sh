#!/bin/bash
# ModSecurity plugin smoke test (run as root after install).
set -euo pipefail
P=/usr/local/interworx/plugins/modsecurity
echo "== modsec smoke =="
test -x "$P/bin/modsec-priv"
test -f /etc/httpd/modsecurity.d/crs-setup.conf
test -f /etc/httpd/conf.d/zz-iworx-modsecurity-managed.conf
"$P/bin/modsec-priv" configtest
php -r '
require "'$P'/lib/Paths.php";
require "'$P'/lib/State.php";
$s=Plugin_Modsecurity_State::load();
exit(!empty($s["apache_integration"])?0:1);
'
test -f /etc/httpd/modsecurity.d/00-iworx-whitelist.conf
# Bridge optional
if [ -d /usr/local/interworx/plugins/fail2ban ]; then
  test -f /etc/fail2ban/jail.d/50-iworx-modsecurity.local || echo "WARN: modsec jail bridge file missing"
fi
echo "OK modsecurity smoke"
