# InterWorx ModSecurity Plugin

cPanel-like ModSecurity for InterWorx: install, configure, integrate, domains, rules, whitelist, vendors, Fail2Ban bridge.

**Version:** `0.5.0`

## Fresh install (NodeWorx → ModSecurity → Setup)

1. Installs `mod_security` + `mod_security_crs`
2. Writes stock CRS setup + activated rules
3. Enables managed includes (engine, whitelist, exclusions, domains)
4. Whitelists `127.0.0.1`, `::1`, and all server NIC/public IPs
5. Sets `apache_integration=true`
6. If Fail2Ban plugin exists → enables `apache-modsecurity` jail automatically

## Features

- Domains On/Off (NodeWorx + SiteWorx)
- Per-domain rule exclusions
- Global rule disable / re-enable
- Global IP whitelist (syncs to Fail2Ban)
- Engine mode On / DetectionOnly / Off
- Vendors: toggle CRS files + WordPress exclusions
- Hits: denials-focused view (Client IP vs Host)
- CSRF + confirm on destructive actions

## Install package

```bash
cd /root && tar -xzf interworx-modsecurity-0.5.0.tar.gz
bash interworx-modsecurity-0.5.0/install.sh fresh
bash /usr/local/interworx/plugins/modsecurity/bin/smoke-test.sh
```

## Smoke test

```bash
bash /usr/local/interworx/plugins/modsecurity/bin/smoke-test.sh
```
