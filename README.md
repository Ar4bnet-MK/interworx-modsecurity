# ModSecurity by MK (InterWorx)

**Author / Owner:** [Ar4bnet-MK](https://github.com/Ar4bnet-MK) (MK)  
**Version:** 0.5.7  
**Platform:** InterWorx 8 (NodeWorx / SiteWorx)

[![Release](https://img.shields.io/github/v/release/Ar4bnet-MK/interworx-modsecurity?style=flat-square)](https://github.com/Ar4bnet-MK/interworx-modsecurity/releases)
[![License](https://img.shields.io/badge/license-Proprietary-blue?style=flat-square)](LICENSE)
[![Owner](https://img.shields.io/badge/owner-Ar4bnet--MK_only-0f766e?style=flat-square)](https://github.com/Ar4bnet-MK)
[![Website](https://img.shields.io/badge/addons-ar4bnet.com-111827?style=flat-square)](https://addons.ar4bnet.com)

cPanel-like ModSecurity (WAF) management for InterWorx: setup, OWASP CRS, domains, vendors, rules, hits, whitelist, and Fail2Ban bridge.

> Maintained **only** by **Ar4bnet-MK**. This project does **not** accept outside contributors or pull requests.

---

## System map

Part of the **MK InterWorx** stack: SecureWorx (hub) → ModSecurity (WAF) + Fail2Ban (bans) → Apache/CRS, bridge jail, MK blocked page, iptables.


```mermaid
flowchart TB
  OP["Operator<br/><small>NodeWorx / root</small>"]
  SW["SecureWorx by MK<br/><small>hub · v0.2.3</small>"]
  MS["ModSecurity by MK<br/><small>WAF · v0.5.7</small>"]
  F2B["Fail2Ban by MK<br/><small>bans · v0.4.5</small>"]
  AP["Apache + ModSec"]
  CRS["OWASP CRS"]
  BR["apache-modsecurity<br/><small>bridge jail</small>"]
  APF["APF optional"]
  BL["MK blocked page<br/><small>403/406/429/503 EN</small>"]
  SVC["fail2ban service"]
  IPT["iptables / netfilter"]

  OP --> SW
  SW --> MS
  SW --> F2B
  MS --> AP
  MS --> CRS
  MS --> BR
  MS --> BL
  F2B --> SVC
  F2B --> BR
  F2B --> BL
  F2B --> APF
  AP --> BL
  BR --> SVC
  SVC --> IPT
  APF --> IPT
```

---

## Screenshot

![ModSecurity by MK](docs/assets/modsecurity.png)

---

## Features

- Fresh / Adopt setup with auto server-IP whitelist
- OWASP CRS vendor/file toggles
- Per-domain On/Off + rule exclusions (SiteWorx capable)
- Hits viewer (Host vs Client IP)
- Global IP whitelist
- Auto bridge to Fail2Ban `apache-modsecurity` jail when Fail2Ban by MK is present
- Built-in Roundcube HTML-mail exclusion (`ARGS:_message` CRS false-positive fix on `/roundcube`)
- Per-domain **Google OAuth callback** exclusion (CRS `930120` / `ARGS:scope` only on `GET /auth/google/callback`)
- Optional stack install: ModSecurity + Fail2Ban together

---

## Quick install (recommended)

Run as **root** on an InterWorx server.

```bash
# Clone
git clone https://github.com/Ar4bnet-MK/interworx-modsecurity.git
cd interworx-modsecurity

# Fresh server (install packages + configure + integrate)
./install.sh fresh

# Or adopt existing ModSecurity
./install.sh adopt
```

### Maximum security (also install Fail2Ban by MK)

```bash
# Clone Fail2Ban package next to this repo, then:
./install.sh stack
# or:
./install.sh fresh --with-fail2ban ../interworx-fail2ban
```

Prefer the hub UI? Install **SecureWorx by MK** and use **Install Stack**.

---

## Install from release tarball

```bash
curl -L -o interworx-modsecurity.tar.gz \
  https://github.com/Ar4bnet-MK/interworx-modsecurity/releases/latest/download/interworx-modsecurity-0.5.7.tar.gz
tar -xzf interworx-modsecurity.tar.gz
cd interworx-modsecurity-0.5.7
./install.sh fresh
```

---

## After install

1. Open **NodeWorx → Server → ModSecurity by MK**
2. Use **Setup** if you installed with `plugin-only`
3. Review **Hits**, **Domains**, **Vendors**, **Settings**

Full steps: see [INSTALL.md](INSTALL.md).

---

## Troubleshooting

### Roundcube shows “Connection Error (Failed to reach the server)!” when sending HTML mail

**Cause:** Not a mail daemon or network failure. Roundcube posts the HTML body in `ARGS:_message`. OWASP CRS scores legitimate HTML (quotes, `<style>`, markdown classes, `mailto:`, …) as **XSS (`941xxx`) and/or RCE (`932xxx`)** → anomaly score → rule `949110` deny (HTTP 403). Roundcube mislabels that 403 as a connection error.

**Fix (included in v0.5.6+):** Fresh/Adopt install writes:

- `/etc/httpd/modsecurity.d/managed/roundcube_exclusions.conf` — removes `ARGS:_message` from CRS attack rule families on URI `/roundcube` (login/auth still scanned)
- Include line in `/etc/httpd/conf.d/zz-iworx-modsecurity-managed.conf`

**Manual fix on an older install (root):**

```bash
cat > /etc/httpd/modsecurity.d/managed/roundcube_exclusions.conf <<'EOF'
# Roundcube HTML mail — exclude ARGS:_message from CRS attack rules on /roundcube only
<IfModule mod_security2.c>
  SecRule REQUEST_URI "@beginsWith /roundcube" \
    "id:1599200,\
     phase:1,\
     pass,\
     nolog,\
     ctl:ruleRemoveTargetById=921100-921999;ARGS:_message,\
     ctl:ruleRemoveTargetById=930100-930999;ARGS:_message,\
     ctl:ruleRemoveTargetById=931100-931999;ARGS:_message,\
     ctl:ruleRemoveTargetById=932100-932999;ARGS:_message,\
     ctl:ruleRemoveTargetById=933100-933999;ARGS:_message,\
     ctl:ruleRemoveTargetById=934100-934999;ARGS:_message,\
     ctl:ruleRemoveTargetById=941100-941999;ARGS:_message,\
     ctl:ruleRemoveTargetById=942100-942999;ARGS:_message,\
     ctl:ruleRemoveTargetById=943100-943999;ARGS:_message,\
     ctl:ruleRemoveTargetById=944100-944999;ARGS:_message"
</IfModule>
EOF

# Ensure the managed include loads it (add if missing):
grep -q 'roundcube_exclusions.conf' /etc/httpd/conf.d/zz-iworx-modsecurity-managed.conf \
  || sed -i 's|IncludeOptional modsecurity.d/managed/crs_exclusions.conf|IncludeOptional modsecurity.d/managed/crs_exclusions.conf\n  IncludeOptional modsecurity.d/managed/roundcube_exclusions.conf|' \
       /etc/httpd/conf.d/zz-iworx-modsecurity-managed.conf

apachectl -t && apachectl graceful
```

**Confirm:** send HTML mail again from webmail. In ModSecurity **Hits**, you should no longer see `941xxx` / `932xxx` / `949110` on `/roundcube/` for compose. Site WAF stays On for all other URIs.

**Or upgrade:** install/upgrade to ModSecurity by MK **0.5.6+** (or re-run Setup → Adopt) so the plugin rewrites the managed Roundcube exclusion automatically.

---

### Google OAuth callback blocked (403 / MK Security page) — CRS 930120 / ARGS:scope

**Cause:** Not Fail2Ban. Google’s OAuth `scope` query value contains `userinfo.profile`. OWASP CRS rule **`930120`** (OS File Access / LFI) matches the phrase **`.profile`** at **`ARGS:scope`**, then **`949110`** denies (HTTP 403). Seen on `GET /auth/google/callback` after moving a site to HTTPS.

**Fix (included in v0.5.7+):** Per-domain toggle in **NodeWorx → ModSecurity by MK → Domains → (select domain) → Allow Google OAuth callback**.

Writes:

- `/etc/httpd/modsecurity.d/managed/domains/{domain}.oauth-google.conf`
- Loaded via existing `IncludeOptional modsecurity.d/managed/domains/*.conf`
- Persisted in plugin state (`google_oauth_domains`) so Setup / Adopt / ManagedApply regenerate it
- Legacy hotfixes named `{domain}-google-oauth.conf` are imported automatically

Semantics (narrow — same as production hotfix):

- Method: **GET** only
- Host: selected domain + optional `www`
- Path: **`REQUEST_FILENAME`** exact `/auth/google/callback` (not full `REQUEST_URI` with query)
- Action: `ctl:ruleRemoveTargetById=930120;ARGS:scope` **only**

Does **not** disable ModSecurity, `/auth/*`, rule 930120 globally, Google IPs, or other query args. Other rules still scan `ARGS:scope` (e.g. `etc/passwd` still blocked).

**Confirm:**

1. Normal Google callback with `userinfo.profile` in `scope` → not blocked by 930120/949110
2. Same path with malicious `scope` (e.g. `etc/passwd`) → still denied by other CRS rules
3. Other vhosts unchanged unless the toggle is enabled for them

---

## Related projects (same author)

| Repo | Role |
|------|------|
| [interworx-secureworx](https://github.com/Ar4bnet-MK/interworx-secureworx) | Security hub — install both + On/Off dashboard |
| [interworx-fail2ban](https://github.com/Ar4bnet-MK/interworx-fail2ban) | Fail2Ban jails, bans, whitelist |

---

## Ownership

Copyright © 2026 **Ar4bnet-MK (MK)**. All rights reserved.  
See [LICENSE](LICENSE). Outside contributions are not accepted.

---

## Branded blocked page

Installers deploy an MK security page at `/usr/share/iworx-mk-security/blocked.html` and configure Apache `ErrorDocument` for **403 / 406 / 429 / 503** (replacing the AlmaLinux default test page). Links: [InterWorx stack](https://addons.ar4bnet.com/platform/interworx) · [GitHub](https://github.com/Ar4bnet-MK).
