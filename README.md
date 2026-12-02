# ModSecurity by MK (InterWorx)

**Author / Owner:** [Ar4bnet-MK](https://github.com/Ar4bnet-MK) (MK)  
**Version:** 0.5.4  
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

![MK InterWorx system map](docs/assets/system-map.png)

```mermaid
flowchart TB
  OP["Operator<br/><small>NodeWorx / root</small>"]
  SW["SecureWorx by MK<br/><small>hub · v0.2.0</small>"]
  MS["ModSecurity by MK<br/><small>WAF · v0.5.4</small>"]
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
  https://github.com/Ar4bnet-MK/interworx-modsecurity/releases/latest/download/interworx-modsecurity-0.5.4.tar.gz
tar -xzf interworx-modsecurity.tar.gz
cd interworx-modsecurity-0.5.4
./install.sh fresh
```

---

## After install

1. Open **NodeWorx → Server → ModSecurity by MK**
2. Use **Setup** if you installed with `plugin-only`
3. Review **Hits**, **Domains**, **Vendors**, **Settings**

Full steps: see [INSTALL.md](INSTALL.md).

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
