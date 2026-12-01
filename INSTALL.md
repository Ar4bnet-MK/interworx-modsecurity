# Install — ModSecurity by MK

**Owner:** Ar4bnet-MK (MK)  
**Requires:** root shell on InterWorx 8 (EL8/EL9), Apache httpd

## 1. Get the package

### Option A — Git clone

```bash
cd /root
git clone https://github.com/Ar4bnet-MK/interworx-modsecurity.git
cd interworx-modsecurity
```

### Option B — Release tarball

```bash
cd /root
mkdir -p /root/iworx-modsecurity-release
cd /root/iworx-modsecurity-release
curl -L -O https://github.com/Ar4bnet-MK/interworx-modsecurity/releases/latest/download/interworx-modsecurity-0.5.4.tar.gz
tar -xzf interworx-modsecurity-0.5.4.tar.gz
cd interworx-modsecurity-0.5.4
```

## 2. Run installer

| Mode | Command | When to use |
|------|---------|-------------|
| Fresh | `./install.sh fresh` | New server / install packages + stock CRS + integrate |
| Adopt | `./install.sh adopt` | ModSecurity already installed; integrate only |
| Plugin only | `./install.sh plugin-only` | Copy plugin files; finish in NodeWorx Setup |
| Stack | `./install.sh stack` | Also install **Fail2Ban by MK** (max security) |

```bash
chmod +x install.sh
./install.sh fresh
```

Stack example:

```bash
git clone https://github.com/Ar4bnet-MK/interworx-fail2ban.git /root/interworx-fail2ban
./install.sh fresh --with-fail2ban /root/interworx-fail2ban
```

## 3. Verify in NodeWorx

1. **NodeWorx → Plugins** — ensure **ModSecurity by MK** is enabled  
2. **Server → ModSecurity by MK → Setup** — confirm integration On  
3. Check **Hits**, **Domains**, whitelist of server IPs  

## 4. Uninstall (optional)

Disable the plugin in NodeWorx Plugins, then remove:

```bash
rm -rf /usr/local/interworx/plugins/modsecurity
# Optional state:
# rm -rf /var/lib/iworx-modsecurity
```

Managed Apache snippets may remain under `/etc/httpd/modsecurity.d/managed/` — review before deleting.

## Troubleshooting

- **Module missing:** `dnf install mod_security mod_security_crs` then `./install.sh adopt`
- **httpd -t FAIL:** fix syntax, then Setup → Adopt again
- **Own IP blocked:** Setup auto-whitelists server IPs; or Settings → whitelist

## Ownership

Sole maintainer: **Ar4bnet-MK**. No third-party contributions.
