# ModSecurity by MK — Brain plan

**Sole owner / only contributor:** [Ar4bnet-MK](https://github.com/Ar4bnet-MK) (brand **MK**)  
Outside contributors, co-authors, and pull requests are **not accepted**. Every commit and GitHub Release must be authored solely by **Ar4bnet-MK**.

## Role

cPanel-like ModSecurity (WAF) manager for InterWorx: Fresh/Adopt, CRS, domains, hits, whitelist, Fail2Ban bridge.

## Map (this product)

```
NodeWorx / SiteWorx → ModSecurity by MK
                         ├─► Apache ModSecurity integration
                         ├─► OWASP CRS vendors / rules / domains / hits
                         └─► Fail2Ban bridge (apache-modsecurity) when companion present
```

## Comments

- **Strength:** Full WAF ops surface on InterWorx with Host vs Client hit clarity.
- **Risk:** Privileged helpers must run CLI PHP (not php-fpm); Apache reload timing during Adopt.
- **Do not:** Merge outside PRs or publish with `Co-authored-by` (blocks sole-contributor branding).

## Related

- [interworx-secureworx](https://github.com/Ar4bnet-MK/interworx-secureworx) — hub / stack install
- [interworx-fail2ban](https://github.com/Ar4bnet-MK/interworx-fail2ban) — ban companion
