# ModSecurity by MK — Architecture

**Sole owner / only contributor:** [Ar4bnet-MK](https://github.com/Ar4bnet-MK) (brand **MK**)  
**Latest:** v0.5.7 · Homepage: https://addons.ar4bnet.com/product/interworx-modsecurity  

Outside contributors, co-authors, and pull requests are **not accepted**. Every commit and GitHub Release must be authored solely by **Ar4bnet-MK** (`info@ar4bnet.com`).

## Role

cPanel-like ModSecurity (WAF) manager for InterWorx: Fresh/Adopt, CRS, domains, hits, whitelist, Fail2Ban bridge, Roundcube HTML-mail exclusion, per-domain Google OAuth callback exclusion, MK branded blocked page.

## Map (this product)

```
NodeWorx / SiteWorx → ModSecurity by MK v0.5.7
                         ├─► Apache ModSecurity integration
                         ├─► OWASP CRS vendors / rules / domains / hits
                         ├─► managed/roundcube_exclusions.conf (/roundcube XSS/RCE FP)
                         ├─► managed/domains/{domain}.oauth-google.conf
                         │      GET /auth/google/callback → drop ARGS:scope from 930120 only
                         ├─► Fail2Ban bridge (apache-modsecurity) when companion present
                         └─► MK blocked page
                               /usr/share/iworx-mk-security/blocked.html
                               ErrorDocument 403/406/429/503 (English)
```

## Comments

- **Strength:** Full WAF ops on InterWorx; Host vs Client hits; Roundcube + Google OAuth false-positives mitigated without disabling WAF; English MK 403 page.
- **Risk:** Privileged helpers must use CLI PHP (not php-fpm); HTTPS apps may answer 200 before ModSec deny — ErrorDocument applies when Apache returns 403.
- **SEO:** Topics include interworx, modsecurity, waf, owasp-crs, nodeworx, siteworx, roundcube, oauth.
- **Next:** Panel smoke-test button; keep companion bridge in sync with Fail2Ban releases.
- **Do not:** Merge outside PRs or publish with `Co-authored-by`.

## Related

- [interworx-secureworx](https://github.com/Ar4bnet-MK/interworx-secureworx) — hub / stack · v0.2.2
- [interworx-fail2ban](https://github.com/Ar4bnet-MK/interworx-fail2ban) — ban companion · v0.4.5
