{literal}
<style>
.ms-wrap{font-family:inherit;color:inherit}
.ms-nav{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 14px 0}
.ms-nav a{padding:6px 10px;border:1px solid #555;border-radius:4px;text-decoration:none}
.ms-nav a.ms-active{background:#2b6cb0;border-color:#2b6cb0;color:#fff}
.ms-badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:12px}
.ms-ok{background:#e6f4ea;color:#137333}
.ms-warn{background:#fef7e0;color:#b06000}
.ms-bad{background:#fce8e6;color:#c5221f}
.ms-muted{color:#888;font-size:12px}
.ms-card{border:1px solid #444;padding:12px 14px;margin:10px 0;background:rgba(255,255,255,0.04)}
.ms-table{width:100%;border-collapse:collapse;margin-top:12px}
.ms-table th,.ms-table td{border-bottom:1px solid #444;padding:8px;text-align:left;vertical-align:top;font-size:13px}
.ms-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px}
.ms-kpi{background:rgba(255,255,255,0.04);border:1px solid #444;padding:10px;border-radius:4px}
.ms-kpi .v{font-size:18px;font-weight:600;margin-top:4px}
.ms-code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}

.ms-brand{display:inline-block;margin-left:6px;padding:1px 7px;border:1px solid #0f766e;border-radius:4px;font-size:11px;font-weight:600;letter-spacing:.06em;vertical-align:middle}
.ms-brandbar{margin:0 0 10px;font-size:13px;color:#888}
</style>
{/literal}

<div class="ms-nav">
  <a href="/nodeworx/modsecurity" {if $active_nav == 'status'}class="ms-active"{/if}>Status</a>
  <a href="/nodeworx/modsecurity/hits" {if $active_nav == 'hits'}class="ms-active"{/if}>Hits</a>
  <a href="/nodeworx/modsecurity/domains" {if $active_nav == 'domains'}class="ms-active"{/if}>Domains</a>
  <a href="/nodeworx/modsecurity/vendors" {if $active_nav == 'vendors'}class="ms-active"{/if}>Vendors</a>
  <a href="/nodeworx/modsecurity/rules" {if $active_nav == 'rules'}class="ms-active"{/if}>Rules</a>
    <a href="/nodeworx/modsecurity/setup">Setup</a>
<a href="/nodeworx/modsecurity/settings" {if $active_nav == 'settings'}class="ms-active"{/if}>Settings</a>
</div>
<div class="ms-brandbar"><strong>ModSecurity</strong> <span class="ms-brand">by MK</span></div>
