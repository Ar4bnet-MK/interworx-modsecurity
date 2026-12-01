<div class="ms-wrap">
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
  <a href="/nodeworx/modsecurity" class="ms-active">Status</a>
  <a href="/nodeworx/modsecurity/hits">Hits</a>
  <a href="/nodeworx/modsecurity/domains">Domains</a>
  <a href="/nodeworx/modsecurity/vendors">Vendors</a>
  <a href="/nodeworx/modsecurity/rules">Rules</a>
    <a href="/nodeworx/modsecurity/setup">Setup</a>
<a href="/nodeworx/modsecurity/settings">Settings</a>
</div>


  {if $safe_mode}
  <div class="ms-card">
    <span class="ms-badge ms-warn">SAFE MODE</span>
    Plugin is active for visibility only. Live Apache/ModSecurity config is <strong>not</strong> modified until <code>apache_integration</code> is enabled and Deploy is implemented.
  </div>
  {/if}

  <div class="ms-grid">
    <div class="ms-kpi"><div class="ms-muted">Engine</div><div class="v">{$status.engine_mode|escape}</div></div>
    <div class="ms-kpi">
      <div class="ms-muted">Module</div>
      <div class="v">
        {if $status.module.state == 'missing'}
          <span class="ms-badge ms-bad">{$status.module.label|escape}</span>
        {else}
          <span class="ms-badge ms-ok">{$status.module.label|escape}</span>
        {/if}
      </div>
      <div class="ms-muted">{$status.module.detail|escape}</div>
    </div>
    <div class="ms-kpi"><div class="ms-muted">CRS</div><div class="v">{$status.crs_version|escape}</div></div>
    <div class="ms-kpi"><div class="ms-muted">Paranoia</div><div class="v">{$status.paranoia_level|escape}</div></div>
    <div class="ms-kpi">
      <div class="ms-muted">httpd -t</div>
      <div class="v">
        {if $status.httpd_syntax.label == 'OK'}
          <span class="ms-badge ms-ok">OK</span>
        {elseif $status.httpd_syntax.label == 'FAIL'}
          <span class="ms-badge ms-bad">FAIL</span>
        {else}
          <span class="ms-badge ms-warn">{$status.httpd_syntax.label|escape}</span>
        {/if}
      </div>
      <div class="ms-muted">via {$status.httpd_syntax.method|escape}</div>
    </div>
    <div class="ms-kpi">
      <div class="ms-muted">WP CRS exclusions</div>
      <div class="v">{if $status.wordpress_exclusions}<span class="ms-badge ms-ok">On</span>{else}<span class="ms-badge ms-warn">Off</span>{/if}</div>
    </div>
  </div>

  {if $status.warnings|@count}
  <div class="ms-card">
    <strong>Warnings</strong>
    <ul>
      {foreach from=$status.warnings item=w}
        <li>{$w|escape}</li>
      {/foreach}
    </ul>
  </div>
  {/if}

  <h3>Packages</h3>
  <table class="ms-table">
    <tr><th>Package</th><th>Version</th></tr>
    {foreach from=$status.packages key=pkg item=ver}
      <tr><td>{$pkg|escape}</td><td class="ms-code">{$ver|escape}</td></tr>
    {/foreach}
  </table>

  <h3>Body limits (effective last-set)</h3>
  <table class="ms-table">
    {foreach from=$status.body_limits key=k item=v}
      <tr><td>{$k|escape}</td><td>{if $v}{$v|escape}{else}-{/if}</td></tr>
    {/foreach}
  </table>

  <h3>Top rule hits (from error_log)</h3>
  <table class="ms-table">
    <tr><th>Count</th><th>Rule ID</th><th>Message</th><th>Last seen</th></tr>
    {foreach from=$top_rules item=r}
      <tr>
        <td>{$r.count|escape}</td>
        <td><a href="/nodeworx/modsecurity/rules?id={$r.rule_id|escape}">{$r.rule_id|escape}</a></td>
        <td>{$r.msg|escape}</td>
        <td class="ms-muted">{$r.last_seen|escape}</td>
      </tr>
    {foreachelse}
      <tr><td colspan="4" class="ms-muted">No recent ModSecurity hits parsed.</td></tr>
    {/foreach}
  </table>

  <h3>Custom / hardcoded config files</h3>
  <table class="ms-table">
    <tr><th>Path</th><th>Size</th><th>Modified</th></tr>
    {foreach from=$status.custom_files item=f}
      <tr>
        <td class="ms-code">{$f.path|escape}</td>
        <td>{$f.size|escape}</td>
        <td class="ms-muted">{$f.mtime|escape}</td>
      </tr>
    {/foreach}
  </table>

  {if $status.httpd_syntax.label == 'FAIL'}
  <div class="ms-card">
    <strong>apachectl -t output</strong>
    <pre>{$status.httpd_syntax.output|escape}</pre>
  </div>
  {/if}

  <p class="ms-muted">ModSecurity v{$plugin_version|escape} · by MK</p>
</div>
