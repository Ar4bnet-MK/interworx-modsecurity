<div class="ms-wrap">
{literal}
<style>
.ms-wrap{font-family:inherit}
.ms-nav{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 14px}
.ms-nav a{padding:6px 10px;border:1px solid #555;border-radius:4px;text-decoration:none}
.ms-nav a.ms-active{background:#2b6cb0;border-color:#2b6cb0;color:#fff}
.ms-badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:12px}
.ms-ok{background:#e6f4ea;color:#137333}
.ms-warn{background:#fef7e0;color:#b06000}
.ms-bad{background:#fce8e6;color:#c5221f}
.ms-muted{color:#888;font-size:12px}
.ms-card{border:1px solid #444;padding:12px;margin:10px 0;background:rgba(255,255,255,.04)}
.ms-table{width:100%;border-collapse:collapse;margin-top:12px}
.ms-table th,.ms-table td{border-bottom:1px solid #444;padding:8px;text-align:left;font-size:13px}
.ms-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px}
.ms-kpi{border:1px solid #444;padding:10px;border-radius:4px}
.ms-kpi .v{font-size:18px;font-weight:600;margin-top:4px}
.ms-code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}
.ms-row{display:flex;gap:8px;margin-top:8px;flex-wrap:wrap}
button{padding:4px 10px;cursor:pointer}

.ms-brand{display:inline-block;margin-left:6px;padding:1px 7px;border:1px solid #0f766e;border-radius:4px;font-size:11px;font-weight:600;letter-spacing:.06em;vertical-align:middle}
.ms-brandbar{margin:0 0 10px;font-size:13px;color:#888}
</style>
{/literal}
<div class="ms-nav">
  <a href="/nodeworx/modsecurity">Status</a>
  <a href="/nodeworx/modsecurity/hits">Hits</a>
  <a href="/nodeworx/modsecurity/domains">Domains</a>
  <a href="/nodeworx/modsecurity/vendors" class="ms-active">Vendors</a>
  <a href="/nodeworx/modsecurity/rules">Rules</a>
  <a href="/nodeworx/modsecurity/setup">Setup</a>
  <a href="/nodeworx/modsecurity/settings">Settings</a>
</div>
{if $result}<div class="ms-card">{if $result.ok}<span class="ms-badge ms-ok">OK</span>{else}<span class="ms-badge ms-bad">FAIL</span>{/if} {$result.message|escape}</div>{/if}
{if $safe_mode}<div class="ms-card"><span class="ms-badge ms-warn">SAFE MODE</span> Vendor toggles locked until Setup.</div>{/if}
{foreach from=$vendors item=v}
<div class="ms-card">
  <h3 style="margin-top:0">{$v.name|escape}</h3>
  <div class="ms-grid">
    <div class="ms-kpi"><div class="ms-muted">Version</div><div class="v">{$v.version|escape}</div></div>
    <div class="ms-kpi"><div class="ms-muted">Enabled files</div><div class="v">{if $v.enabled}<span class="ms-badge ms-ok">Yes</span>{else}<span class="ms-badge ms-bad">No</span>{/if}</div></div>
    <div class="ms-kpi"><div class="ms-muted">WP exclusions</div><div class="v">{if $v.exclusions.wordpress}<span class="ms-badge ms-ok">On</span>{else}<span class="ms-badge ms-warn">Off</span>{/if}</div></div>
  </div>
  {if !$safe_mode}
  <div class="ms-row">
    {if $v.exclusions.wordpress}
    <form method="post" action="/nodeworx/modsecurity/vendors" onsubmit="return confirm('Disable WordPress CRS exclusions?');">
      <input type="hidden" name="csrf" value="{$csrf|escape}" />
      <input type="hidden" name="ms_op" value="wp_excl_off" />
      <button type="submit">Disable WP exclusions</button>
    </form>
    {else}
    <form method="post" action="/nodeworx/modsecurity/vendors">
      <input type="hidden" name="csrf" value="{$csrf|escape}" />
      <input type="hidden" name="ms_op" value="wp_excl_on" />
      <button type="submit">Enable WP exclusions</button>
    </form>
    {/if}
  </div>
  {/if}
  <p class="ms-muted">{$v.notes|escape}</p>
  <h4>Rule files ({$v.files|@count})</h4>
  <table class="ms-table">
    <tr><th>File</th><th>Status</th><th>Action</th></tr>
    {foreach from=$v.files item=f}
    <tr>
      <td class="ms-code">{$f.name|escape}</td>
      <td>{if $f.enabled}<span class="ms-badge ms-ok">On</span>{else}<span class="ms-badge ms-warn">Off</span>{/if}</td>
      <td>
        {if !$safe_mode}
          {if $f.enabled}
          <form method="post" action="/nodeworx/modsecurity/vendors" style="display:inline" onsubmit="return confirm('Disable {$f.name|escape}?');">
            <input type="hidden" name="csrf" value="{$csrf|escape}" />
            <input type="hidden" name="ms_op" value="file_off" />
            <input type="hidden" name="file" value="{$f.name|escape}" />
            <button type="submit">Disable</button>
          </form>
          {else}
          <form method="post" action="/nodeworx/modsecurity/vendors" style="display:inline">
            <input type="hidden" name="csrf" value="{$csrf|escape}" />
            <input type="hidden" name="ms_op" value="file_on" />
            <input type="hidden" name="file" value="{$f.name|escape}" />
            <button type="submit">Enable</button>
          </form>
          {/if}
        {else}<span class="ms-muted">locked</span>{/if}
      </td>
    </tr>
    {/foreach}
  </table>
</div>
{/foreach}
<p class="ms-muted">ModSecurity v{$plugin_version|escape} · by MK</p>
</div>
