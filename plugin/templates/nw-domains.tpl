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
.ms-row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:8px}
button{padding:4px 10px;cursor:pointer}

.ms-brand{display:inline-block;margin-left:6px;padding:1px 7px;border:1px solid #0f766e;border-radius:4px;font-size:11px;font-weight:600;letter-spacing:.06em;vertical-align:middle}
.ms-brandbar{margin:0 0 10px;font-size:13px;color:#888}
</style>
{/literal}
<div class="ms-nav">
  <a href="/nodeworx/modsecurity">Status</a>
  <a href="/nodeworx/modsecurity/hits">Hits</a>
  <a href="/nodeworx/modsecurity/domains" class="ms-active">Domains</a>
  <a href="/nodeworx/modsecurity/vendors">Vendors</a>
  <a href="/nodeworx/modsecurity/rules">Rules</a>
  <a href="/nodeworx/modsecurity/setup">Setup</a>
  <a href="/nodeworx/modsecurity/settings">Settings</a>
</div>
{if $result}<div class="ms-card">{if $result.ok}<span class="ms-badge ms-ok">OK</span>{else}<span class="ms-badge ms-bad">FAIL</span>{/if} {$result.message|escape}</div>{/if}
{if $safe_mode}<div class="ms-card"><span class="ms-badge ms-warn">SAFE MODE</span> Run Setup before toggling domains.</div>{/if}
<table class="ms-table">
  <tr><th>Domain</th><th>ModSecurity</th><th>Source</th><th>Action</th></tr>
  {foreach from=$domains item=d}
  <tr>
    <td><a href="/nodeworx/modsecurity/domains?domain={$d.domain|escape}">{$d.domain|escape}</a></td>
    <td>{if $d.enabled}<span class="ms-badge ms-ok">On</span>{else}<span class="ms-badge ms-bad">Off</span>{/if}</td>
    <td class="ms-muted">{$d.source|escape}</td>
    <td>
      {if !$safe_mode}
        {if $d.enabled}
        <form method="post" action="/nodeworx/modsecurity/domains" style="display:inline" onsubmit="return confirm('Turn ModSecurity OFF for {$d.domain|escape}?');">
          <input type="hidden" name="csrf" value="{$csrf|escape}" />
          <input type="hidden" name="ms_op" value="domain_off" />
          <input type="hidden" name="domain" value="{$d.domain|escape}" />
          <button type="submit">Turn Off</button>
        </form>
        {else}
        <form method="post" action="/nodeworx/modsecurity/domains" style="display:inline">
          <input type="hidden" name="csrf" value="{$csrf|escape}" />
          <input type="hidden" name="ms_op" value="domain_on" />
          <input type="hidden" name="domain" value="{$d.domain|escape}" />
          <button type="submit">Turn On</button>
        </form>
        {/if}
      {else}<span class="ms-muted">locked</span>{/if}
    </td>
  </tr>
  {foreachelse}
  <tr><td colspan="4" class="ms-muted">No vhost domains found.</td></tr>
  {/foreach}
</table>

{if $focus_domain}
<div class="ms-card">
  <strong>Google OAuth callback (false-positive mitigation):</strong> <span class="ms-code">{$focus_domain|escape}</span>
  <p class="ms-muted">CRS <span class="ms-code">930120</span> matches <span class="ms-code">.profile</span> inside Google <span class="ms-code">ARGS:scope</span> (<span class="ms-code">userinfo.profile</span>) on <span class="ms-code">GET /auth/google/callback</span> → <span class="ms-code">949110</span>. This removes <strong>only</strong> <span class="ms-code">ARGS:scope</span> from rule <span class="ms-code">930120</span> for that path. ModSecurity stays On — not a WAF disable.</p>
  <div class="ms-row">
    Status:
    {if $google_oauth}<span class="ms-badge ms-ok">On</span>{else}<span class="ms-badge ms-warn">Off</span>{/if}
    {if !$safe_mode}
      {if $google_oauth}
      <form method="post" action="/nodeworx/modsecurity/domains?domain={$focus_domain|escape}" style="display:inline" onsubmit="return confirm('Disable Google OAuth callback exclusion for {$focus_domain|escape}?');">
        <input type="hidden" name="csrf" value="{$csrf|escape}" />
        <input type="hidden" name="ms_op" value="oauth_google_off" />
        <input type="hidden" name="domain" value="{$focus_domain|escape}" />
        <button type="submit">Turn Off</button>
      </form>
      {else}
      <form method="post" action="/nodeworx/modsecurity/domains?domain={$focus_domain|escape}" style="display:inline">
        <input type="hidden" name="csrf" value="{$csrf|escape}" />
        <input type="hidden" name="ms_op" value="oauth_google_on" />
        <input type="hidden" name="domain" value="{$focus_domain|escape}" />
        <button type="submit">Allow Google OAuth callback</button>
      </form>
      {/if}
    {/if}
  </div>
</div>
<div class="ms-card">
  <strong>Per-domain rule exclusions:</strong> <span class="ms-code">{$focus_domain|escape}</span>
  <p class="ms-muted">Removes specific CRS rule IDs only when Host matches this domain (broader than OAuth target exclusion above).</p>
  <table class="ms-table">
    <tr><th>Rule ID</th><th>Action</th></tr>
    {foreach from=$exclusions item=eid}
    <tr>
      <td class="ms-code">{$eid|escape}</td>
      <td>
        {if !$safe_mode}
        <form method="post" action="/nodeworx/modsecurity/domains?domain={$focus_domain|escape}" style="display:inline" onsubmit="return confirm('Remove exclusion {$eid|escape}?');">
          <input type="hidden" name="csrf" value="{$csrf|escape}" />
          <input type="hidden" name="ms_op" value="excl_remove" />
          <input type="hidden" name="domain" value="{$focus_domain|escape}" />
          <input type="hidden" name="rule_id" value="{$eid|escape}" />
          <button type="submit">Remove</button>
        </form>
        {/if}
      </td>
    </tr>
    {foreachelse}
    <tr><td colspan="2" class="ms-muted">No per-domain exclusions.</td></tr>
    {/foreach}
  </table>
  {if !$safe_mode}
  <form method="post" action="/nodeworx/modsecurity/domains?domain={$focus_domain|escape}" class="ms-row">
    <input type="hidden" name="csrf" value="{$csrf|escape}" />
    <input type="hidden" name="ms_op" value="excl_add" />
    <input type="hidden" name="domain" value="{$focus_domain|escape}" />
    <input type="text" name="rule_id" placeholder="Rule ID e.g. 941100" required />
    <button type="submit">Add exclusion</button>
  </form>
  {/if}
</div>
{/if}
<p class="ms-muted">ModSecurity v{$plugin_version|escape} · by MK</p>
</div>
