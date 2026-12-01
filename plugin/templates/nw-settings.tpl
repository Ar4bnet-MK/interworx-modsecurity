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
.ms-code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}
.ms-row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:8px}
button{padding:4px 10px;cursor:pointer}

.ms-brand{display:inline-block;margin-left:6px;padding:1px 7px;border:1px solid #0f766e;border-radius:4px;font-size:11px;font-weight:600;letter-spacing:.06em;vertical-align:middle}
.ms-brandbar{margin:0 0 10px;font-size:13px;color:#888}
</style>
{/literal}
<div class="ms-nav">
  <a href="/nodeworx/modsecurity">Status</a>
  <a href="/nodeworx/modsecurity/hits">Hits</a>
  <a href="/nodeworx/modsecurity/domains">Domains</a>
  <a href="/nodeworx/modsecurity/vendors">Vendors</a>
  <a href="/nodeworx/modsecurity/rules">Rules</a>
  <a href="/nodeworx/modsecurity/setup">Setup</a>
  <a href="/nodeworx/modsecurity/settings" class="ms-active">Settings</a>
</div>

{if $result}
<div class="ms-card">{if $result.ok}<span class="ms-badge ms-ok">OK</span>{else}<span class="ms-badge ms-bad">FAIL</span>{/if} {$result.message|escape}</div>
{/if}
{if $safe_mode}
<div class="ms-card"><span class="ms-badge ms-warn">SAFE MODE</span> Run Setup to enable management actions.</div>
{/if}

<div class="ms-card">
  <strong>SecRuleEngine</strong>
  <p class="ms-muted">Current: <code>{$status.engine_mode|escape}</code></p>
  {if !$safe_mode}
  <form method="post" action="/nodeworx/modsecurity/settings" class="ms-row" onsubmit="return confirm('Change SecRuleEngine mode?');">
    <input type="hidden" name="csrf" value="{$csrf|escape}" />
    <input type="hidden" name="ms_op" value="engine_mode" />
    <select name="engine_mode">
      <option value="On">On (blocking)</option>
      <option value="DetectionOnly">DetectionOnly</option>
      <option value="Off">Off</option>
    </select>
    <button type="submit">Apply engine mode</button>
  </form>
  <form method="post" action="/nodeworx/modsecurity/settings" class="ms-row">
    <input type="hidden" name="csrf" value="{$csrf|escape}" />
    <input type="hidden" name="ms_op" value="deploy" />
    <button type="submit">Deploy / reload Apache</button>
  </form>
  {/if}
</div>

<div class="ms-card">
  <strong>Global IP whitelist</strong>
  <p class="ms-muted">Always includes <span class="ms-code">127.0.0.1</span>, <span class="ms-code">::1</span>, and every server NIC/public IP. Skips ModSecurity for those clients and syncs into Fail2Ban when integrated.</p>
  <table class="ms-table">
    <tr><th>Entry</th><th>Action</th></tr>
    {foreach from=$whitelist item=w}
    <tr>
      <td class="ms-code">{$w|escape}</td>
      <td>
        {if !$safe_mode}
          {assign var=is_prot value=0}
          {foreach from=$whitelist_protected item=p}{if $p eq $w}{assign var=is_prot value=1}{/if}{/foreach}
          {if $is_prot}
          <span class="ms-muted">required (server/loopback)</span>
          {else}
          <form method="post" action="/nodeworx/modsecurity/settings" style="display:inline" onsubmit="return confirm('Remove {$w|escape}?');">
            <input type="hidden" name="csrf" value="{$csrf|escape}" />
            <input type="hidden" name="ms_op" value="whitelist_remove" />
            <input type="hidden" name="entry" value="{$w|escape}" />
            <button type="submit">Remove</button>
          </form>
          {/if}
        {else}
          <span class="ms-muted">locked</span>
        {/if}
      </td>
    </tr>
    {foreachelse}
    <tr><td colspan="2" class="ms-muted">No whitelisted IPs.</td></tr>
    {/foreach}
  </table>
  {if !$safe_mode}
  <form method="post" action="/nodeworx/modsecurity/settings" class="ms-row">
    <input type="hidden" name="csrf" value="{$csrf|escape}" />
    <input type="hidden" name="ms_op" value="whitelist_add" />
    <input type="text" name="entry" placeholder="IP or CIDR" required />
    <button type="submit">Add whitelist IP</button>
  </form>
  <p class="ms-muted">Server/loopback IPs are applied automatically on Setup. Use refresh only if you added a new NIC/IP later.</p>
  <form method="post" action="/nodeworx/modsecurity/settings" class="ms-row">
    <input type="hidden" name="csrf" value="{$csrf|escape}" />
    <input type="hidden" name="ms_op" value="refresh_server_ips" />
    <button type="submit">Refresh server IPs (advanced)</button>
  </form>
  {/if}
</div>

<div class="ms-card">
  <strong>Fail2Ban bridge</strong>
  <table class="ms-table">
    <tr><th>Item</th><th>Status</th></tr>
    <tr><td>Fail2Ban plugin</td><td>{if $bridge.fail2ban_plugin}<span class="ms-badge ms-ok">Installed</span>{else}<span class="ms-badge ms-warn">Missing</span>{/if}</td></tr>
    <tr><td>apache-modsecurity jail file</td><td>{if $bridge.jail_file}<span class="ms-badge ms-ok">Present</span>{else}<span class="ms-badge ms-warn">Not yet</span>{/if}</td></tr>
    <tr><td>Filter</td><td>{if $bridge.filter}<span class="ms-badge ms-ok">OK</span>{else}<span class="ms-badge ms-bad">Missing</span>{/if}</td></tr>
    <tr><td>State flag fail2ban_bridge</td><td>{if $state.fail2ban_bridge}<span class="ms-badge ms-ok">true</span>{else}<span class="ms-badge ms-warn">false</span>{/if}</td></tr>
  </table>
  <p class="ms-muted">Fresh Setup of either plugin enables the ModSec→Fail2Ban jail automatically when both are installed.</p>
</div>

<table class="ms-table">
  <tr><th>Key</th><th>Value</th></tr>
  <tr><td>plugin_version</td><td>{$plugin_version|escape}</td></tr>
  <tr><td>apache_integration</td><td>{if $state.apache_integration}<span class="ms-badge ms-ok">true</span>{else}<span class="ms-badge ms-warn">false</span>{/if}</td></tr>
  <tr><td>last_deploy_at</td><td class="ms-muted">{if $state.last_deploy_at}{$state.last_deploy_at|escape}{else}-{/if}</td></tr>
  <tr><td>state_file</td><td class="ms-code">{$state_file|escape}</td></tr>
  <tr><td>managed_dir</td><td class="ms-code">{$managed_dir|escape}</td></tr>
</table>
<p class="ms-muted">ModSecurity v{$plugin_version|escape} · by MK</p>
</div>
