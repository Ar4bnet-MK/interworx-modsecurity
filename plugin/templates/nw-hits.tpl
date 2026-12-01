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
button{padding:4px 8px;cursor:pointer;margin-right:4px}

.ms-brand{display:inline-block;margin-left:6px;padding:1px 7px;border:1px solid #0f766e;border-radius:4px;font-size:11px;font-weight:600;letter-spacing:.06em;vertical-align:middle}
.ms-brandbar{margin:0 0 10px;font-size:13px;color:#888}
</style>
{/literal}
<div class="ms-nav">
  <a href="/nodeworx/modsecurity">Status</a>
  <a href="/nodeworx/modsecurity/hits" class="ms-active">Hits</a>
  <a href="/nodeworx/modsecurity/domains">Domains</a>
  <a href="/nodeworx/modsecurity/vendors">Vendors</a>
  <a href="/nodeworx/modsecurity/rules">Rules</a>
  <a href="/nodeworx/modsecurity/setup">Setup</a>
  <a href="/nodeworx/modsecurity/settings">Settings</a>
</div>
{if $result}<div class="ms-card">{if $result.ok}<span class="ms-badge ms-ok">OK</span>{else}<span class="ms-badge ms-bad">FAIL</span>{/if} {$result.message|escape}</div>{/if}
<div class="ms-card">
  <strong>How to read this page:</strong>
  <span class="ms-muted"><b>Client IP</b> = attacker. <b>Host</b> = site/name they requested (often the server IP if browsed by IP — that is not a self-ban).</span>
  {if $denials_only}
    Showing <b>denials only</b> (noise like rule 920350 warnings hidden).
    <a href="/nodeworx/modsecurity/hits?all=1">Show all warnings too</a>
  {else}
    Showing all events.
    <a href="/nodeworx/modsecurity/hits">Denials only</a>
  {/if}
</div>
<h3>Top rules</h3>
<table class="ms-table">
  <tr><th>Count</th><th>Rule ID</th><th>Message</th><th>Action</th></tr>
  {foreach from=$top_rules item=r}
  <tr>
    <td>{$r.count|escape}</td>
    <td><a href="/nodeworx/modsecurity/rules?id={$r.rule_id|escape}">{$r.rule_id|escape}</a></td>
    <td>{$r.msg|escape}</td>
    <td>
      {if !$safe_mode}
      <form method="post" action="/nodeworx/modsecurity/hits" style="display:inline" onsubmit="return confirm('Globally disable rule {$r.rule_id|escape}?');">
        <input type="hidden" name="csrf" value="{$csrf|escape}" />
        <input type="hidden" name="ms_op" value="disable_rule" />
        <input type="hidden" name="rule_id" value="{$r.rule_id|escape}" />
        <button type="submit">Disable rule</button>
      </form>
      {/if}
    </td>
  </tr>
  {/foreach}
</table>
<h3>Recent hits</h3>
<table class="ms-table">
  <tr><th>When</th><th>Result</th><th>Rule</th><th>Host (requested)</th><th>URI</th><th>Client IP</th><th>Tools</th></tr>
  {foreach from=$hits item=h}
  <tr>
    <td class="ms-muted">{$h.timestamp|escape}</td>
    <td>{if $h.action == 'denied'}<span class="ms-badge ms-bad">denied</span>{else}<span class="ms-badge ms-warn">{$h.action|escape}</span>{/if}</td>
    <td><a href="/nodeworx/modsecurity/rules?id={$h.rule_id|escape}">{$h.rule_id|escape}</a></td>
    <td class="ms-code">{$h.hostname|escape}</td>
    <td class="ms-code">{$h.uri|escape}</td>
    <td><strong>{$h.client|escape}</strong></td>
    <td>
      {if !$safe_mode && $h.client}
      <form method="post" action="/nodeworx/modsecurity/hits" style="display:inline" onsubmit="return confirm('Whitelist client {$h.client|escape}?');">
        <input type="hidden" name="csrf" value="{$csrf|escape}" />
        <input type="hidden" name="ms_op" value="whitelist_ip" />
        <input type="hidden" name="ip" value="{$h.client|escape}" />
        <button type="submit">Whitelist client</button>
      </form>
      {/if}
    </td>
  </tr>
  {foreachelse}
  <tr><td colspan="7" class="ms-muted">No hits found.</td></tr>
  {/foreach}
</table>
<p class="ms-muted">ModSecurity v{$plugin_version|escape} · by MK</p>
</div>
