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
  <a href="/nodeworx/modsecurity/rules" class="ms-active">Rules</a>
  <a href="/nodeworx/modsecurity/setup">Setup</a>
  <a href="/nodeworx/modsecurity/settings">Settings</a>
</div>

{if $result}
<div class="ms-card">{if $result.ok}<span class="ms-badge ms-ok">OK</span>{else}<span class="ms-badge ms-bad">FAIL</span>{/if} {$result.message|escape}</div>
{/if}
{if $safe_mode}
<div class="ms-card"><span class="ms-badge ms-warn">SAFE MODE</span> Run Setup before disabling rules.</div>
{/if}

<div class="ms-card">
  <form method="get" action="/nodeworx/modsecurity/rules" class="ms-row">
    <label>Lookup Rule ID
      <input type="text" name="id" value="{$lookup_id|escape}" placeholder="e.g. 949110" />
    </label>
    <button type="submit">Find</button>
  </form>
  {if $lookup_id}
    {if $lookup_rule}
      <p><strong>Found</strong> rule <code>{$lookup_rule.rule_id|escape}</code> in
        <span class="ms-code">{$lookup_rule.file|escape}</span> line {$lookup_rule.line|escape}</p>
      <pre>{$lookup_rule.snippet|escape}</pre>
      {if !$safe_mode}
      <form method="post" action="/nodeworx/modsecurity/rules" class="ms-row" onsubmit="return confirm('Globally disable rule {$lookup_rule.rule_id|escape}?');">
        <input type="hidden" name="csrf" value="{$csrf|escape}" />
        <input type="hidden" name="ms_op" value="disable_rule" />
        <input type="hidden" name="rule_id" value="{$lookup_rule.rule_id|escape}" />
        <button type="submit">Disable this rule globally</button>
      </form>
      {/if}
    {else}
      <p class="ms-muted">No matching rule definition found for ID {$lookup_id|escape}.</p>
    {/if}
  {/if}
</div>

<div class="ms-card">
  <strong>Disabled rule IDs</strong>
  <table class="ms-table">
    <tr><th>Rule ID</th><th>Action</th></tr>
    {foreach from=$disabled_ids item=did}
    <tr>
      <td class="ms-code">{$did|escape}</td>
      <td>
        {if !$safe_mode}
        <form method="post" action="/nodeworx/modsecurity/rules" style="display:inline">
          <input type="hidden" name="csrf" value="{$csrf|escape}" />
          <input type="hidden" name="ms_op" value="enable_rule" />
          <input type="hidden" name="rule_id" value="{$did|escape}" />
          <button type="submit">Re-enable</button>
        </form>
        {/if}
      </td>
    </tr>
    {foreachelse}
    <tr><td colspan="2" class="ms-muted">No rules disabled via plugin.</td></tr>
    {/foreach}
  </table>
  {if !$safe_mode}
  <form method="post" action="/nodeworx/modsecurity/rules" class="ms-row" onsubmit="return confirm('Globally disable this rule ID?');">
    <input type="hidden" name="csrf" value="{$csrf|escape}" />
    <input type="hidden" name="ms_op" value="disable_rule" />
    <input type="text" name="rule_id" placeholder="Rule ID to disable" required />
    <button type="submit">Disable rule</button>
  </form>
  {/if}
</div>

<h3>Activated / local rule files</h3>
<table class="ms-table">
  <tr><th>File</th><th>Rule IDs</th><th>Samples</th><th>Modified</th></tr>
  {foreach from=$rule_files item=f}
  <tr>
    <td class="ms-code">{$f.name|escape}</td>
    <td>{$f.rule_id_count|escape}</td>
    <td class="ms-muted">{foreach from=$f.sample_ids item=id name=ids}<a href="/nodeworx/modsecurity/rules?id={$id|escape}">{$id|escape}</a>{if !$smarty.foreach.ids.last}, {/if}{/foreach}</td>
    <td class="ms-muted">{$f.mtime|escape}</td>
  </tr>
  {/foreach}
</table>
<p class="ms-muted">ModSecurity v{$plugin_version|escape} · by MK</p>
</div>
