{literal}
<style>
.ms-wrap{font-family:inherit}
.ms-table{width:100%;border-collapse:collapse;margin-top:12px}
.ms-table th,.ms-table td{border-bottom:1px solid #444;padding:8px;text-align:left;font-size:13px}
.ms-badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:12px}
.ms-ok{background:#e6f4ea;color:#137333}
.ms-bad{background:#fce8e6;color:#c5221f}
.ms-warn{background:#fef7e0;color:#b06000}
.ms-card{border:1px solid #444;padding:12px;margin:10px 0;background:rgba(255,255,255,0.04)}
.ms-muted{color:#888;font-size:12px}
button{padding:4px 10px;cursor:pointer}

.ms-brand{display:inline-block;margin-left:6px;padding:1px 7px;border:1px solid #0f766e;border-radius:4px;font-size:11px;font-weight:600;letter-spacing:.06em;vertical-align:middle}
.ms-brandbar{margin:0 0 10px;font-size:13px;color:#888}
</style>
{/literal}
<div class="ms-wrap">
  <p>Server ModSecurity engine: <strong>{$engine_mode|escape}</strong></p>
  {if $result}<div class="ms-card">{if $result.ok}<span class="ms-badge ms-ok">OK</span>{else}<span class="ms-badge ms-bad">FAIL</span>{/if} {$result.message|escape}</div>{/if}
  {if $safe_mode}
  <div class="ms-card"><span class="ms-badge ms-warn">SAFE MODE</span> Domain toggles unavailable until NodeWorx Setup enables integration.</div>
  {elseif !$can_toggle}
  <div class="ms-card"><span class="ms-badge ms-warn">LOCKED</span> SiteWorx domain disable is turned off by the administrator.</div>
  {/if}
  <table class="ms-table">
    <tr><th>Domain</th><th>ModSecurity</th><th>Action</th></tr>
    {foreach from=$domains item=d}
      <tr>
        <td>{$d.domain|escape}</td>
        <td>{if $d.enabled}<span class="ms-badge ms-ok">On</span>{else}<span class="ms-badge ms-bad">Off</span>{/if}</td>
        <td>
          {if $can_toggle}
            {if $d.enabled}
            <form method="post" action="/siteworx/modsecurity" style="display:inline" onsubmit="return confirm('Turn ModSecurity OFF for {$d.domain|escape}?');">
              <input type="hidden" name="csrf" value="{$csrf|escape}" />
              <input type="hidden" name="ms_op" value="domain_off" />
              <input type="hidden" name="domain" value="{$d.domain|escape}" />
              <button type="submit">Turn Off</button>
            </form>
            {else}
            <form method="post" action="/siteworx/modsecurity" style="display:inline">
              <input type="hidden" name="csrf" value="{$csrf|escape}" />
              <input type="hidden" name="ms_op" value="domain_on" />
              <input type="hidden" name="domain" value="{$d.domain|escape}" />
              <button type="submit">Turn On</button>
            </form>
            {/if}
          {else}
            <span class="ms-muted">{$d.note|escape}</span>
          {/if}
        </td>
      </tr>
    {foreachelse}
      <tr><td colspan="3" class="ms-muted">No domains found for this account.</td></tr>
    {/foreach}
  </table>
  <p class="ms-muted">ModSecurity v{$plugin_version|escape} · by MK</p>
</div>
