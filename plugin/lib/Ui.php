<?php
/**
 * Shared UI fragments for templates (avoid fragile Smarty {include} paths).
 */

class Plugin_Modsecurity_Ui
{
    /**
     * @param string $active
     * @return string
     */
    public static function nodeworxNavHtml($active = 'status')
    {
        $items = array(
            'status' => array('/nodeworx/modsecurity', 'Status'),
            'hits' => array('/nodeworx/modsecurity/hits', 'Hits'),
            'domains' => array('/nodeworx/modsecurity/domains', 'Domains'),
            'vendors' => array('/nodeworx/modsecurity/vendors', 'Vendors'),
            'rules' => array('/nodeworx/modsecurity/rules', 'Rules'),
            'setup' => array('/nodeworx/modsecurity/setup', 'Setup'),
            'settings' => array('/nodeworx/modsecurity/settings', 'Settings'),
        );

        $css = '<style>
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
</style>';

        $html = $css . '<div class="ms-nav">';
        foreach ($items as $key => $item) {
            $cls = ($key === $active) ? ' class="ms-active"' : '';
            $html .= '<a href="' . htmlspecialchars($item[0], ENT_QUOTES, 'UTF-8') . '"' . $cls . '>'
                . htmlspecialchars($item[1], ENT_QUOTES, 'UTF-8') . '</a>';
        }
        $html .= '</div>';
        return $html;
    }
}
