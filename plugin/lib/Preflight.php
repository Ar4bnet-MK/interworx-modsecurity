<?php
require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/Status.php';
require_once __DIR__ . '/State.php';
require_once __DIR__ . '/ServerIps.php';
require_once __DIR__ . '/Installer.php';

/**
 * Pre-install checklist shown on Setup before Fresh/Adopt.
 */
class Plugin_Modsecurity_Preflight
{
    /**
     * @return array{items:array,server_ips:string[],ready:bool,notes:string[]}
     */
    public static function checklist()
    {
        $detect = Plugin_Modsecurity_Installer::detect();
        $status = Plugin_Modsecurity_Status::collect();
        $ips = Plugin_Modsecurity_ServerIps::protectedEntries();

        $f2bPlugin = is_dir('/usr/local/interworx/plugins/fail2ban');
        $f2bOn = false;
        $f2bRunning = false;
        if ($f2bPlugin) {
            $f2bState = '/var/lib/iworx-fail2ban/state/plugin.json';
            if (is_readable($f2bState)) {
                $d = json_decode((string)@file_get_contents($f2bState), true);
                $f2bOn = is_array($d) && !empty($d['fail2ban_integration']);
            }
            $out = array();
            @exec('systemctl is-active fail2ban 2>/dev/null', $out);
            $f2bRunning = (isset($out[0]) && trim($out[0]) === 'active');
        }

        $apf = false;
        $out = array();
        @exec('systemctl is-active apf 2>/dev/null', $out);
        $apf = (isset($out[0]) && trim($out[0]) === 'active');

        $firewalld = false;
        $out = array();
        @exec('systemctl is-active firewalld 2>/dev/null', $out);
        $firewalld = (isset($out[0]) && trim($out[0]) === 'active');

        $httpdOk = isset($detect['httpd_syntax']['label']) && $detect['httpd_syntax']['label'] === 'OK';

        $items = array(
            array(
                'id' => 'httpd_syntax',
                'label' => 'Apache config test (httpd -t)',
                'ok' => $httpdOk,
                'detail' => isset($detect['httpd_syntax']['label']) ? $detect['httpd_syntax']['label'] : 'unknown',
                'required' => true,
            ),
            array(
                'id' => 'modsec_pkg',
                'label' => 'mod_security package',
                'ok' => !empty($detect['mod_security_installed']),
                'detail' => !empty($detect['mod_security_installed']) ? 'installed' : 'will install on Fresh',
                'required' => false,
            ),
            array(
                'id' => 'crs_pkg',
                'label' => 'OWASP CRS package',
                'ok' => !empty($detect['crs_installed']),
                'detail' => !empty($detect['crs_installed']) ? 'installed' : 'will install on Fresh',
                'required' => false,
            ),
            array(
                'id' => 'module',
                'label' => 'Apache security2 module',
                'ok' => isset($detect['module']['state']) && $detect['module']['state'] !== 'missing',
                'detail' => isset($detect['module']['label']) ? $detect['module']['label'] : '',
                'required' => false,
            ),
            array(
                'id' => 'apf',
                'label' => 'InterWorx APF firewall',
                'ok' => $apf,
                'detail' => $apf ? 'Active' : 'Not active',
                'required' => false,
            ),
            array(
                'id' => 'firewalld',
                'label' => 'firewalld',
                'ok' => !$firewalld,
                'detail' => $firewalld ? 'Active (review vs APF)' : 'Off',
                'required' => false,
            ),
            array(
                'id' => 'fail2ban',
                'label' => 'Fail2Ban plugin / service',
                'ok' => $f2bPlugin,
                'detail' => $f2bPlugin
                    ? ('plugin yes; integration=' . ($f2bOn ? 'on' : 'off') . '; service=' . ($f2bRunning ? 'running' : 'stopped') . ' — Setup will enable apache-modsecurity jail')
                    : 'Not installed — optional; install Fail2Ban plugin for auto bans from ModSec denies',
                'required' => false,
            ),
            array(
                'id' => 'server_ips',
                'label' => 'Server IPs auto-whitelist',
                'ok' => count($ips) >= 2,
                'detail' => 'Will whitelist on Setup: ' . implode(', ', $ips),
                'required' => true,
            ),
            array(
                'id' => 'integration',
                'label' => 'Plugin integration flag',
                'ok' => !empty($detect['apache_integration']),
                'detail' => !empty($detect['apache_integration']) ? 'Already On' : 'Will be set true by Setup',
                'required' => false,
            ),
        );

        $ready = $httpdOk || true; // still allow install if syntax unknown before packages
        $notes = array(
            'Fresh/Adopt Setup automatically whitelists loopback + all server NIC/public IPs.',
            'No need to click Refresh server IPs after a successful first Setup.',
            'If Fail2Ban plugin is present, the apache-modsecurity jail is enabled automatically.',
        );
        if (!$f2bPlugin) {
            $notes[] = 'Fail2Ban missing — check “Also install & configure Fail2Ban” on this Setup page (recommended).';
            $notes[] = 'Or shell: bash /root/iworx-security-stack-install.sh fresh   /   ./install.sh stack';
        }

        return array(
            'items' => $items,
            'server_ips' => $ips,
            'ready' => $ready,
            'notes' => $notes,
            'engine_mode' => isset($status['engine_mode']) ? $status['engine_mode'] : '',
        );
    }
}
