<?php
/**
 * Cross-plugin bridge: ModSecurity ↔ Fail2Ban.
 * Enables apache-modsecurity jail when Fail2Ban plugin is present.
 */

class Plugin_Modsecurity_Bridge
{
    const F2B_JAIL_SNIPPET = '/etc/fail2ban/jail.d/50-iworx-modsecurity.local';
    const F2B_PLUGIN = '/usr/local/interworx/plugins/fail2ban';

    /**
     * @return array{ok:bool,message:string,bridged?:bool}
     */
    public static function enableFail2banJail()
    {
        if (!is_dir(self::F2B_PLUGIN)) {
            return array('ok' => true, 'bridged' => false, 'message' => 'Fail2Ban plugin not installed — skip bridge');
        }

        $content = "; Auto-enabled by InterWorx ModSecurity ↔ Fail2Ban bridge\n"
            . "[apache-modsecurity]\n"
            . "enabled = true\n"
            . "port    = http,https\n"
            . "filter  = apache-modsecurity\n"
            . "logpath = %(apache_error_log)s\n"
            . "maxretry = 3\n"
            . "findtime = 10m\n"
            . "bantime  = 1h\n";

        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            if (!is_dir('/etc/fail2ban/jail.d')) {
                @mkdir('/etc/fail2ban/jail.d', 0755, true);
            }
            @file_put_contents(self::F2B_JAIL_SNIPPET, $content);
            @chmod(self::F2B_JAIL_SNIPPET, 0644);
            $out = array();
            $code = 0;
            @exec('/usr/bin/fail2ban-client reload 2>&1', $out, $code);
            self::markState(true);
            return array(
                'ok' => true,
                'bridged' => true,
                'message' => ($code === 0)
                    ? 'Fail2Ban apache-modsecurity jail enabled'
                    : ('jail file written; reload: ' . implode(' ', $out)),
            );
        }

        // Stage through Fail2Ban priv helper if available.
        $priv = self::F2B_PLUGIN . '/bin/f2b-priv';
        $staging = '/var/lib/iworx-fail2ban/staging';
        if (is_dir($staging) || @mkdir($staging, 0755, true)) {
            @file_put_contents($staging . '/50-iworx-modsecurity.local', $content);
        }
        if (is_executable($priv)) {
            // Prefer dedicated apply if present; else write as root via sudo f2b apply path.
            $out = array();
            $code = 0;
            @exec('sudo -n ' . escapeshellarg($priv) . ' apply-modsec-bridge 2>&1', $out, $code);
            if ($code === 0 || is_file(self::F2B_JAIL_SNIPPET)) {
                self::markState(true);
                return array('ok' => true, 'bridged' => true, 'message' => 'Fail2Ban ModSec jail bridge applied');
            }
        }

        // Non-fatal: document for admin
        self::markState(false);
        return array(
            'ok' => true,
            'bridged' => false,
            'message' => 'Could not write Fail2Ban jail as this user — run Fail2Ban Setup or root once',
        );
    }

    /**
     * @param bool $ok
     */
    private static function markState($ok)
    {
        require_once __DIR__ . '/State.php';
        $s = Plugin_Modsecurity_State::load();
        $s['fail2ban_bridge'] = (bool)$ok;
        $s['fail2ban_bridge_at'] = gmdate('c');
        Plugin_Modsecurity_State::save($s);
    }

    /**
     * @return array
     */
    public static function status()
    {
        return array(
            'fail2ban_plugin' => is_dir(self::F2B_PLUGIN),
            'jail_file' => is_file(self::F2B_JAIL_SNIPPET),
            'filter' => is_file('/etc/fail2ban/filter.d/apache-modsecurity.conf'),
        );
    }
}
