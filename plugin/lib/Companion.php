<?php
/**
 * Install / configure Fail2Ban companion from ModSecurity Setup (max security).
 */
require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/RootExec.php';

class Plugin_Modsecurity_Companion
{
    const F2B_DST = '/usr/local/interworx/plugins/fail2ban';

    /**
     * @return bool
     */
    public static function fail2banPluginPresent()
    {
        return is_file(self::F2B_DST . '/plugin.ini');
    }

    /**
     * @return string|null
     */
    public static function findFail2banPackage()
    {
        $candidates = array(
            '/root/iworx-fail2ban-release/interworx-fail2ban-0.4.2',
            '/root/iworx-fail2ban-release/interworx-fail2ban-0.4.1',
            '/root/iworx-fail2ban-release/interworx-fail2ban-0.4.0',
            '/usr/local/src/interworx-fail2ban-0.4.2',
            '/usr/local/src/interworx-fail2ban-0.4.1',
            '/opt/iworx/interworx-fail2ban-0.4.2',
        );
        foreach (glob('/root/iworx-fail2ban-release/interworx-fail2ban-*') ?: array() as $d) {
            $candidates[] = $d;
        }
        foreach (glob('/usr/local/src/interworx-fail2ban-*') ?: array() as $d) {
            $candidates[] = $d;
        }
        $sib = dirname(dirname(dirname(__DIR__))) . '/interworx-fail2ban-*';
        foreach (glob($sib) ?: array() as $d) {
            $candidates[] = $d;
        }

        $seen = array();
        foreach ($candidates as $cand) {
            $cand = rtrim((string)$cand, '/');
            if ($cand === '' || isset($seen[$cand])) {
                continue;
            }
            $seen[$cand] = true;
            if (self::isValidPackageDir($cand)) {
                return $cand;
            }
        }
        return null;
    }

    /**
     * @param string $dir
     * @return bool
     */
    public static function isValidPackageDir($dir)
    {
        return is_dir($dir . '/plugin')
            && is_file($dir . '/plugin/plugin.ini')
            && is_readable($dir . '/plugin/Plugin/Fail2ban.php');
    }

    /**
     * @return array{available:bool,present:bool,package:?string,detail:string}
     */
    public static function availability()
    {
        if (self::fail2banPluginPresent()) {
            return array(
                'available' => true,
                'present' => true,
                'package' => null,
                'detail' => 'Fail2Ban plugin already on disk — Setup will configure it',
            );
        }
        $pkg = self::findFail2banPackage();
        if ($pkg) {
            return array(
                'available' => true,
                'present' => false,
                'package' => $pkg,
                'detail' => 'Will install from ' . $pkg,
            );
        }
        return array(
            'available' => false,
            'present' => false,
            'package' => null,
            'detail' => 'Unpack interworx-fail2ban-*.tar.gz under /root/iworx-fail2ban-release/ first',
        );
    }

    /**
     * @param string $mode fresh|adopt
     * @return array{ok:bool,message:string,steps:array}
     */
    public static function installFail2ban($mode = 'fresh')
    {
        $mode = ($mode === 'adopt') ? 'adopt' : 'fresh';
        $steps = array();

        $avail = self::availability();
        if (!$avail['available']) {
            return array(
                'ok' => false,
                'message' => 'Cannot install Fail2Ban: ' . $avail['detail'],
                'steps' => array(array('step' => 'locate_package', 'ok' => false, 'message' => $avail['detail'])),
            );
        }

        if (!self::fail2banPluginPresent()) {
            $pkg = $avail['package'];
            if (!is_dir(Plugin_Modsecurity_Paths::STAGING_DIR)) {
                @mkdir(Plugin_Modsecurity_Paths::STAGING_DIR, 0755, true);
            }
            @file_put_contents(Plugin_Modsecurity_Paths::STAGING_DIR . '/companion-src.path', $pkg . "\n");
            @file_put_contents(Plugin_Modsecurity_Paths::STAGING_DIR . '/companion-mode.txt', $mode . "\n");
            $r = Plugin_Modsecurity_RootExec::run('install-companion-fail2ban');
            $steps[] = array(
                'step' => 'copy_fail2ban_plugin',
                'ok' => !empty($r['ok']) || self::fail2banPluginPresent(),
                'message' => !empty($r['ok']) ? ($r['raw'] ?: 'plugin copied') : ($r['raw'] ?: $r['error'] ?? 'copy failed'),
            );
            if (empty($steps[count($steps) - 1]['ok'])) {
                return array('ok' => false, 'message' => 'Failed to copy Fail2Ban plugin', 'steps' => $steps);
            }
        } else {
            $steps[] = array('step' => 'copy_fail2ban_plugin', 'ok' => true, 'message' => 'already present');
        }

        $enableOut = array();
        $enableCode = 0;
        if (is_executable('/home/interworx/bin/nodeworx.pex')) {
            @exec(
                '/home/interworx/bin/nodeworx.pex -u -n -c Plugins -a edit --plugin_name fail2ban --status 1 2>&1',
                $enableOut,
                $enableCode
            );
        }
        $steps[] = array(
            'step' => 'enable_fail2ban_plugin',
            'ok' => true,
            'message' => $enableCode === 0 ? 'enabled' : ('enable note: ' . implode(' ', $enableOut)),
        );

        if (!is_file(self::F2B_DST . '/lib/Installer.php')) {
            $steps[] = array('step' => 'fail2ban_setup', 'ok' => false, 'message' => 'Installer.php missing after copy');
            return array('ok' => false, 'message' => 'Fail2Ban plugin incomplete', 'steps' => $steps);
        }

        require_once self::F2B_DST . '/lib/Installer.php';
        $result = Plugin_Fail2ban_Installer::setup($mode);
        $steps[] = array(
            'step' => 'fail2ban_setup',
            'ok' => !empty($result['ok']),
            'message' => isset($result['message']) ? $result['message'] : '',
        );
        if (!empty($result['steps']) && is_array($result['steps'])) {
            foreach ($result['steps'] as $s) {
                $steps[] = array(
                    'step' => 'f2b:' . (isset($s['step']) ? $s['step'] : '?'),
                    'ok' => !empty($s['ok']),
                    'message' => isset($s['message']) ? $s['message'] : '',
                );
            }
        }
        $ok = !empty($result['ok']);

        return array(
            'ok' => $ok,
            'message' => $ok
                ? "Fail2Ban companion installed/configured ($mode)."
                : 'Fail2Ban companion setup failed.',
            'steps' => $steps,
        );
    }
}
