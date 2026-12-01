<?php
/**
 * Stage managed Apache/ModSecurity files and apply via modsec-priv.
 */

require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/State.php';
require_once __DIR__ . '/RootExec.php';

class Plugin_Modsecurity_ManagedApply
{
    const STAGING = '/var/lib/iworx-modsecurity/staging';

    /**
     * @param array $writes map absolute path => content
     * @param array $deletes absolute paths to remove
     * @param bool $reload run apachectl graceful after apply
     * @return array{ok:bool,message:string,method?:string}
     */
    public static function apply(array $writes, array $deletes = array(), $reload = true)
    {
        if (!Plugin_Modsecurity_State::apacheIntegrationEnabled()) {
            return array('ok' => false, 'message' => 'Refused: apache_integration is false');
        }

        if (!is_dir(self::STAGING)) {
            @mkdir(self::STAGING, 0755, true);
        }

        $manifest = array();
        foreach ($writes as $path => $content) {
            $path = (string)$path;
            if ($path === '' || $path[0] !== '/') {
                return array('ok' => false, 'message' => 'Invalid target path');
            }
            // Only allow writing under known managed trees / plugin includes.
            if (!self::allowedPath($path)) {
                return array('ok' => false, 'message' => 'Path not allowed: ' . $path);
            }
            $token = 'f_' . md5($path);
            $blob = self::STAGING . '/' . $token;
            if (@file_put_contents($blob, $content) === false) {
                return array('ok' => false, 'message' => 'Failed staging ' . $path);
            }
            $manifest[$path] = $blob;
        }

        $delClean = array();
        foreach ($deletes as $path) {
            $path = (string)$path;
            if ($path !== '' && self::allowedPath($path)) {
                $delClean[] = $path;
            }
        }

        @file_put_contents(
            self::STAGING . '/files.json',
            json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)
        );
        @file_put_contents(
            self::STAGING . '/delete.list',
            $delClean ? (implode("\n", $delClean) . "\n") : ''
        );
        @file_put_contents(
            self::STAGING . '/reload.flag',
            $reload ? "1\n" : "0\n"
        );

        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            return self::applyAsRoot($manifest, $delClean, $reload);
        }

        $r = Plugin_Modsecurity_RootExec::run('apply-managed');
        $ok = !empty($r['ok']) || stripos($r['raw'], 'apply-managed ok') !== false;
        return array(
            'ok' => $ok,
            'message' => $ok
                ? 'Managed config applied' . ($reload ? ' + Apache reloaded' : '')
                : ('Apply failed: ' . ($r['raw'] !== '' ? $r['raw'] : ($r['error'] ?? 'unknown'))),
            'method' => isset($r['method']) ? $r['method'] : null,
        );
    }

    /**
     * @param string $path
     * @return bool
     */
    public static function allowedPath($path)
    {
        $allowedPrefixes = array(
            Plugin_Modsecurity_Paths::MANAGED_DIR . '/',
            Plugin_Modsecurity_Paths::LIVE_CRS_SETUP,
            '/etc/httpd/conf.d/zz-iworx-modsecurity-managed.conf',
            '/etc/httpd/modsecurity.d/crs-setup.conf',
            '/etc/httpd/modsecurity.d/activated_rules/',
        );
        foreach ($allowedPrefixes as $p) {
            if ($path === $p || strpos($path, rtrim($p, '/')) === 0) {
                // Prefer managed subtree
                if (strpos($path, Plugin_Modsecurity_Paths::MANAGED_DIR) === 0) {
                    return true;
                }
                if ($path === Plugin_Modsecurity_Paths::LIVE_CRS_SETUP
                    || $path === '/etc/httpd/conf.d/zz-iworx-modsecurity-managed.conf'
                ) {
                    return true;
                }
                if (strpos($path, '/etc/httpd/modsecurity.d/activated_rules/') === 0) {
                    return true;
                }
            }
        }
        return (strpos($path, Plugin_Modsecurity_Paths::MANAGED_DIR . '/') === 0)
            || $path === Plugin_Modsecurity_Paths::MANAGED_ENGINE
            || $path === Plugin_Modsecurity_Paths::MANAGED_DISABLED
            || $path === Plugin_Modsecurity_Paths::MANAGED_USER_RULES
            || $path === Plugin_Modsecurity_Paths::LIVE_CRS_SETUP
            || $path === '/etc/httpd/conf.d/zz-iworx-modsecurity-managed.conf'
            || $path === '/etc/httpd/modsecurity.d/00-iworx-whitelist.conf'
            || $path === '/etc/httpd/modsecurity.d/00-iworx-self-allow.conf';
    }

    /**
     * @param array $manifest
     * @param array $deletes
     * @param bool $reload
     * @return array
     */
    private static function applyAsRoot(array $manifest, array $deletes, $reload)
    {
        foreach ($deletes as $path) {
            if (is_file($path) || is_link($path)) {
                @unlink($path);
            }
        }
        foreach ($manifest as $path => $blob) {
            if (!is_file($blob)) {
                continue;
            }
            $dir = dirname($path);
            if (!is_dir($dir)) {
                @mkdir($dir, 0755, true);
            }
            @file_put_contents($path, file_get_contents($blob));
            @chmod($path, 0644);
        }
        $out = array();
        $code = 0;
        @exec('/usr/sbin/apachectl -t 2>&1', $out, $code);
        if ($code !== 0) {
            return array('ok' => false, 'message' => implode("\n", $out), 'method' => 'root-direct');
        }
        if ($reload) {
            $out2 = array();
            $code2 = 0;
            @exec('/usr/sbin/apachectl graceful 2>&1', $out2, $code2);
            if ($code2 !== 0) {
                return array('ok' => false, 'message' => implode("\n", $out2), 'method' => 'root-direct');
            }
        }
        return array('ok' => true, 'message' => 'Managed config applied', 'method' => 'root-direct');
    }
}
