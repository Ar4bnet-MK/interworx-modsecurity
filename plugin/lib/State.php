<?php
/**
 * Plugin state store (JSON).
 */

require_once __DIR__ . '/Paths.php';

class Plugin_Modsecurity_State
{
    /**
     * @return array
     */
    public static function defaults()
    {
        return array(
            'version' => '0.4.0',
            'apache_integration' => false,
            'allow_siteworx_disable' => true,
            'fail2ban_bridge' => false,
            'fail2ban_bridge_at' => null,
            'created_at' => gmdate('c'),
            'updated_at' => gmdate('c'),
            'last_deploy_at' => null,
            'last_deploy_ok' => null,
            'setup_completed_at' => null,
            // Domains with Google OAuth callback exclusion (CRS 930120 / ARGS:scope).
            'google_oauth_domains' => array(),
            'notes' => 'Run Setup to install/configure and enable integration.',
        );
    }

    /**
     * @return array
     */
    public static function load()
    {
        $file = Plugin_Modsecurity_Paths::STATE_FILE;
        if (!is_file($file)) {
            $data = self::defaults();
            self::save($data);
            return $data;
        }

        $raw = @file_get_contents($file);
        $data = json_decode((string)$raw, true);
        if (!is_array($data)) {
            $data = self::defaults();
            self::save($data);
            return $data;
        }

        return array_merge(self::defaults(), $data);
    }

    /**
     * @param array $data
     * @return bool
     */
    public static function save(array $data)
    {
        $dir = Plugin_Modsecurity_Paths::STATE_DIR;
        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }
        if (is_dir($dir) && function_exists('posix_geteuid') && posix_geteuid() === 0) {
            @chown($dir, 'iworx');
            @chgrp($dir, 'iworx');
            $root = dirname($dir);
            if (is_dir($root)) {
                @chown($root, 'iworx');
                @chgrp($root, 'iworx');
            }
        }

        $data['updated_at'] = gmdate('c');
        $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        $tmp = $dir . '/plugin.json.tmp.' . getmypid();
        if (@file_put_contents($tmp, $json) === false) {
            return false;
        }
        $ok = @rename($tmp, Plugin_Modsecurity_Paths::STATE_FILE);
        if ($ok && function_exists('posix_geteuid') && posix_geteuid() === 0) {
            @chown(Plugin_Modsecurity_Paths::STATE_FILE, 'iworx');
            @chgrp(Plugin_Modsecurity_Paths::STATE_FILE, 'iworx');
            @chmod(Plugin_Modsecurity_Paths::STATE_FILE, 0644);
        }
        return $ok;
    }

    /**
     * @return bool
     */
    public static function apacheIntegrationEnabled()
    {
        $state = self::load();
        return !empty($state['apache_integration']);
    }
}
