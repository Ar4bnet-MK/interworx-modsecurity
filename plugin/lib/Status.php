<?php
/**
 * Read-only ModSecurity status collector.
 * Uses file checks + privileged probes so NodeWorx (iworx user) does not
 * falsely report Module Missing / httpd -t FAIL.
 */

require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/State.php';
require_once __DIR__ . '/RootExec.php';

class Plugin_Modsecurity_Status
{
    /**
     * @return array
     */
    public static function collect()
    {
        $state = Plugin_Modsecurity_State::load();
        $module = self::moduleStatus();
        $syntax = self::httpdSyntax();

        $data = array(
            'module_loaded' => ($module['state'] === 'loaded' || $module['state'] === 'installed'),
            'module' => $module,
            'modules_conf_exists' => is_file(Plugin_Modsecurity_Paths::MODULES_CONF),
            'engine_mode' => self::detectEngineMode(),
            'crs_version' => self::detectCrsVersion(),
            'paranoia_level' => self::detectParanoiaLevel(),
            'wordpress_exclusions' => self::wordpressExclusionsEnabled(),
            'audit_logging' => self::auditLoggingStatus(),
            'body_limits' => self::detectBodyLimits(),
            'custom_files' => self::listCustomFiles(),
            'vendors' => self::vendorSummary(),
            'apache_integration' => !empty($state['apache_integration']),
            'allow_siteworx_disable' => !empty($state['allow_siteworx_disable']),
            'last_deploy_at' => $state['last_deploy_at'],
            'last_deploy_ok' => $state['last_deploy_ok'],
            'httpd_syntax_ok' => !empty($syntax['ok']),
            'httpd_syntax' => $syntax,
            'packages' => self::packageVersions(),
            'plugin_version' => '0.5.7',
            'warnings' => array(),
        );
        $data['warnings'] = self::buildWarnings($state, $data);
        return $data;
    }

    /**
     * @return array{state:string,label:string,so_exists:bool,loadmodule:bool,detail:string}
     */
    public static function moduleStatus()
    {
        $so = '/usr/lib64/httpd/modules/mod_security2.so';
        if (!is_file($so)) {
            // common alternate paths
            foreach (array('/usr/lib/httpd/modules/mod_security2.so', '/usr/lib64/apache2/modules/mod_security2.so') as $alt) {
                if (is_file($alt)) {
                    $so = $alt;
                    break;
                }
            }
        }
        $so_exists = is_file($so);

        $loadmodule = false;
        $conf = Plugin_Modsecurity_Paths::MODULES_CONF;
        if (is_readable($conf)) {
            $content = (string)@file_get_contents($conf);
            // active (non-commented) LoadModule line
            if (preg_match('/^\s*LoadModule\s+security2_module\b/mi', $content)) {
                $loadmodule = true;
            }
        }

        // Privileged runtime probe
        $probe = Plugin_Modsecurity_RootExec::run('modules');
        if (($probe['ok'] || stripos($probe['raw'], 'security2_module') !== false)
            && stripos($probe['raw'], 'security2_module') !== false) {
            return array(
                'state' => 'loaded',
                'label' => 'Loaded',
                'so_exists' => $so_exists,
                'loadmodule' => $loadmodule,
                'detail' => 'Confirmed via httpd -M (' . $probe['method'] . ')',
            );
        }

        if ($so_exists && $loadmodule) {
            return array(
                'state' => 'installed',
                'label' => 'Installed',
                'so_exists' => true,
                'loadmodule' => true,
                'detail' => 'mod_security2.so present and LoadModule enabled'
                    . ($probe['method'] === 'unavailable'
                        ? ' (runtime httpd -M unavailable as this user)'
                        : ' (httpd -M probe inconclusive)'),
            );
        }

        return array(
            'state' => 'missing',
            'label' => 'Missing',
            'so_exists' => $so_exists,
            'loadmodule' => $loadmodule,
            'detail' => 'Module binary or LoadModule directive not found',
        );
    }

    /**
     * @return array{ok:?bool,label:string,output:string,method:string}
     */
    public static function httpdSyntax()
    {
        $probe = Plugin_Modsecurity_RootExec::run('configtest');
        if ($probe['method'] === 'unavailable') {
            // Do NOT report FAIL for permission-limited panel user.
            return array(
                'ok' => null,
                'label' => 'Unknown',
                'output' => isset($probe['error']) ? $probe['error'] : 'Cannot run apachectl as this user',
                'method' => $probe['method'],
            );
        }

        $ok = !empty($probe['ok']) || (stripos($probe['raw'], 'Syntax OK') !== false);
        return array(
            'ok' => $ok,
            'label' => $ok ? 'OK' : 'FAIL',
            'output' => $probe['raw'] !== '' ? $probe['raw'] : (isset($probe['error']) ? $probe['error'] : ''),
            'method' => $probe['method'],
        );
    }

    /**
     * Backward-compatible boolean helpers.
     */
    public static function isModuleLoaded()
    {
        $m = self::moduleStatus();
        return ($m['state'] === 'loaded' || $m['state'] === 'installed');
    }

    public static function httpdSyntaxOk()
    {
        $s = self::httpdSyntax();
        return ($s['ok'] === true);
    }

    /**
     * @return string
     */
    public static function detectEngineMode()
    {
        $files = array(
            Plugin_Modsecurity_Paths::LIVE_ENGINE_CONF,
            Plugin_Modsecurity_Paths::LIVE_MODSEC_CONF,
        );

        $mode = 'Unknown';
        foreach ($files as $file) {
            if (!is_readable($file)) {
                continue;
            }
            $content = @file_get_contents($file);
            if ($content === false) {
                continue;
            }
            if (preg_match('/^\s*SecRuleEngine\s+(\S+)/mi', $content, $m)) {
                $mode = $m[1];
            }
        }
        return $mode;
    }

    /**
     * @return string
     */
    public static function detectCrsVersion()
    {
        $setup = Plugin_Modsecurity_Paths::LIVE_CRS_SETUP;
        if (is_readable($setup)) {
            $content = (string)@file_get_contents($setup);
            if (preg_match('/OWASP_CRS\/([0-9.]+)/', $content, $m)) {
                return $m[1];
            }
            if (preg_match('/Core Rule Set ver\.?\s*([0-9.]+)/i', $content, $m)) {
                return $m[1];
            }
            if (preg_match('/setvar:tx\.crs_setup_version=([0-9]+)/', $content, $m)) {
                $v = $m[1];
                if (strlen($v) === 3) {
                    return $v[0] . '.' . $v[1] . '.' . $v[2];
                }
                return $v;
            }
        }

        $out = array();
        @exec('rpm -q --qf "%{VERSION}" mod_security_crs 2>/dev/null', $out);
        if (!empty($out[0]) && strpos($out[0], 'not installed') === false) {
            return $out[0];
        }
        return 'unknown';
    }

    /**
     * @return string
     */
    public static function detectParanoiaLevel()
    {
        $setup = Plugin_Modsecurity_Paths::LIVE_CRS_SETUP;
        if (!is_readable($setup)) {
            return '1 (default)';
        }
        $content = (string)@file_get_contents($setup);
        // Only match uncommented SecAction blocks roughly
        if (preg_match('/^\s*SecAction[\s\S]{0,500}?setvar:tx\.paranoia_level=([0-9]+)/m', $content, $m)) {
            // ensure this SecAction isn't inside a comment-only region: crude check
            return $m[1];
        }
        return '1 (default)';
    }

    /**
     * @return bool
     */
    public static function wordpressExclusionsEnabled()
    {
        $files = array(
            Plugin_Modsecurity_Paths::LIVE_MODSEC_CONF,
            Plugin_Modsecurity_Paths::LIVE_ENGINE_CONF,
            Plugin_Modsecurity_Paths::LIVE_CRS_SETUP,
            Plugin_Modsecurity_Paths::MANAGED_DIR . '/crs_exclusions.conf',
            Plugin_Modsecurity_Paths::ACTIVATED_RULES . '/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf',
        );
        foreach ($files as $file) {
            if (!is_readable($file)) {
                continue;
            }
            $content = (string)@file_get_contents($file);
            // Match active (non-comment) setvar lines, including multiline SecAction.
            if (preg_match('/^\s*[^#\n]*crs_exclusions_wordpress\s*=\s*1/m', $content)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return array
     */
    public static function auditLoggingStatus()
    {
        $status = array(
            'serial_log' => Plugin_Modsecurity_Paths::AUDIT_LOG,
            'serial_writable' => false,
            'concurrent_dir' => Plugin_Modsecurity_Paths::AUDIT_DIR,
            'concurrent_ok' => false,
            'issue' => null,
        );

        $log = Plugin_Modsecurity_Paths::AUDIT_LOG;
        $status['serial_writable'] = (is_file($log) && is_writable($log))
            || (!is_file($log) && is_writable(dirname($log)));

        $httpd_log_dir = '/var/log/httpd';
        $perms = @fileperms($httpd_log_dir);
        if ($perms !== false) {
            $mode = $perms & 0777;
            if ($mode === 0700) {
                $status['issue'] = '/var/log/httpd is mode 0700 root:root; Apache cannot create concurrent audit subdirs (Permission denied).';
            }
        }

        if ($status['issue'] === null && is_dir(Plugin_Modsecurity_Paths::AUDIT_DIR) && is_writable(Plugin_Modsecurity_Paths::AUDIT_DIR)) {
            $status['concurrent_ok'] = true;
        }

        return $status;
    }

    /**
     * @return array
     */
    public static function detectBodyLimits()
    {
        $limits = array(
            'SecRequestBodyLimit' => null,
            'SecRequestBodyNoFilesLimit' => null,
            'SecRequestBodyInMemoryLimit' => null,
        );
        $files = array(
            Plugin_Modsecurity_Paths::LIVE_MODSEC_CONF,
            Plugin_Modsecurity_Paths::LIVE_ENGINE_CONF,
        );
        foreach ($files as $file) {
            if (!is_readable($file)) {
                continue;
            }
            $content = (string)@file_get_contents($file);
            foreach (array_keys($limits) as $key) {
                if (preg_match('/^\s*' . preg_quote($key, '/') . '\s+(\d+)/mi', $content, $m)) {
                    $limits[$key] = (int)$m[1];
                }
            }
        }
        return $limits;
    }

    /**
     * @return array
     */
    public static function listCustomFiles()
    {
        $patterns = array(
            '/etc/httpd/conf.d/*modsec*',
            '/etc/httpd/conf.d/zz*.conf',
            '/etc/httpd/conf.d/zzz*.conf',
            '/etc/httpd/modsecurity.d/*.conf',
        );
        $files = array();
        foreach ($patterns as $pattern) {
            foreach (glob($pattern) ?: array() as $path) {
                if (is_file($path)) {
                    $files[$path] = array(
                        'path' => $path,
                        'size' => filesize($path),
                        'mtime' => date('c', filemtime($path)),
                    );
                }
            }
        }
        ksort($files);
        return array_values($files);
    }

    /**
     * @return array
     */
    public static function vendorSummary()
    {
        $activated = Plugin_Modsecurity_Paths::ACTIVATED_RULES;
        $count = 0;
        if (is_dir($activated)) {
            foreach (glob($activated . '/*.conf') ?: array() as $f) {
                $count++;
            }
        }
        return array(
            array(
                'id' => 'owasp_crs',
                'name' => 'OWASP CRS',
                'version' => self::detectCrsVersion(),
                'enabled' => ($count > 0),
                'rule_files' => $count,
                'source' => 'rpm/mod_security_crs',
            ),
        );
    }

    /**
     * @return array
     */
    public static function packageVersions()
    {
        $pkgs = array();
        foreach (array('mod_security', 'mod_security_crs') as $pkg) {
            $out = array();
            @exec('rpm -q ' . escapeshellarg($pkg) . ' 2>/dev/null', $out);
            $pkgs[$pkg] = isset($out[0]) ? $out[0] : 'not installed';
        }
        return $pkgs;
    }

    /**
     * @param array $state
     * @param array $data
     * @return array
     */
    public static function buildWarnings(array $state, array $data = array())
    {
        $warnings = array();
        if (empty($state['apache_integration'])) {
            $warnings[] = 'Plugin apache_integration is OFF. UI is read-only; live Apache ModSecurity config is unchanged.';
        }
        if (empty($data['wordpress_exclusions'])) {
            $warnings[] = 'Official CRS WordPress exclusions are not enabled (tx.crs_exclusions_wordpress).';
        }
        if (!empty($data['audit_logging']['issue'])) {
            $warnings[] = $data['audit_logging']['issue'];
        }
        if (is_file(Plugin_Modsecurity_Paths::LIVE_WHITELIST)) {
            $warnings[] = 'Broad whitelist.conf is present and may disable SQLi/XSS rules on common paths.';
        }
        $junk = Plugin_Modsecurity_Paths::ACTIVATED_RULES . '/ervice completed and consumed the indicated resources.';
        if (is_file($junk)) {
            $warnings[] = 'Junk file present in activated_rules/ (not loaded as *.conf, but should be removed).';
        }
        if (isset($data['module']['state']) && $data['module']['state'] === 'missing') {
            $warnings[] = 'ModSecurity Apache module does not appear installed/enabled.';
        }
        return $warnings;
    }
}
