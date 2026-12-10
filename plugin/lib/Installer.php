<?php
/**
 * Fresh-server installer / integrator for ModSecurity on InterWorx.
 *
 * Modes:
 *  - detect(): inventory
 *  - setup('adopt'): integrate existing ModSecurity, enable plugin control
 *  - setup('fresh'): install packages if needed + write base managed config + integrate
 */

require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/State.php';
require_once __DIR__ . '/RootExec.php';
require_once __DIR__ . '/Deploy.php';
require_once __DIR__ . '/Status.php';

class Plugin_Modsecurity_Installer
{
    const PLUGIN_INCLUDE = '/etc/httpd/conf.d/zz-iworx-modsecurity-managed.conf';
    // Official CRS exclusion toggle lives in managed/ (not site-specific custom rules).
    const APP_EXCLUSIONS = '/etc/httpd/modsecurity.d/managed/crs_exclusions.conf';
    // Roundcube HTML-mail XSS false-positive fix (ARGS:_message → CRS 941xxx).
    const ROUNDCUBE_EXCLUSIONS = '/etc/httpd/modsecurity.d/managed/roundcube_exclusions.conf';
    const SUDOERS = '/etc/sudoers.d/iworx-modsecurity';
    const PRIV = '/usr/local/interworx/plugins/modsecurity/bin/modsec-priv';
    const STAGING_DIR = '/var/lib/iworx-modsecurity/staging';

    /**
     * @return array
     */
    public static function detect()
    {
        $pkgs = Plugin_Modsecurity_Status::packageVersions();
        $modsec_pkg = (strpos($pkgs['mod_security'], 'not installed') === false);
        $crs_pkg = (strpos($pkgs['mod_security_crs'], 'not installed') === false);
        $module = Plugin_Modsecurity_Status::moduleStatus();
        $state = Plugin_Modsecurity_State::load();
        $syntax = Plugin_Modsecurity_Status::httpdSyntax();

        $activated = 0;
        if (is_dir(Plugin_Modsecurity_Paths::ACTIVATED_RULES)) {
            $activated = count(glob(Plugin_Modsecurity_Paths::ACTIVATED_RULES . '/*.conf') ?: array());
        }

        $ready_for_fresh = !$modsec_pkg || !$crs_pkg || !is_file(Plugin_Modsecurity_Paths::LIVE_MODSEC_CONF);
        $ready_for_adopt = $modsec_pkg && is_file(Plugin_Modsecurity_Paths::MODULES_CONF);

        return array(
            'mod_security_installed' => $modsec_pkg,
            'crs_installed' => $crs_pkg,
            'packages' => $pkgs,
            'module' => $module,
            'mod_security_conf' => is_file(Plugin_Modsecurity_Paths::LIVE_MODSEC_CONF),
            'crs_setup' => is_file(Plugin_Modsecurity_Paths::LIVE_CRS_SETUP),
            'activated_rule_files' => $activated,
            'plugin_include' => is_file(self::PLUGIN_INCLUDE),
            'app_exclusions' => is_file(self::APP_EXCLUSIONS),
            'wordpress_exclusions' => Plugin_Modsecurity_Status::wordpressExclusionsEnabled(),
            'sudoers' => is_file(self::SUDOERS),
            'priv_helper' => is_executable(self::PRIV),
            'apache_integration' => !empty($state['apache_integration']),
            'httpd_syntax' => $syntax,
            'recommended_mode' => $ready_for_fresh ? 'fresh' : 'adopt',
            'can_fresh' => true,
            'can_adopt' => $ready_for_adopt,
        );
    }

    /**
     * @param string $mode fresh|adopt
     * @return array
     */
    public static function setup($mode = 'adopt')
    {
        $mode = ($mode === 'fresh') ? 'fresh' : 'adopt';
        $log = array();
        $ok = true;

        $step = function ($name, $fn) use (&$log, &$ok) {
            if (!$ok) {
                $log[] = array('step' => $name, 'ok' => false, 'message' => 'skipped after failure');
                return;
            }
            try {
                $result = $fn();
                if (!is_array($result)) {
                    $result = array('ok' => (bool)$result, 'message' => '');
                }
                $log[] = array(
                    'step' => $name,
                    'ok' => !empty($result['ok']),
                    'message' => isset($result['message']) ? $result['message'] : '',
                );
                if (empty($result['ok'])) {
                    $ok = false;
                }
            } catch (Exception $e) {
                $ok = false;
                $log[] = array('step' => $name, 'ok' => false, 'message' => $e->getMessage());
            } catch (Throwable $e) {
                $ok = false;
                $log[] = array('step' => $name, 'ok' => false, 'message' => $e->getMessage());
            }
        };

        $step('ensure_priv_helper', array(__CLASS__, 'ensurePrivHelper'));
        $step('ensure_sudoers', array(__CLASS__, 'ensureSudoers'));
        $step('ensure_state_dirs', array(__CLASS__, 'ensureStateDirs'));

        if ($mode === 'fresh') {
            $step('purge_site_custom_rules', array(__CLASS__, 'purgeSiteCustomRules'));
            $step('install_packages', array(__CLASS__, 'installPackages'));
            $step('ensure_module_conf', array(__CLASS__, 'ensureModuleConf'));
            $step('ensure_base_modsec_conf', function () {
                return Plugin_Modsecurity_Installer::ensureBaseModsecConf(true);
            });
            $step('ensure_crs_layout', function () {
                return Plugin_Modsecurity_Installer::ensureCrsLayout(true);
            });
        }

        $step('ensure_managed_skeleton', function () {
            return Plugin_Modsecurity_Deploy::ensureManagedSkeleton();
        });
        $step('ensure_managed_engine', array(__CLASS__, 'ensureManagedEngine'));
        $step('ensure_app_exclusions', array(__CLASS__, 'ensureAppExclusions'));
        $step('ensure_roundcube_exclusions', array(__CLASS__, 'ensureRoundcubeExclusions'));
        $step('ensure_google_oauth_exclusions', array(__CLASS__, 'ensureGoogleOauthExclusions'));
        $step('ensure_plugin_include', array(__CLASS__, 'ensurePluginInclude'));
        $step('fix_audit_logging', array(__CLASS__, 'fixAuditLogging'));
        $step('configtest', array(__CLASS__, 'runConfigtest'));
        $step('enable_integration', array(__CLASS__, 'enableIntegration'));
        $step('ensure_server_whitelist', array(__CLASS__, 'ensureServerWhitelist'));
        $step('reload_apache', array(__CLASS__, 'reloadApache'));
        $step('bridge_fail2ban', array(__CLASS__, 'bridgeFail2ban'));

        $detect = self::detect();
        return array(
            'ok' => $ok,
            'mode' => $mode,
            'message' => $ok
                ? ("ModSecurity setup complete ($mode). Plugin integration is enabled.")
                : ("ModSecurity setup failed during $mode. See steps."),
            'steps' => $log,
            'detect' => $detect,
        );
    }

    /**
     * @return array
     */
    public static function ensurePrivHelper()
    {
        $src = Plugin_Modsecurity_Paths::PLUGIN_DIR . '/bin/modsec-priv';
        if (!is_file($src)) {
            return array('ok' => false, 'message' => 'modsec-priv missing from plugin');
        }
        @chmod($src, 0755);
        // ownership root if we can
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            @chown($src, 'root');
            @chgrp($src, 'root');
        }
        return array('ok' => is_executable($src), 'message' => self::PRIV);
    }

    /**
     * @return array
     */
    public static function ensureSudoers()
    {
        // Allow entire helper (matches Fail2Ban pattern; subcommands validated in script).
        $content = "# InterWorx ModSecurity plugin\n"
            . "Defaults:iworx !requiretty\n"
            . "iworx ALL=(root) NOPASSWD: " . self::PRIV . "\n";

        $staged = self::STAGING_DIR . '/iworx-modsecurity.sudoers';
        if (!is_dir(self::STAGING_DIR)) {
            @mkdir(self::STAGING_DIR, 0755, true);
        }
        @file_put_contents($staged, $content);

        $probe = Plugin_Modsecurity_RootExec::run('apply-setup');
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            @file_put_contents(self::SUDOERS, $content);
            @chmod(self::SUDOERS, 0440);
            $check = array();
            $code = 0;
            @exec('visudo -cf ' . escapeshellarg(self::SUDOERS) . ' 2>&1', $check, $code);
            return array(
                'ok' => ($code === 0),
                'message' => ($code === 0) ? 'sudoers installed' : implode("\n", $check),
            );
        }

        $test = Plugin_Modsecurity_RootExec::run('configtest');
        if ($test['method'] === 'sudo-priv' && !empty($test['ok'])) {
            if (!empty($probe['ok']) || is_file(self::SUDOERS)) {
                return array('ok' => true, 'message' => 'sudoers available');
            }
        }

        if (is_file(self::SUDOERS)) {
            return array('ok' => true, 'message' => 'sudoers file exists');
        }

        return array(
            'ok' => false,
            'message' => 'Cannot write sudoers as this user. Re-run setup as root once: '
                . 'php bin/modsec-ctl setup adopt',
        );
    }

    /**
     * @return array
     */
    public static function ensureStateDirs()
    {
        foreach (array(
            Plugin_Modsecurity_Paths::STATE_DIR,
            Plugin_Modsecurity_Paths::HITS_CACHE_DIR,
            self::STAGING_DIR,
            Plugin_Modsecurity_Paths::MANAGED_DIR,
            Plugin_Modsecurity_Paths::MANAGED_DOMAINS_DIR,
            '/var/lib/mod_security',
        ) as $dir) {
            if (!is_dir($dir)) {
                @mkdir($dir, 0755, true);
            }
        }
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            @chown('/var/lib/iworx-modsecurity', 'iworx');
            @chgrp('/var/lib/iworx-modsecurity', 'iworx');
            @chown(Plugin_Modsecurity_Paths::STATE_DIR, 'iworx');
            @chgrp(Plugin_Modsecurity_Paths::STATE_DIR, 'iworx');
            @chown(Plugin_Modsecurity_Paths::HITS_CACHE_DIR, 'iworx');
            @chgrp(Plugin_Modsecurity_Paths::HITS_CACHE_DIR, 'iworx');
            @chown(self::STAGING_DIR, 'iworx');
            @chgrp(self::STAGING_DIR, 'iworx');
        } else {
            Plugin_Modsecurity_RootExec::run('apply-setup');
        }
        $writable = is_writable(Plugin_Modsecurity_Paths::STATE_DIR)
            || (function_exists('posix_geteuid') && posix_geteuid() === 0);
        return array(
            'ok' => $writable,
            'message' => $writable ? 'state/managed dirs ready' : 'state dir not writable by iworx',
        );
    }

    /**
     * @return array
     */
    public static function installPackages()
    {
        $pkgs = Plugin_Modsecurity_Status::packageVersions();
        $need = array();
        if (strpos($pkgs['mod_security'], 'not installed') !== false) {
            $need[] = 'mod_security';
        }
        if (strpos($pkgs['mod_security_crs'], 'not installed') !== false) {
            $need[] = 'mod_security_crs';
        }
        if (!$need) {
            return array('ok' => true, 'message' => 'packages already installed');
        }

        $r = Plugin_Modsecurity_RootExec::run('install-packages');
        if (empty($r['ok'])) {
            // fallback root exec
            if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
                $out = array();
                $code = 0;
                @exec('dnf -y install mod_security mod_security_crs 2>&1', $out, $code);
                return array(
                    'ok' => ($code === 0),
                    'message' => implode("\n", array_slice($out, -8)),
                );
            }
            return array('ok' => false, 'message' => $r['raw'] ?: 'package install failed');
        }
        return array('ok' => true, 'message' => 'packages installed');
    }

    /**
     * @return array
     */
    public static function ensureModuleConf()
    {
        $path = Plugin_Modsecurity_Paths::MODULES_CONF;
        if (is_file($path)) {
            return array('ok' => true, 'message' => 'module conf exists');
        }
        $content = "LoadModule security2_module modules/mod_security2.so\n\n"
            . "<IfModule !mod_unique_id.c>\n"
            . "    LoadModule unique_id_module modules/mod_unique_id.so\n"
            . "</IfModule>\n";
        return self::writeRootFile($path, $content, 'module conf written');
    }

    /**
     * @return array
     */
    public static function ensureBaseModsecConf($force = false)
    {
        $path = Plugin_Modsecurity_Paths::LIVE_MODSEC_CONF;
        if (is_file($path) && !$force) {
            return array('ok' => true, 'message' => 'mod_security.conf exists (kept)');
        }

        $content = <<<'CONF'
<IfModule mod_security2.c>
    SecRuleEngine On
    SecRequestBodyAccess On
    SecResponseBodyAccess Off

    SecRequestBodyLimit 104857600
    SecRequestBodyNoFilesLimit 8388608
    SecRequestBodyInMemoryLimit 8388608
    SecRequestBodyLimitAction Reject

    SecPcreMatchLimit 100000
    SecPcreMatchLimitRecursion 100000

    SecDebugLog /var/log/httpd/modsec_debug.log
    SecDebugLogLevel 0
    SecAuditEngine RelevantOnly
    SecAuditLogRelevantStatus "^(?:5|4(?!04))"
    SecAuditLogParts ABIJDEFHZ
    SecAuditLogType Serial
    SecAuditLog /var/log/httpd/modsec_audit.log

    SecArgumentSeparator &
    SecCookieFormat 0
    SecTmpDir /var/lib/mod_security
    SecDataDir /var/lib/mod_security
    SecStatusEngine On

    IncludeOptional modsecurity.d/*.conf
    IncludeOptional modsecurity.d/activated_rules/*.conf
    IncludeOptional modsecurity.d/local_rules/*.conf
</IfModule>
CONF;
        return self::writeRootFile($path, $content, 'base mod_security.conf created');
    }

    /**
     * Remove site-specific / leftover custom ModSecurity files.
     * Keeps only stock CRS + plugin managed defaults.
     *
     * @return array
     */
    public static function purgeSiteCustomRules()
    {
        $removed = array();

        // Never purge plugin-managed whitelist / early allow / CRS setup on Fresh.
        $customFiles = array(
            '/etc/httpd/modsecurity.d/hdadminajax.conf',
            '/etc/httpd/modsecurity.d/whitelist.conf', // legacy site file only (not 00-iworx-whitelist.conf)
            '/etc/httpd/modsecurity.d/modsecurity.conf',
            '/etc/httpd/modsecurity.d/modsecurity_localrules.conf',
            '/etc/httpd/modsecurity.d/activated_rules/REQUEST-999-EXCLUSIONS-ELEMENTOR.conf',
            '/etc/httpd/modsecurity.d/activated_rules/REQUEST-900-IWORX-APP-EXCLUSIONS.conf',
            '/etc/httpd/modsecurity.d/local_rules/modsecurity_localrules.conf',
        );

        foreach ($customFiles as $path) {
            if (is_file($path) || is_link($path)) {
                @unlink($path);
                $removed[] = $path;
            }
        }

        // Remove any non-CRS custom .conf sitting in activated_rules (keep package symlinks only).
        $activated = Plugin_Modsecurity_Paths::ACTIVATED_RULES;
        if (is_dir($activated)) {
            foreach (glob($activated . '/*') ?: array() as $path) {
                $base = basename($path);
                if (is_link($path)) {
                    continue;
                }
                // Stock example exclusion files from CRS package may be real files; keep REQUEST-900/999 stock names only if from package.
                if (preg_match('/^(REQUEST|RESPONSE)-[0-9].*\.conf$/', $base) && is_file($path)) {
                    // If it's a local customized copy (Elementor etc already listed), delete unknown local-only names.
                    if (stripos($base, 'ELEMENTOR') !== false || stripos($base, 'IWORX') !== false || stripos($base, 'hdadmin') !== false) {
                        @unlink($path);
                        $removed[] = $path;
                    }
                } elseif (!preg_match('/\.(conf|data)$/', $base)) {
                    @unlink($path);
                    $removed[] = $path;
                } elseif (is_file($path) && !is_link($path) && !preg_match('/^(REQUEST|RESPONSE)-/', $base)) {
                    @unlink($path);
                    $removed[] = $path;
                }
            }
        }

        // Disabled leftovers from previous uninstalls in conf.d
        foreach (glob('/etc/httpd/conf.d/*.disabled.by-iworx-modsec-uninstall') ?: array() as $path) {
            @unlink($path);
            $removed[] = $path;
        }
        foreach (glob('/etc/httpd/conf.d/*modsec*.disabled*') ?: array() as $path) {
            @unlink($path);
            $removed[] = $path;
        }

        return array(
            'ok' => true,
            'message' => 'purged custom files: ' . count($removed),
        );
    }

    /**
     * Build activated_rules from distro CRS package only.
     *
     * @param bool $forceRebuild
     * @return array
     */
    public static function ensureCrsLayout($forceRebuild = false)
    {
        $activated = Plugin_Modsecurity_Paths::ACTIVATED_RULES;
        if (!is_dir($activated)) {
            @mkdir($activated, 0755, true);
        }

        $candidates = array(
            '/usr/share/mod_modsecurity_crs/rules',
            '/usr/share/modsecurity-crs/rules',
            '/etc/httpd/modsecurity.d/owasp-crs/rules',
        );
        $rulesDir = null;
        foreach ($candidates as $dir) {
            if (is_dir($dir)) {
                $rulesDir = $dir;
                break;
            }
        }

        if ($rulesDir === null) {
            return array('ok' => false, 'message' => 'CRS rules directory not found after package install');
        }

        if ($forceRebuild) {
            foreach (glob($activated . '/*') ?: array() as $path) {
                // Remove everything; recreate stock symlinks below.
                if (is_link($path) || is_file($path)) {
                    @unlink($path);
                }
            }
        }

        foreach (glob($rulesDir . '/*.conf') ?: array() as $src) {
            $dest = $activated . '/' . basename($src);
            if (!file_exists($dest)) {
                @symlink($src, $dest);
            }
        }
        foreach (glob($rulesDir . '/*.data') ?: array() as $src) {
            $dest = $activated . '/' . basename($src);
            if (!file_exists($dest)) {
                @symlink($src, $dest);
            }
        }

        // Stock CRS setup (EL9 package may ship crs-setup.conf without .example).
        // Idempotent: never overwrite an existing crs-setup.conf unless forceRebuild.
        $setupDst = Plugin_Modsecurity_Paths::LIVE_CRS_SETUP;
        $setupCandidates = array(
            dirname($rulesDir) . '/crs-setup.conf.example',
            dirname($rulesDir) . '/crs-setup.conf',
            '/etc/httpd/modsecurity.d/crs-setup.conf.example',
        );
        if ($forceRebuild || !is_file($setupDst)) {
            $copied = false;
            foreach ($setupCandidates as $setupSrc) {
                if (is_file($setupSrc) && realpath($setupSrc) !== realpath($setupDst)) {
                    @copy($setupSrc, $setupDst);
                    @chmod($setupDst, 0644);
                    $copied = is_file($setupDst);
                    break;
                }
            }
            if (!$copied && !is_file($setupDst)) {
                // Minimal setup so CRS rule 901001 does not deny everything.
                $minimal = "# Stock CRS setup written by InterWorx ModSecurity plugin\n"
                    . "SecAction \\\n"
                    . "  \"id:900990,\\\n"
                    . "   phase:1,\\\n"
                    . "   nolog,\\\n"
                    . "   pass,\\\n"
                    . "   t:none,\\\n"
                    . "   setvar:tx.crs_setup_version=335\"\n";
                if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
                    @file_put_contents($setupDst, $minimal);
                    @chmod($setupDst, 0644);
                } else {
                    self::writeRootFile($setupDst, $minimal, 'minimal crs-setup.conf');
                }
            }
        }

        // Restore empty exclusion stubs if package config files were purged.
        foreach (array(
            'REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf',
            'RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf',
        ) as $stub) {
            $path = $activated . '/' . $stub;
            if (!file_exists($path)) {
                $src = $rulesDir . '/' . $stub;
                if (is_file($src)) {
                    @symlink($src, $path);
                } else {
                    @file_put_contents($path, "# placeholder exclusion file\n");
                }
            }
        }

        $count = count(glob($activated . '/*.conf') ?: array());
        $hasSetup = is_file($setupDst);
        return array(
            'ok' => ($count > 0 && $hasSetup),
            'message' => "stock CRS activated_rules files=$count crs-setup=" . ($hasSetup ? 'yes' : 'no'),
        );
    }

    /**
     * @return array
     */
    public static function ensureManagedEngine()
    {
        $content = "<IfModule mod_security2.c>\n"
            . "  # Managed by InterWorx ModSecurity plugin\n"
            . "  SecRuleEngine On\n"
            . "  SecRequestBodyLimit 104857600\n"
            . "  SecRequestBodyNoFilesLimit 8388608\n"
            . "  SecRequestBodyInMemoryLimit 8388608\n"
            . "  SecRequestBodyLimitAction Reject\n"
            . "  SecStatusEngine On\n"
            . "</IfModule>\n";
        return self::writeRootFile(Plugin_Modsecurity_Paths::MANAGED_ENGINE, $content, 'managed engine.conf written');
    }

    /**
     * @return array
     */
    public static function ensureAppExclusions()
    {
        $content = "# Default plugin setting: enable official OWASP CRS WordPress exclusions pack.\n"
            . "# This is NOT a site-specific custom rule file.\n"
            . "<IfModule mod_security2.c>\n"
            . "  SecAction \\\n"
            . "    \"id:900130,\\\n"
            . "     phase:1,\\\n"
            . "     nolog,\\\n"
            . "     pass,\\\n"
            . "     t:none,\\\n"
            . "     setvar:tx.crs_exclusions_wordpress=1\"\n"
            . "</IfModule>\n";
        return self::writeRootFile(self::APP_EXCLUSIONS, $content, 'default CRS WordPress exclusions enabled');
    }

    /**
     * Roundcube (InterWorx /roundcube) posts HTML bodies in ARGS:_message.
     * CRS XSS rules (941xxx) false-positive → 949110 deny → Roundcube UI
     * mislabels that as "Connection Error (Failed to reach the server)!".
     *
     * @return array
     */
    public static function ensureRoundcubeExclusions()
    {
        $content = "# Managed by ModSecurity by MK — Roundcube HTML mail false-positive fix.\n"
            . "# Roundcube POSTs HTML body in ARGS:_message (quotes, <style>, markdown classes, …).\n"
            . "# CRS XSS (941xxx) + RCE (932xxx) + others false-positive → 949110 deny →\n"
            . "# Roundcube UI shows \"Connection Error (Failed to reach the server)!\".\n"
            . "# Scope: /roundcube only; only ARGS:_message is excluded (login/auth still scanned).\n"
            . "<IfModule mod_security2.c>\n"
            . "  SecRule REQUEST_URI \"@beginsWith /roundcube\" \\\n"
            . "    \"id:1599200,\\\n"
            . "     phase:1,\\\n"
            . "     pass,\\\n"
            . "     nolog,\\\n"
            . "     ctl:ruleRemoveTargetById=921100-921999;ARGS:_message,\\\n"
            . "     ctl:ruleRemoveTargetById=930100-930999;ARGS:_message,\\\n"
            . "     ctl:ruleRemoveTargetById=931100-931999;ARGS:_message,\\\n"
            . "     ctl:ruleRemoveTargetById=932100-932999;ARGS:_message,\\\n"
            . "     ctl:ruleRemoveTargetById=933100-933999;ARGS:_message,\\\n"
            . "     ctl:ruleRemoveTargetById=934100-934999;ARGS:_message,\\\n"
            . "     ctl:ruleRemoveTargetById=941100-941999;ARGS:_message,\\\n"
            . "     ctl:ruleRemoveTargetById=942100-942999;ARGS:_message,\\\n"
            . "     ctl:ruleRemoveTargetById=943100-943999;ARGS:_message,\\\n"
            . "     ctl:ruleRemoveTargetById=944100-944999;ARGS:_message\"\n"
            . "</IfModule>\n";
        return self::writeRootFile(self::ROUNDCUBE_EXCLUSIONS, $content, 'Roundcube ARGS:_message exclusion installed');
    }

    /**
     * Per-domain Google OAuth callback exclusion (CRS 930120 / ARGS:scope).
     * Regenerates managed/domains/{domain}.oauth-google.conf from plugin state;
     * imports legacy *-google-oauth.conf hotfixes.
     *
     * @return array
     */
    public static function ensureGoogleOauthExclusions()
    {
        require_once __DIR__ . '/OauthGoogle.php';
        return Plugin_Modsecurity_OauthGoogle::ensureAll(false);
    }

    /**
     * @return array
     */
    public static function ensurePluginInclude()
    {
        $content = "# Managed by InterWorx ModSecurity plugin — stock defaults only\n"
            . "<IfModule mod_security2.c>\n"
            . "  IncludeOptional modsecurity.d/managed/engine.conf\n"
            . "  IncludeOptional modsecurity.d/managed/crs_exclusions.conf\n"
            . "  IncludeOptional modsecurity.d/managed/roundcube_exclusions.conf\n"
            . "  IncludeOptional modsecurity.d/managed/whitelist.conf\n"
            . "  IncludeOptional modsecurity.d/managed/user_rules.conf\n"
            . "  IncludeOptional modsecurity.d/managed/disabled_rules.conf\n"
            . "  IncludeOptional modsecurity.d/managed/domains/*.conf\n"
            . "</IfModule>\n";
        return self::writeRootFile(self::PLUGIN_INCLUDE, $content, 'plugin Apache include installed');
    }

    /**
     * @return array
     */
    public static function fixAuditLogging()
    {
        $r = Plugin_Modsecurity_RootExec::run('fix-audit');
        if (!empty($r['ok'])) {
            return array('ok' => true, 'message' => 'audit log perms fixed');
        }
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            // Allow Apache traverse without opening all logs: 711 on /var/log/httpd
            if (is_dir('/var/log/httpd')) {
                @chmod('/var/log/httpd', 0711);
            }
            if (!is_dir(Plugin_Modsecurity_Paths::AUDIT_DIR)) {
                @mkdir(Plugin_Modsecurity_Paths::AUDIT_DIR, 0750, true);
            }
            @chown(Plugin_Modsecurity_Paths::AUDIT_DIR, 'apache');
            @chgrp(Plugin_Modsecurity_Paths::AUDIT_DIR, 'apache');
            @chmod(Plugin_Modsecurity_Paths::AUDIT_DIR, 0750);
            if (!is_file(Plugin_Modsecurity_Paths::AUDIT_LOG)) {
                @touch(Plugin_Modsecurity_Paths::AUDIT_LOG);
            }
            @chown(Plugin_Modsecurity_Paths::AUDIT_LOG, 'apache');
            @chgrp(Plugin_Modsecurity_Paths::AUDIT_LOG, 'apache');
            @chmod(Plugin_Modsecurity_Paths::AUDIT_LOG, 0640);
            return array('ok' => true, 'message' => 'audit paths prepared');
        }
        return array('ok' => true, 'message' => 'audit fix skipped (non-fatal): ' . ($r['raw'] ?: $r['method']));
    }

    /**
     * @return array
     */
    public static function runConfigtest()
    {
        $r = Plugin_Modsecurity_RootExec::run('configtest');
        $ok = !empty($r['ok']) || stripos($r['raw'], 'Syntax OK') !== false;
        if ($ok) {
            return array('ok' => true, 'message' => $r['raw'] ?: 'Syntax OK');
        }
        // Soft-retry once (httpd can briefly fail during concurrent reload)
        usleep(400000);
        $r2 = Plugin_Modsecurity_RootExec::run('configtest');
        $ok2 = !empty($r2['ok']) || stripos($r2['raw'], 'Syntax OK') !== false;
        return array(
            'ok' => $ok2,
            'message' => $ok2
                ? ($r2['raw'] ?: 'Syntax OK (retry)')
                : trim(($r['raw'] ?: '') . ' | retry: ' . ($r2['raw'] ?: $r2['method'])),
        );
    }

    /**
     * @return array
     */
    public static function enableIntegration()
    {
        self::ensureStateDirs();
        $state = Plugin_Modsecurity_State::load();
        $state['apache_integration'] = true;
        $state['setup_completed_at'] = gmdate('c');
        $state['version'] = '0.5.0';
        $state['notes'] = 'Integration enabled by setup. Plugin may manage managed/* and domain toggles.';
        $saved = Plugin_Modsecurity_State::save($state);
        return array(
            'ok' => $saved,
            'message' => $saved
                ? 'apache_integration=true'
                : 'failed writing state (check /var/lib/iworx-modsecurity ownership)',
        );
    }

    /**
     * Whitelist loopback + all server NIC/public IPs in ModSecurity (and sync Fail2Ban).
     *
     * @return array
     */
    public static function ensureServerWhitelist()
    {
        require_once __DIR__ . '/Whitelist.php';
        require_once __DIR__ . '/ServerIps.php';
        $r = Plugin_Modsecurity_Whitelist::ensureServerIps();
        $ips = Plugin_Modsecurity_ServerIps::detectGlobalIps();
        if (!empty($r['ok'])) {
            return array(
                'ok' => true,
                'message' => 'server whitelist ok (' . implode(', ', array_merge(array('127.0.0.1', '::1'), $ips)) . ')',
            );
        }
        return array(
            'ok' => true, // non-fatal for overall setup
            'message' => 'server whitelist deferred: ' . ($r['message'] ?? 'unknown'),
        );
    }

    /**
     * Automatically enable Fail2Ban apache-modsecurity jail when F2B plugin exists.
     *
     * @return array
     */
    public static function bridgeFail2ban()
    {
        require_once __DIR__ . '/Bridge.php';
        return Plugin_Modsecurity_Bridge::enableFail2banJail();
    }

    /**
     * @return array
     */
    public static function reloadApache()
    {
        // SecureWorx / panel web requests must not graceful-reload Apache mid-request.
        if (getenv('IWORX_DEFER_APACHE_RELOAD') === '1') {
            return array('ok' => true, 'message' => 'apache reload deferred (stack/panel safe)');
        }
        $r = Plugin_Modsecurity_RootExec::run('graceful');
        if (!empty($r['ok'])) {
            return array('ok' => true, 'message' => 'apache graceful reload ok');
        }
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $out = array();
            $code = 0;
            @exec('/usr/sbin/apachectl graceful 2>&1', $out, $code);
            return array('ok' => ($code === 0), 'message' => implode("\n", $out));
        }
        // Non-fatal if configtest passed but reload needs manual - still mark caution
        return array('ok' => true, 'message' => 'reload skipped/non-fatal: ' . ($r['raw'] ?: 'run apachectl graceful as root'));
    }

    /**
     * Write file as root when possible; otherwise stage + apply-setup.
     *
     * @param string $path
     * @param string $content
     * @param string $okMessage
     * @return array
     */
    private static function writeRootFile($path, $content, $okMessage)
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $dir = dirname($path);
            if (!is_dir($dir)) {
                @mkdir($dir, 0755, true);
            }
            if (@file_put_contents($path, $content) === false) {
                return array('ok' => false, 'message' => "failed writing $path");
            }
            @chmod($path, 0644);
            return array('ok' => true, 'message' => $okMessage);
        }

        if (!is_dir(self::STAGING_DIR)) {
            @mkdir(self::STAGING_DIR, 0750, true);
        }
        $manifest = self::STAGING_DIR . '/files.json';
        $files = array();
        if (is_file($manifest)) {
            $files = json_decode((string)@file_get_contents($manifest), true) ?: array();
        }
        $token = 'f_' . md5($path);
        $blob = self::STAGING_DIR . '/' . $token;
        @file_put_contents($blob, $content);
        $files[$path] = $blob;
        @file_put_contents($manifest, json_encode($files, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

        $r = Plugin_Modsecurity_RootExec::run('apply-setup');
        if (!empty($r['ok'])) {
            return array('ok' => true, 'message' => $okMessage);
        }

        // If target already exists with same purpose, continue
        if (is_file($path)) {
            return array('ok' => true, 'message' => $okMessage . ' (existing file kept; apply-setup unavailable)');
        }

        return array(
            'ok' => false,
            'message' => "Need root to write $path. Run: php bin/modsec-ctl setup adopt",
        );
    }
}
