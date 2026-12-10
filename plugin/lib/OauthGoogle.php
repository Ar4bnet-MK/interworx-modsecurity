<?php
/**
 * Per-domain Google OAuth callback false-positive mitigation.
 *
 * CRS 930120 matches ".profile" inside Google's ARGS:scope
 * (…/auth/userinfo.profile) on GET /auth/google/callback → 949110.
 *
 * Exclusion is narrowly scoped:
 *   GET + Host(domain|www) + REQUEST_FILENAME=/auth/google/callback
 *   → ctl:ruleRemoveTargetById=930120;ARGS:scope only
 *
 * Does NOT disable ModSecurity, /auth/*, rule 930120 globally, or other ARGS.
 */

require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/State.php';
require_once __DIR__ . '/ManagedApply.php';

class Plugin_Modsecurity_OauthGoogle
{
    const STATE_KEY = 'google_oauth_domains';
    const CRS_RULE = '930120';
    const ARG_TARGET = 'ARGS:scope';
    const CALLBACK_PATH = '/auth/google/callback';
    /** Base rule id space (Roundcube uses 1599200). */
    const RULE_ID_BASE = 1599300;

    /**
     * @param string $domain
     * @return string
     */
    public static function pathFor($domain)
    {
        $domain = self::normalizeDomain($domain);
        return Plugin_Modsecurity_Paths::MANAGED_DOMAINS_DIR . '/' . $domain . '.oauth-google.conf';
    }

    /**
     * Production hotfix naming before plugin standardization.
     *
     * @param string $domain
     * @return string
     */
    public static function legacyPathFor($domain)
    {
        $domain = self::normalizeDomain($domain);
        return Plugin_Modsecurity_Paths::MANAGED_DOMAINS_DIR . '/' . $domain . '-google-oauth.conf';
    }

    /**
     * @param string $domain
     * @return string
     */
    public static function normalizeDomain($domain)
    {
        return strtolower(trim((string)$domain));
    }

    /**
     * @param string $domain
     * @return bool
     */
    public static function validDomain($domain)
    {
        $domain = self::normalizeDomain($domain);
        return (bool)preg_match('/^[a-z0-9.-]+$/', $domain);
    }

    /**
     * Stable ModSecurity rule id per domain (1599300–1599998).
     *
     * @param string $domain
     * @return int
     */
    public static function ruleIdFor($domain)
    {
        $domain = self::normalizeDomain($domain);
        $hash = sprintf('%u', crc32($domain));
        return self::RULE_ID_BASE + ((int)$hash % 699);
    }

    /**
     * @return string[]
     */
    public static function listEnabled()
    {
        $state = Plugin_Modsecurity_State::load();
        $list = isset($state[self::STATE_KEY]) && is_array($state[self::STATE_KEY])
            ? $state[self::STATE_KEY]
            : array();
        $out = array();
        foreach ($list as $d) {
            $d = self::normalizeDomain($d);
            if (self::validDomain($d) && !in_array($d, $out, true)) {
                $out[] = $d;
            }
        }
        sort($out);
        return $out;
    }

    /**
     * @param string $domain
     * @return bool
     */
    public static function isEnabled($domain)
    {
        $domain = self::normalizeDomain($domain);
        return in_array($domain, self::listEnabled(), true);
    }

    /**
     * Persist enabled domain list to plugin state.
     *
     * @param string[] $domains
     * @return bool
     */
    public static function saveEnabled(array $domains)
    {
        $clean = array();
        foreach ($domains as $d) {
            $d = self::normalizeDomain($d);
            if (self::validDomain($d) && !in_array($d, $clean, true)) {
                $clean[] = $d;
            }
        }
        sort($clean);
        $state = Plugin_Modsecurity_State::load();
        $state[self::STATE_KEY] = $clean;
        return Plugin_Modsecurity_State::save($state);
    }

    /**
     * Discover legacy/hotfix files and import domains into state (idempotent).
     *
     * @return string[] newly discovered domains
     */
    public static function discoverFromDisk()
    {
        $dir = Plugin_Modsecurity_Paths::MANAGED_DOMAINS_DIR;
        $found = array();
        if (!is_dir($dir)) {
            return $found;
        }
        foreach ((array)@scandir($dir) as $f) {
            if ($f === '.' || $f === '..') {
                continue;
            }
            if (preg_match('/^([a-z0-9.-]+)\.oauth-google\.conf$/i', $f, $m)
                || preg_match('/^([a-z0-9.-]+)-google-oauth\.conf$/i', $f, $m)
            ) {
                $d = self::normalizeDomain($m[1]);
                if (self::validDomain($d)) {
                    $found[] = $d;
                }
            }
        }
        if (!$found) {
            return array();
        }
        $merged = array_values(array_unique(array_merge(self::listEnabled(), $found)));
        self::saveEnabled($merged);
        return $found;
    }

    /**
     * Render managed Apache snippet (same semantics as production hotfix).
     *
     * @param string $domain
     * @return string
     */
    public static function renderConf($domain)
    {
        $domain = self::normalizeDomain($domain);
        $escaped = preg_quote($domain, '/');
        $rid = self::ruleIdFor($domain);
        $path = self::CALLBACK_PATH;
        $crs = self::CRS_RULE;
        $arg = self::ARG_TARGET;

        return "# Managed by ModSecurity by MK — Google OAuth callback false-positive mitigation.\n"
            . "# CRS {$crs} matches \".profile\" inside Google's {$arg} (userinfo.profile)\n"
            . "# on GET {$path} → 949110. This removes ONLY {$arg} from rule {$crs}.\n"
            . "# False-positive mitigation — ModSecurity stays On; other rules/targets still scan.\n"
            . "# Domain: {$domain} (www optional). Do not store OAuth codes/tokens here.\n"
            . "<IfModule mod_security2.c>\n"
            . "  SecRule REQUEST_METHOD \"@streq GET\" \\\n"
            . "    \"id:{$rid},\\\n"
            . "     phase:1,\\\n"
            . "     pass,\\\n"
            . "     nolog,\\\n"
            . "     chain\"\n"
            . "  SecRule REQUEST_HEADERS:Host \"@rx ^(?:www\\.)?{$escaped}(?::\\d+)?$\" \\\n"
            . "    \"t:none,\\\n"
            . "     chain\"\n"
            . "  SecRule REQUEST_FILENAME \"@streq {$path}\" \\\n"
            . "    \"t:none,\\\n"
            . "     ctl:ruleRemoveTargetById={$crs};{$arg}\"\n"
            . "</IfModule>\n";
    }

    /**
     * Backup existing managed file before rewrite.
     *
     * @param string $path
     * @return void
     */
    public static function backupIfExists($path)
    {
        if (!is_file($path)) {
            return;
        }
        $bakDir = Plugin_Modsecurity_Paths::MANAGED_BACKUPS_DIR;
        if (!is_dir($bakDir)) {
            @mkdir($bakDir, 0755, true);
        }
        $base = basename($path);
        $dest = $bakDir . '/' . $base . '.' . gmdate('Ymd\THis\Z') . '.bak';
        @copy($path, $dest);
    }

    /**
     * Enable or disable Google OAuth exclusion for one domain; apply via ManagedApply.
     *
     * @param string $domain
     * @param bool $enabled
     * @return array
     */
    public static function setEnabled($domain, $enabled)
    {
        if (!Plugin_Modsecurity_State::apacheIntegrationEnabled()) {
            return array('ok' => false, 'message' => 'Refused: apache_integration is false');
        }
        $domain = self::normalizeDomain($domain);
        if (!self::validDomain($domain)) {
            return array('ok' => false, 'message' => 'Invalid domain');
        }

        $list = self::listEnabled();
        $path = self::pathFor($domain);
        $legacy = self::legacyPathFor($domain);

        if ($enabled) {
            if (!in_array($domain, $list, true)) {
                $list[] = $domain;
            }
            self::saveEnabled($list);
            self::backupIfExists($path);
            self::backupIfExists($legacy);
            $writes = array($path => self::renderConf($domain));
            $deletes = array();
            if (is_file($legacy)) {
                $deletes[] = $legacy;
            }
            $r = Plugin_Modsecurity_ManagedApply::apply($writes, $deletes, true);
            if (!empty($r['ok'])) {
                $r['message'] = 'Google OAuth callback exclusion On for ' . $domain
                    . ' (CRS ' . self::CRS_RULE . ' / ' . self::ARG_TARGET . ' only)';
                $r['path'] = $path;
            }
            return $r;
        }

        $list = array_values(array_filter($list, function ($d) use ($domain) {
            return $d !== $domain;
        }));
        self::saveEnabled($list);
        self::backupIfExists($path);
        self::backupIfExists($legacy);
        $deletes = array();
        if (is_file($path)) {
            $deletes[] = $path;
        }
        if (is_file($legacy)) {
            $deletes[] = $legacy;
        }
        if (!$deletes) {
            return array('ok' => true, 'message' => 'Google OAuth exclusion already Off for ' . $domain);
        }
        $r = Plugin_Modsecurity_ManagedApply::apply(array(), $deletes, true);
        if (!empty($r['ok'])) {
            $r['message'] = 'Google OAuth callback exclusion Off for ' . $domain;
        }
        return $r;
    }

    /**
     * Idempotent: discover disk hotfixes, regenerate all enabled confs (Setup/Adopt).
     *
     * @param bool $reload
     * @return array
     */
    public static function ensureAll($reload = true)
    {
        require_once __DIR__ . '/Deploy.php';
        Plugin_Modsecurity_Deploy::ensureManagedSkeleton();
        self::discoverFromDisk();
        $list = self::listEnabled();

        if (!Plugin_Modsecurity_State::apacheIntegrationEnabled()) {
            // Still persist discovery in state; skip Apache writes until Setup enables integration.
            return array(
                'ok' => true,
                'message' => 'Google OAuth exclusions deferred (integration Off); state has '
                    . count($list) . ' domain(s)',
            );
        }

        $writes = array();
        $deletes = array();
        foreach ($list as $domain) {
            $path = self::pathFor($domain);
            $legacy = self::legacyPathFor($domain);
            self::backupIfExists($path);
            $writes[$path] = self::renderConf($domain);
            if (is_file($legacy) && realpath($legacy) !== realpath($path)) {
                self::backupIfExists($legacy);
                $deletes[] = $legacy;
            }
        }

        if (!$writes && !$deletes) {
            return array('ok' => true, 'message' => 'Google OAuth exclusions: none enabled');
        }

        $r = Plugin_Modsecurity_ManagedApply::apply($writes, $deletes, $reload);
        if (!empty($r['ok'])) {
            $r['message'] = 'Google OAuth exclusions ensured for '
                . count($list) . ' domain(s): ' . implode(', ', $list);
            $r['domains'] = $list;
        }
        return $r;
    }
}
