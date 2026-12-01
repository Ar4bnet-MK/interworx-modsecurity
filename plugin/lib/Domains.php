<?php
/**
 * Domain ModSecurity status helpers (read-only in phase 1).
 */

require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/State.php';

class Plugin_Modsecurity_Domains
{
    /**
     * List domains from InterWorx vhost configs with inferred ModSec status.
     *
     * @return array
     */
    public static function listAll()
    {
        $domains = array();
        foreach (glob(Plugin_Modsecurity_Paths::HTTPD_CONF_D . '/vhost_*.conf') ?: array() as $file) {
            $base = basename($file);
            if (!preg_match('/^vhost_(.+)\.conf$/', $base, $m)) {
                continue;
            }
            if (substr($base, -8) === '.conf.bak') {
                continue;
            }
            $name = $m[1];
            if ($name === '000_defaults') {
                continue;
            }
            $domains[] = self::describe($name);
        }

        usort($domains, function ($a, $b) {
            return strcasecmp($a['domain'], $b['domain']);
        });
        return $domains;
    }

    /**
     * @param string $domain
     * @return array
     */
    public static function describe($domain)
    {
        $managed = Plugin_Modsecurity_Paths::MANAGED_DOMAINS_DIR . '/' . $domain . '.conf';
        $legacy_off = self::legacyGlobalOffApplies($domain);

        $enabled = true;
        $source = 'global';
        $note = 'Using global ModSecurity engine';

        if (is_file($managed) && self::fileDisablesEngine($managed)) {
            $enabled = false;
            $source = 'managed';
            $note = 'Disabled via managed domain config (not live until apache_integration)';
            if (!Plugin_Modsecurity_State::apacheIntegrationEnabled()) {
                $note .= ' — currently NOT applied to Apache';
                // If integration is off, managed file does not affect live traffic.
                $enabled = true;
                $source = 'global';
            }
        } elseif ($legacy_off) {
            $enabled = false;
            $source = 'legacy';
            $note = 'Matched a legacy LocationMatch/global SecRuleEngine Off exception';
        }

        return array(
            'domain' => $domain,
            'enabled' => $enabled,
            'source' => $source,
            'note' => $note,
            'managed_file' => $managed,
            'managed_exists' => is_file($managed),
            'vhost_file' => Plugin_Modsecurity_Paths::HTTPD_CONF_D . '/vhost_' . $domain . '.conf',
        );
    }

    /**
     * Best-effort: known global Off locations do not equal per-domain Off,
     * but we surface obvious domain-scoped legacy files if present.
     *
     * @param string $domain
     * @return bool
     */
    private static function legacyGlobalOffApplies($domain)
    {
        // Domain-named exclude files, e.g. ar4bnet_modsec_exclude.conf
        $candidates = glob(Plugin_Modsecurity_Paths::HTTPD_CONF_D . '/*modsec*') ?: array();
        foreach ($candidates as $file) {
            $base = basename($file);
            if (stripos($base, $domain) === false && stripos($base, explode('.', $domain)[0]) === false) {
                continue;
            }
            if (self::fileDisablesEngine($file)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param string $file
     * @return bool
     */
    private static function fileDisablesEngine($file)
    {
        if (!is_readable($file)) {
            return false;
        }
        $content = (string)@file_get_contents($file);
        return (bool)preg_match('/SecRuleEngine\s+Off/i', $content);
    }

    /**
     * Write a staged domain disable file. Does NOT reload Apache.
     * Only allowed when apache_integration is eventually enabled AND caller deploys.
     *
     * @param string $domain
     * @param bool $enabled
     * @return array{ok:bool,message:string,path?:string}
     */
    public static function stageEnabled($domain, $enabled)
    {
        return self::setEnabled($domain, $enabled);
    }

    /**
     * Enable/disable ModSecurity for a domain and reload Apache.
     *
     * @param string $domain
     * @param bool $enabled
     * @return array{ok:bool,message:string,path?:string}
     */
    public static function setEnabled($domain, $enabled)
    {
        require_once __DIR__ . '/ManagedApply.php';

        if (!Plugin_Modsecurity_State::apacheIntegrationEnabled()) {
            return array(
                'ok' => false,
                'message' => 'Refused: apache_integration is disabled. No Apache changes were made.',
            );
        }

        $domain = strtolower(trim($domain));
        if (!preg_match('/^[a-z0-9.-]+$/', $domain)) {
            return array('ok' => false, 'message' => 'Invalid domain name');
        }

        $path = Plugin_Modsecurity_Paths::MANAGED_DOMAINS_DIR . '/' . $domain . '.conf';

        if ($enabled) {
            $r = Plugin_Modsecurity_ManagedApply::apply(array(), array($path), true);
            if (!empty($r['ok'])) {
                $r['message'] = 'ModSecurity On for ' . $domain;
                $r['path'] = $path;
            }
            return $r;
        }

        $escaped = preg_quote($domain, '/');
        $content = "<IfModule mod_security2.c>\n"
            . "  # Managed by InterWorx ModSecurity plugin — do not edit by hand\n"
            . "  SecRule REQUEST_HEADERS:Host \"@rx ^(www\\\\.)?{$escaped}(:[0-9]+)?$\" \\\n"
            . "    \"id:" . self::domainRuleId($domain) . ",phase:1,pass,nolog,ctl:ruleEngine=Off\"\n"
            . "</IfModule>\n";

        $r = Plugin_Modsecurity_ManagedApply::apply(array($path => $content), array(), true);
        if (!empty($r['ok'])) {
            $r['message'] = 'ModSecurity Off for ' . $domain;
            $r['path'] = $path;
        }
        return $r;
    }

    /**
     * Stable high rule id space for domain toggles: 1500000+
     *
     * @param string $domain
     * @return int
     */
    private static function domainRuleId($domain)
    {
        $hash = sprintf('%u', crc32($domain));
        return 1500000 + ((int)$hash % 400000);
    }
}
