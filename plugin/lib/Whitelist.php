<?php
require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/State.php';
require_once __DIR__ . '/ManagedApply.php';
require_once __DIR__ . '/ServerIps.php';

/**
 * ModSecurity global IP whitelist.
 * Always keeps loopback + all server public/global NIC IPs.
 * Early file (id:1000) loads before CRS so self-traffic is never scored.
 */
class Plugin_Modsecurity_Whitelist
{
    /** User + protected list mirror (UI). */
    const FILE = '/etc/httpd/modsecurity.d/managed/whitelist.conf';
    /** Early allow — must load before activated_rules via IncludeOptional modsecurity.d/*.conf */
    const EARLY_FILE = '/etc/httpd/modsecurity.d/00-iworx-whitelist.conf';
    const RULE_ID = 1000;

    /** @return string[] */
    public static function alwaysKeep()
    {
        return Plugin_Modsecurity_ServerIps::protectedEntries();
    }

    /**
     * Ensure loopback + server IPs are present (Setup / refresh).
     *
     * @return array
     */
    public static function ensureServerIps()
    {
        $cur = self::listEntries();
        return self::setEntries($cur['entries']);
    }

    /**
     * @return array{ok:bool,entries:string[],source:string,protected:string[]}
     */
    public static function listEntries()
    {
        $entries = self::alwaysKeep();
        $source = 'defaults';
        foreach (array(self::EARLY_FILE, self::FILE) as $file) {
            if (!is_readable($file)) {
                continue;
            }
            $raw = (string)@file_get_contents($file);
            if (!preg_match('/@ipMatch\s+([^\"]+)/', $raw, $m)) {
                continue;
            }
            $parts = array_values(array_filter(array_map('trim', explode(',', $m[1]))));
            foreach ($parts as $p) {
                if ($p !== '' && !in_array($p, $entries, true)) {
                    $entries[] = $p;
                }
            }
            $source = $file;
        }
        return array(
            'ok' => true,
            'entries' => $entries,
            'source' => $source,
            'protected' => self::alwaysKeep(),
        );
    }

    /**
     * @param string[] $entries
     * @return array
     */
    public static function setEntries(array $entries)
    {
        if (!Plugin_Modsecurity_State::apacheIntegrationEnabled()) {
            return array('ok' => false, 'message' => 'Refused: apache_integration is false');
        }

        $norm = self::normalize($entries);
        if (empty($norm['ok'])) {
            return $norm;
        }
        $list = $norm['entries'];
        $csv = implode(',', $list);
        // Live rule ONLY in early file (included before CRS). Managed mirror is comments
        // so zz-include does not register a duplicate id:1000.
        $early = "<IfModule mod_security2.c>\n"
            . "  # Managed by InterWorx ModSecurity plugin — global whitelist\n"
            . "  # Always includes 127.0.0.1 / ::1 + all server NIC IPs; user extras merged.\n"
            . "  # Rule id 1000 runs before OWASP CRS (file loads via modsecurity.d/*.conf).\n"
            . "  SecRule REMOTE_ADDR \"@ipMatch {$csv}\" \\\n"
            . "    \"id:" . self::RULE_ID . ",phase:1,pass,nolog,ctl:ruleEngine=Off\"\n"
            . "</IfModule>\n";
        $mirror = "<IfModule mod_security2.c>\n"
            . "  # Mirror of global whitelist (live rule is in 00-iworx-whitelist.conf)\n"
            . "  # entries: {$csv}\n"
            . "</IfModule>\n";

        $writes = array(
            self::EARLY_FILE => $early,
            self::FILE => $mirror,
        );

        // Prefer root-direct for early path reliability
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            foreach ($writes as $path => $body) {
                $dir = dirname($path);
                if (!is_dir($dir)) {
                    @mkdir($dir, 0755, true);
                }
                @file_put_contents($path, $body);
                @chmod($path, 0644);
            }
            // Remove old self-allow duplicate if present (same rule id conflict)
            if (is_file('/etc/httpd/modsecurity.d/00-iworx-self-allow.conf')) {
                @unlink('/etc/httpd/modsecurity.d/00-iworx-self-allow.conf');
            }
            $out = array();
            $code = 0;
            @exec('/usr/sbin/apachectl -t 2>&1', $out, $code);
            if ($code !== 0) {
                return array('ok' => false, 'message' => implode("\n", $out), 'entries' => $list);
            }
            @exec('/usr/sbin/apachectl graceful 2>&1', $out, $code);
            self::bridgeFail2ban($list);
            return array(
                'ok' => true,
                'message' => 'Whitelist updated (' . count($list) . ' entries)',
                'entries' => $list,
                'method' => 'root-direct',
            );
        }

        $r = Plugin_Modsecurity_ManagedApply::apply($writes);
        if (!empty($r['ok'])) {
            self::bridgeFail2ban($list);
            $r['entries'] = $list;
            $r['message'] = 'Whitelist updated (' . count($list) . ' entries)';
        }
        return $r;
    }

    /**
     * @param string $entry
     * @return array
     */
    public static function add($entry)
    {
        $cur = self::listEntries();
        $entries = $cur['entries'];
        $entries[] = trim((string)$entry);
        return self::setEntries($entries);
    }

    /**
     * @param string $entry
     * @return array
     */
    public static function remove($entry)
    {
        $entry = trim((string)$entry);
        if (in_array($entry, self::alwaysKeep(), true)) {
            return array('ok' => false, 'message' => 'Cannot remove required entry: ' . $entry);
        }
        $cur = self::listEntries();
        $entries = array_values(array_filter($cur['entries'], function ($e) use ($entry) {
            return $e !== $entry;
        }));
        return self::setEntries($entries);
    }

    /**
     * @param string $e
     * @return bool
     */
    public static function isValidEntry($e)
    {
        if (strpos($e, '/') !== false) {
            $parts = explode('/', $e, 2);
            if (count($parts) !== 2 || !filter_var($parts[0], FILTER_VALIDATE_IP) || !ctype_digit($parts[1])) {
                return false;
            }
            $mask = (int)$parts[1];
            $max = (strpos($parts[0], ':') !== false) ? 128 : 32;
            return $mask >= 0 && $mask <= $max;
        }
        return (bool)filter_var($e, FILTER_VALIDATE_IP);
    }

    /**
     * @param string[] $entries
     * @return array{ok:bool,entries?:string[],message?:string}
     */
    private static function normalize(array $entries)
    {
        $out = self::alwaysKeep();
        foreach ($entries as $e) {
            $e = trim((string)$e);
            if ($e === '') {
                continue;
            }
            if (!self::isValidEntry($e)) {
                return array('ok' => false, 'message' => 'Invalid IP/CIDR: ' . $e);
            }
            if (!in_array($e, $out, true)) {
                $out[] = $e;
            }
        }
        return array('ok' => true, 'entries' => $out);
    }

    /**
     * @param string[] $entries
     */
    private static function bridgeFail2ban(array $entries)
    {
        $f2b = '/usr/local/interworx/plugins/fail2ban/lib/Whitelist.php';
        if (!is_file($f2b)) {
            return;
        }
        static $bridging = false;
        if ($bridging) {
            return;
        }
        $bridging = true;
        try {
            require_once '/usr/local/interworx/plugins/fail2ban/lib/Paths.php';
            require_once '/usr/local/interworx/plugins/fail2ban/lib/State.php';
            require_once '/usr/local/interworx/plugins/fail2ban/lib/RootExec.php';
            require_once '/usr/local/interworx/plugins/fail2ban/lib/ServerIps.php';
            require_once $f2b;
            if (class_exists('Plugin_Fail2ban_Whitelist')
                && class_exists('Plugin_Fail2ban_State')
                && Plugin_Fail2ban_State::integrationEnabled()
            ) {
                Plugin_Fail2ban_Whitelist::setEntries($entries);
            }
        } catch (Exception $e) {
            // non-fatal
        }
        $bridging = false;
    }
}
