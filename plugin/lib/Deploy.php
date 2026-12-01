<?php
/**
 * Deploy helper — applies managed ModSecurity config and reloads Apache.
 */

require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/State.php';
require_once __DIR__ . '/RootExec.php';
require_once __DIR__ . '/Status.php';
require_once __DIR__ . '/ManagedApply.php';

class Plugin_Modsecurity_Deploy
{
    /**
     * Ensure managed skeleton files exist.
     *
     * @return array
     */
    public static function ensureManagedSkeleton()
    {
        $dirs = array(
            Plugin_Modsecurity_Paths::MANAGED_DIR,
            Plugin_Modsecurity_Paths::MANAGED_DOMAINS_DIR,
            Plugin_Modsecurity_Paths::MANAGED_VENDORS_DIR,
            Plugin_Modsecurity_Paths::MANAGED_BACKUPS_DIR,
            Plugin_Modsecurity_Paths::STATE_DIR,
            Plugin_Modsecurity_Paths::HITS_CACHE_DIR,
        );
        foreach ($dirs as $dir) {
            if (!is_dir($dir)) {
                @mkdir($dir, 0755, true);
            }
        }

        $readme = Plugin_Modsecurity_Paths::MANAGED_DIR . '/README.txt';
        if (!is_file($readme)) {
            @file_put_contents(
                $readme,
                "Managed ModSecurity configs for the InterWorx plugin.\n"
                . "Loaded via conf.d/zz-iworx-modsecurity-managed.conf when Setup has run.\n"
            );
        }

        foreach (array(
            Plugin_Modsecurity_Paths::MANAGED_ENGINE =>
                "<IfModule mod_security2.c>\n  # Managed engine\n  SecRuleEngine On\n</IfModule>\n",
            Plugin_Modsecurity_Paths::MANAGED_USER_RULES =>
                "<IfModule mod_security2.c>\n  # Custom user rules\n</IfModule>\n",
            Plugin_Modsecurity_Paths::MANAGED_DISABLED =>
                "<IfModule mod_security2.c>\n  # SecRuleRemoveById entries\n</IfModule>\n",
            Plugin_Modsecurity_Paths::MANAGED_DIR . '/whitelist.conf' =>
                "<IfModule mod_security2.c>\n  # Global IP whitelist\n</IfModule>\n",
        ) as $path => $content) {
            if (!is_file($path)) {
                @file_put_contents($path, $content);
            }
        }

        return array('ok' => true, 'message' => 'Managed skeleton ready');
    }

    /**
     * Reload Apache after verifying config (managed files already on disk).
     *
     * @param bool $restart unused (kept for API compat); always graceful
     * @return array
     */
    public static function deploy($restart = false)
    {
        self::ensureManagedSkeleton();

        if (!Plugin_Modsecurity_State::apacheIntegrationEnabled()) {
            return array(
                'ok' => false,
                'message' => 'Deploy refused: apache_integration is false. Live ModSecurity was not modified.',
            );
        }

        $test = self::configtest();
        $syntaxOk = !empty($test['ok']) || (isset($test['label']) && stripos((string)$test['label'], 'OK') !== false)
            || (isset($test['output']) && stripos((string)$test['output'], 'Syntax OK') !== false);
        // Status::httpdSyntax shape vs RootExec
        if (isset($test['ok'])) {
            $syntaxOk = !empty($test['ok']) || stripos((string)($test['output'] ?? $test['raw'] ?? ''), 'Syntax OK') !== false;
        }

        $r = Plugin_Modsecurity_RootExec::run('graceful');
        $ok = !empty($r['ok']) || stripos($r['raw'], 'Syntax OK') !== false;

        $state = Plugin_Modsecurity_State::load();
        $state['last_deploy_at'] = gmdate('c');
        $state['last_deploy_ok'] = $ok;
        Plugin_Modsecurity_State::save($state);

        return array(
            'ok' => $ok,
            'message' => $ok
                ? 'Deploy OK — Apache graceful reload'
                : ('Deploy failed: ' . ($r['raw'] !== '' ? $r['raw'] : ($r['error'] ?? 'reload failed'))),
            'syntax' => $test,
            'method' => isset($r['method']) ? $r['method'] : null,
        );
    }

    /**
     * Set SecRuleEngine mode in managed/engine.conf and reload.
     *
     * @param string $mode On|DetectionOnly|Off
     * @return array
     */
    public static function setEngineMode($mode)
    {
        $mode = trim((string)$mode);
        $allowed = array('On', 'DetectionOnly', 'Off');
        if (!in_array($mode, $allowed, true)) {
            return array('ok' => false, 'message' => 'Invalid engine mode');
        }
        $content = "<IfModule mod_security2.c>\n"
            . "  # Managed by InterWorx ModSecurity plugin\n"
            . "  SecRuleEngine {$mode}\n"
            . "  SecRequestBodyLimit 104857600\n"
            . "  SecRequestBodyNoFilesLimit 8388608\n"
            . "  SecRequestBodyInMemoryLimit 8388608\n"
            . "  SecRequestBodyLimitAction Reject\n"
            . "  SecStatusEngine On\n"
            . "</IfModule>\n";
        return Plugin_Modsecurity_ManagedApply::apply(array(
            Plugin_Modsecurity_Paths::MANAGED_ENGINE => $content,
        ));
    }

    /**
     * @return array{ok:?bool,label?:string,output:string,method?:string}
     */
    public static function configtest()
    {
        return Plugin_Modsecurity_Status::httpdSyntax();
    }
}
