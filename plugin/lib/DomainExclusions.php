<?php
require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/State.php';
require_once __DIR__ . '/ManagedApply.php';

/**
 * Per-domain SecRuleRemoveById via ctl:ruleRemoveById when Host matches.
 */
class Plugin_Modsecurity_DomainExclusions
{
    /**
     * @param string $domain
     * @return string
     */
    public static function pathFor($domain)
    {
        $domain = strtolower(trim($domain));
        return Plugin_Modsecurity_Paths::MANAGED_DOMAINS_DIR . '/' . $domain . '.exclusions.conf';
    }

    /**
     * @param string $domain
     * @return string[]
     */
    public static function listIds($domain)
    {
        $file = self::pathFor($domain);
        if (!is_readable($file)) {
            return array();
        }
        $raw = (string)@file_get_contents($file);
        $ids = array();
        if (preg_match_all('/ctl:ruleRemoveById=([0-9]+)/', $raw, $m)) {
            $ids = array_values(array_unique($m[1]));
        }
        sort($ids, SORT_NUMERIC);
        return $ids;
    }

    /**
     * @param string $domain
     * @param string[] $ids
     * @return array
     */
    public static function setIds($domain, array $ids)
    {
        if (!Plugin_Modsecurity_State::apacheIntegrationEnabled()) {
            return array('ok' => false, 'message' => 'Refused: apache_integration is false');
        }
        $domain = strtolower(trim($domain));
        if (!preg_match('/^[a-z0-9.-]+$/', $domain)) {
            return array('ok' => false, 'message' => 'Invalid domain');
        }
        $clean = array();
        foreach ($ids as $id) {
            $id = preg_replace('/[^0-9]/', '', (string)$id);
            if ($id !== '' && !in_array($id, $clean, true)) {
                $clean[] = $id;
            }
        }
        sort($clean, SORT_NUMERIC);
        $path = self::pathFor($domain);

        if (!$clean) {
            return Plugin_Modsecurity_ManagedApply::apply(array(), array($path), true);
        }

        $escaped = preg_quote($domain, '/');
        $baseId = 1600000 + ((int)sprintf('%u', crc32($domain)) % 300000);
        $body = "  # Per-domain exclusions for {$domain}\n";
        $i = 0;
        foreach ($clean as $rid) {
            $ruleId = $baseId + $i;
            $i++;
            $body .= "  SecRule REQUEST_HEADERS:Host \"@rx ^(www\\\\.)?{$escaped}(:[0-9]+)?$\" \\\n"
                . "    \"id:{$ruleId},phase:1,pass,nolog,ctl:ruleRemoveById={$rid}\"\n";
        }
        $content = "<IfModule mod_security2.c>\n{$body}</IfModule>\n";
        $r = Plugin_Modsecurity_ManagedApply::apply(array($path => $content));
        if (!empty($r['ok'])) {
            $r['message'] = 'Domain exclusions updated for ' . $domain . ' (' . count($clean) . ' rules)';
            $r['ids'] = $clean;
        }
        return $r;
    }

    /**
     * @param string $domain
     * @param string $ruleId
     * @return array
     */
    public static function add($domain, $ruleId)
    {
        $ids = self::listIds($domain);
        $ids[] = $ruleId;
        return self::setIds($domain, $ids);
    }

    /**
     * @param string $domain
     * @param string $ruleId
     * @return array
     */
    public static function remove($domain, $ruleId)
    {
        $ruleId = preg_replace('/[^0-9]/', '', (string)$ruleId);
        $ids = array_values(array_filter(self::listIds($domain), function ($x) use ($ruleId) {
            return $x !== $ruleId;
        }));
        return self::setIds($domain, $ids);
    }
}
