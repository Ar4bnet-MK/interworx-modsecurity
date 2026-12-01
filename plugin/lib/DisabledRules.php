<?php
require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/ManagedApply.php';

/**
 * Manage SecRuleRemoveById in managed/disabled_rules.conf
 */
class Plugin_Modsecurity_DisabledRules
{
    /**
     * @return string[]
     */
    public static function listIds()
    {
        $file = Plugin_Modsecurity_Paths::MANAGED_DISABLED;
        if (!is_readable($file)) {
            return array();
        }
        $raw = (string)@file_get_contents($file);
        $ids = array();
        if (preg_match_all('/SecRuleRemoveById\s+([0-9]+)/i', $raw, $m)) {
            $ids = array_values(array_unique($m[1]));
        }
        sort($ids, SORT_NUMERIC);
        return $ids;
    }

    /**
     * @param string[] $ids
     * @return array
     */
    public static function setIds(array $ids)
    {
        $clean = array();
        foreach ($ids as $id) {
            $id = preg_replace('/[^0-9]/', '', (string)$id);
            if ($id === '') {
                continue;
            }
            if (!in_array($id, $clean, true)) {
                $clean[] = $id;
            }
        }
        sort($clean, SORT_NUMERIC);

        $body = "  # Managed by InterWorx ModSecurity plugin — disabled rule IDs\n";
        foreach ($clean as $id) {
            $body .= "  SecRuleRemoveById {$id}\n";
        }
        $content = "<IfModule mod_security2.c>\n{$body}</IfModule>\n";
        $r = Plugin_Modsecurity_ManagedApply::apply(array(
            Plugin_Modsecurity_Paths::MANAGED_DISABLED => $content,
        ));
        if (!empty($r['ok'])) {
            $r['ids'] = $clean;
            $r['message'] = 'Disabled rules updated (' . count($clean) . ')';
        }
        return $r;
    }

    /**
     * @param string $id
     * @return array
     */
    public static function disable($id)
    {
        $ids = self::listIds();
        $ids[] = $id;
        return self::setIds($ids);
    }

    /**
     * @param string $id
     * @return array
     */
    public static function enable($id)
    {
        $id = preg_replace('/[^0-9]/', '', (string)$id);
        $ids = array_values(array_filter(self::listIds(), function ($x) use ($id) {
            return $x !== $id;
        }));
        return self::setIds($ids);
    }
}
