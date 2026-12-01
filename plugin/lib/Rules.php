<?php
/**
 * Rule listing helpers (read-only).
 */

require_once __DIR__ . '/Paths.php';

class Plugin_Modsecurity_Rules
{
    /**
     * List activated CRS / local rule files with sample rule ids.
     *
     * @param int $maxFiles
     * @return array
     */
    public static function listFiles($maxFiles = 80)
    {
        $dirs = array(
            Plugin_Modsecurity_Paths::ACTIVATED_RULES,
            Plugin_Modsecurity_Paths::HTTPD_MODSEC_DIR . '/local_rules',
            Plugin_Modsecurity_Paths::MANAGED_DIR,
        );

        $out = array();
        foreach ($dirs as $dir) {
            if (!is_dir($dir)) {
                continue;
            }
            foreach (glob($dir . '/*.conf') ?: array() as $path) {
                $out[] = self::summarizeFile($path);
                if (count($out) >= $maxFiles) {
                    return $out;
                }
            }
        }
        return $out;
    }

    /**
     * Find a rule id definition across activated rules (best effort).
     *
     * @param string $ruleId
     * @return array|null
     */
    public static function findById($ruleId)
    {
        $ruleId = preg_replace('/[^0-9]/', '', (string)$ruleId);
        if ($ruleId === '') {
            return null;
        }

        $dirs = array(
            Plugin_Modsecurity_Paths::ACTIVATED_RULES,
            Plugin_Modsecurity_Paths::HTTPD_MODSEC_DIR,
            Plugin_Modsecurity_Paths::HTTPD_CONF_D,
        );

        foreach ($dirs as $dir) {
            if (!is_dir($dir)) {
                continue;
            }
            foreach (glob($dir . '/*.conf') ?: array() as $path) {
                if (!is_readable($path)) {
                    continue;
                }
                $fh = fopen($path, 'rb');
                if (!$fh) {
                    continue;
                }
                $lineno = 0;
                while (($line = fgets($fh)) !== false) {
                    $lineno++;
                    if (strpos($line, 'id:' . $ruleId) !== false
                        || strpos($line, 'id:\'' . $ruleId . '\'') !== false
                        || strpos($line, 'id:"' . $ruleId . '"') !== false
                        || preg_match('/\bid[:\s]*[\'"]?' . preg_quote($ruleId, '/') . '[\'"]?/', $line)
                    ) {
                        fclose($fh);
                        return array(
                            'rule_id' => $ruleId,
                            'file' => $path,
                            'line' => $lineno,
                            'snippet' => trim($line),
                        );
                    }
                }
                fclose($fh);
            }
        }
        return null;
    }

    /**
     * @param string $path
     * @return array
     */
    private static function summarizeFile($path)
    {
        $ids = array();
        $count = 0;
        if (is_readable($path)) {
            $content = (string)@file_get_contents($path);
            if (preg_match_all('/\bid[:\s]*[\'"]?([0-9]{3,9})[\'"]?/', $content, $m)) {
                $ids = array_values(array_unique($m[1]));
                $count = count($ids);
                $ids = array_slice($ids, 0, 12);
            }
        }

        return array(
            'path' => $path,
            'name' => basename($path),
            'size' => @filesize($path),
            'rule_id_count' => $count,
            'sample_ids' => $ids,
            'mtime' => date('c', @filemtime($path)),
        );
    }
}
