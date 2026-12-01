<?php
/**
 * Parse ModSecurity hits from Apache error_log (read-only).
 */

require_once __DIR__ . '/Paths.php';

class Plugin_Modsecurity_Hits
{
    /**
     * @param int $limit
     * @param string|null $logFile
     * @return array
     */
    /**
     * @param int $limit
     * @param string|null $logFile
     * @param array $opts denials_only|skip_noise
     * @return array
     */
    public static function recent($limit = 100, $logFile = null, array $opts = array())
    {
        $limit = max(1, min(1000, (int)$limit));
        $logFile = $logFile ?: Plugin_Modsecurity_Paths::ERROR_LOG;
        $denialsOnly = !empty($opts['denials_only']);
        $skipNoise = !isset($opts['skip_noise']) || !empty($opts['skip_noise']);
        if (!is_readable($logFile)) {
            return array();
        }

        $lines = self::tailFile($logFile, 8000);
        $hits = array();

        foreach ($lines as $line) {
            if (stripos($line, 'ModSecurity') === false) {
                continue;
            }
            // Skip audit-dir permission noise as "hits"
            if (stripos($line, 'Failed to create subdirectories') !== false) {
                continue;
            }

            $hit = self::parseLine($line);
            if ($hit === null) {
                continue;
            }
            if ($denialsOnly && $hit['action'] !== 'denied') {
                continue;
            }
            // Noise: Host-is-numeric-IP warnings without a deny
            if ($skipNoise && $hit['action'] !== 'denied' && $hit['rule_id'] === '920350') {
                continue;
            }
            // Clarify fields for UI
            $hit['client_ip'] = $hit['client'];
            $hit['host_header'] = $hit['hostname'];
            $hits[] = $hit;
        }

        // newest first
        $hits = array_reverse($hits);
        return array_slice($hits, 0, $limit);
    }

    /**
     * Aggregate counts by rule id from recent hits.
     *
     * @param int $limit
     * @return array
     */
    public static function topRules($limit = 20)
    {
        $counts = array();
        foreach (self::recent(500) as $hit) {
            $id = $hit['rule_id'];
            if ($id === '') {
                continue;
            }
            if (!isset($counts[$id])) {
                $counts[$id] = array(
                    'rule_id' => $id,
                    'count' => 0,
                    'msg' => $hit['msg'],
                    'last_seen' => $hit['timestamp'],
                );
            }
            $counts[$id]['count']++;
            $counts[$id]['last_seen'] = $hit['timestamp'];
            if ($hit['msg'] !== '') {
                $counts[$id]['msg'] = $hit['msg'];
            }
        }
        usort($counts, function ($a, $b) {
            return $b['count'] - $a['count'];
        });
        return array_slice(array_values($counts), 0, $limit);
    }

    /**
     * @param string $line
     * @return array|null
     */
    public static function parseLine($line)
    {
        $hit = array(
            'timestamp' => '',
            'client' => '',
            'hostname' => '',
            'uri' => '',
            'rule_id' => '',
            'msg' => '',
            'severity' => '',
            'action' => 'warning',
            'raw' => $line,
        );

        if (preg_match('/^\[([^\]]+)\]/', $line, $m)) {
            $hit['timestamp'] = $m[1];
        }
        if (preg_match('/\[client\s+([0-9a-fA-F\.:]+)/', $line, $m)) {
            $hit['client'] = $m[1];
        }
        if (preg_match('/\[hostname\s+"([^"]+)"\]/', $line, $m)) {
            $hit['hostname'] = $m[1];
        }
        if (preg_match('/\[uri\s+"([^"]+)"\]/', $line, $m)) {
            $hit['uri'] = $m[1];
        }
        if (preg_match('/\[id\s+"([0-9]+)"\]/', $line, $m)) {
            $hit['rule_id'] = $m[1];
        }
        if (preg_match('/\[msg\s+"([^"]*)"\]/', $line, $m)) {
            $hit['msg'] = $m[1];
        }
        if (preg_match('/\[severity\s+"([^"]+)"\]/', $line, $m)) {
            $hit['severity'] = $m[1];
        }
        if (stripos($line, 'Access denied') !== false) {
            $hit['action'] = 'denied';
        }

        if ($hit['rule_id'] === '' && $hit['msg'] === '' && $hit['action'] !== 'denied') {
            return null;
        }

        return $hit;
    }

    /**
     * Efficient-ish tail for large logs.
     *
     * @param string $file
     * @param int $maxLines
     * @return array
     */
    private static function tailFile($file, $maxLines)
    {
        $maxLines = (int)$maxLines;
        $size = @filesize($file);
        if ($size === false || $size === 0) {
            return array();
        }

        $fh = @fopen($file, 'rb');
        if (!$fh) {
            return array();
        }

        $buffer = '';
        $chunk = 8192;
        $pos = $size;
        $lines = array();

        while ($pos > 0 && count($lines) <= $maxLines) {
            $read = ($pos >= $chunk) ? $chunk : $pos;
            $pos -= $read;
            fseek($fh, $pos);
            $data = fread($fh, $read);
            $buffer = $data . $buffer;
            $parts = explode("\n", $buffer);
            $buffer = array_shift($parts);
            foreach (array_reverse($parts) as $line) {
                $lines[] = $line;
                if (count($lines) >= $maxLines) {
                    break 2;
                }
            }
        }
        if ($buffer !== '') {
            $lines[] = $buffer;
        }
        fclose($fh);

        return array_reverse(array_slice($lines, 0, $maxLines));
    }
}
