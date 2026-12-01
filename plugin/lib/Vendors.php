<?php
/**
 * ModSecurity vendor inventory + toggles (OWASP CRS).
 */

require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/Status.php';
require_once __DIR__ . '/State.php';
require_once __DIR__ . '/RootExec.php';
require_once __DIR__ . '/ManagedApply.php';
require_once __DIR__ . '/Installer.php';

class Plugin_Modsecurity_Vendors
{
    /**
     * @return array
     */
    public static function listAll()
    {
        return array(
            self::owaspCrs(),
        );
    }

    /**
     * @return array
     */
    public static function owaspCrs()
    {
        $activated = Plugin_Modsecurity_Paths::ACTIVATED_RULES;
        $files = array();
        if (is_dir($activated)) {
            foreach (glob($activated . '/*') ?: array() as $path) {
                $base = basename($path);
                if (!preg_match('/\.(conf|disabled)$/', $base)) {
                    continue;
                }
                $enabled = substr($base, -9) !== '.disabled';
                $name = $enabled ? $base : substr($base, 0, -9);
                if (!preg_match('/\.conf$/', $name)) {
                    continue;
                }
                $files[] = array(
                    'name' => $name,
                    'path' => $path,
                    'enabled' => $enabled,
                    'size' => @filesize($path),
                    'link' => is_link($path) ? (readlink($path) ?: '') : '',
                );
            }
        }
        usort($files, function ($a, $b) {
            return strcasecmp($a['name'], $b['name']);
        });

        return array(
            'id' => 'owasp_crs',
            'name' => 'OWASP ModSecurity Core Rule Set',
            'version' => Plugin_Modsecurity_Status::detectCrsVersion(),
            'enabled' => count(array_filter($files, function ($f) {
                return !empty($f['enabled']);
            })) > 0,
            'updates' => false,
            'source' => 'package',
            'package' => 'mod_security_crs',
            'path' => $activated,
            'files' => $files,
            'exclusions' => array(
                'wordpress' => Plugin_Modsecurity_Status::wordpressExclusionsEnabled(),
                'drupal' => self::exclusionFlagEnabled('drupal'),
            ),
            'notes' => 'Toggle individual CRS rule files or WordPress exclusions pack.',
        );
    }

    /**
     * Enable/disable a CRS rule file under activated_rules (rename to .disabled).
     *
     * @param string $fileName basename e.g. REQUEST-920-PROTOCOL-ENFORCEMENT.conf
     * @param bool $enabled
     * @return array
     */
    public static function setFileEnabled($fileName, $enabled)
    {
        if (!Plugin_Modsecurity_State::apacheIntegrationEnabled()) {
            return array('ok' => false, 'message' => 'Refused: apache_integration is false');
        }
        $fileName = basename($fileName);
        if (!preg_match('/^(REQUEST|RESPONSE)-[A-Za-z0-9._-]+\.conf$/', $fileName)) {
            return array('ok' => false, 'message' => 'Invalid rule file name');
        }
        // Critical init files should stay on
        if (in_array($fileName, array(
            'REQUEST-901-INITIALIZATION.conf',
            'REQUEST-949-BLOCKING-EVALUATION.conf',
            'RESPONSE-959-BLOCKING-EVALUATION.conf',
            'RESPONSE-980-CORRELATION.conf',
        ), true) && !$enabled) {
            return array('ok' => false, 'message' => 'Refused: core CRS file cannot be disabled');
        }

        $cmd = ($enabled ? 'crs-enable:' : 'crs-disable:') . $fileName;
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $dir = Plugin_Modsecurity_Paths::ACTIVATED_RULES;
            $active = $dir . '/' . $fileName;
            $disabled = $dir . '/' . $fileName . '.disabled';
            if ($enabled) {
                if (!(is_file($active) || is_link($active)) && (is_file($disabled) || is_link($disabled))) {
                    @rename($disabled, $active);
                }
            } else {
                if ((is_file($active) || is_link($active)) && !(is_file($disabled) || is_link($disabled))) {
                    @rename($active, $disabled);
                }
            }
            $r = Plugin_Modsecurity_RootExec::run('graceful');
        } else {
            $r = Plugin_Modsecurity_RootExec::run($cmd);
        }
        $ok = !empty($r['ok']) || stripos((string)($r['raw'] ?? ''), 'ok') !== false
            || stripos((string)($r['raw'] ?? ''), 'Syntax OK') !== false;
        return array(
            'ok' => $ok,
            'message' => $ok
                ? (($enabled ? 'Enabled ' : 'Disabled ') . $fileName)
                : ('Toggle failed: ' . ($r['raw'] !== '' ? $r['raw'] : ($r['error'] ?? 'unknown'))),
        );
    }

    /**
     * Toggle official WordPress CRS exclusions pack.
     *
     * @param bool $enabled
     * @return array
     */
    public static function setWordpressExclusions($enabled)
    {
        if (!Plugin_Modsecurity_State::apacheIntegrationEnabled()) {
            return array('ok' => false, 'message' => 'Refused: apache_integration is false');
        }
        if ($enabled) {
            return Plugin_Modsecurity_Installer::ensureAppExclusions();
        }
        $content = "# WordPress CRS exclusions disabled by plugin\n"
            . "<IfModule mod_security2.c>\n"
            . "  # setvar:tx.crs_exclusions_wordpress intentionally not set\n"
            . "</IfModule>\n";
        return Plugin_Modsecurity_ManagedApply::apply(array(
            Plugin_Modsecurity_Installer::APP_EXCLUSIONS => $content,
        ));
    }

    /**
     * @param string $app
     * @return bool
     */
    private static function exclusionFlagEnabled($app)
    {
        $files = array(
            Plugin_Modsecurity_Installer::APP_EXCLUSIONS,
            Plugin_Modsecurity_Paths::LIVE_CRS_SETUP,
            Plugin_Modsecurity_Paths::LIVE_MODSEC_CONF,
        );
        foreach ($files as $file) {
            if (!is_readable($file)) {
                continue;
            }
            $content = (string)@file_get_contents($file);
            if (preg_match('/^\s*[^#\n]*crs_exclusions_' . preg_quote($app, '/') . '\s*=\s*1/m', $content)) {
                return true;
            }
        }
        return false;
    }
}
