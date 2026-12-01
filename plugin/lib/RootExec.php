<?php
/**
 * Privileged command runner for ModSecurity plugin probes/deploy helpers.
 *
 * Order:
 *  1) Apache::httpdCheckSyntaxStatic() when available (configtest only)
 *  2) InterWorx Command::runAsRoot()
 *  3) sudo -n modsec-priv (sudoers.d/iworx-modsecurity)
 *  4) direct exec when already root
 */

class Plugin_Modsecurity_RootExec
{
    const PRIV = '/usr/local/interworx/plugins/modsecurity/bin/modsec-priv';

    /**
     * @param string $cmd Full shell command OR priv subcommand alias:
     *                    configtest|modules|graceful|/usr/sbin/apachectl -t|httpd -M
     * @return array{ok:bool,output:array,raw:string,method:string,error?:string}
     */
    public static function run($cmd)
    {
        $cmd = trim((string)$cmd);
        if ($cmd === '') {
            return self::fail('none', 'Empty command');
        }

        $priv = self::mapToPriv($cmd);

        // Fast path for configtest via InterWorx Apache helper.
        if ($priv === 'configtest' && class_exists('Apache') && method_exists('Apache', 'httpdCheckSyntaxStatic')) {
            try {
                $ok = (bool)Apache::httpdCheckSyntaxStatic();
                return array(
                    'ok' => $ok,
                    'output' => array($ok ? 'Syntax OK' : 'Syntax check failed'),
                    'raw' => $ok ? 'Syntax OK' : 'Syntax check failed',
                    'method' => 'apache-static',
                );
            } catch (Exception $e) {
                // continue
            }
        }

        // InterWorx Command API (panel context).
        if (class_exists('Command')) {
            $result = self::viaCommand($priv ? (self::PRIV . ' ' . $priv) : $cmd);
            if ($result !== null) {
                return $result;
            }
        }

        // sudoers helper (works as iworx without full IW bootstrap).
        if ($priv) {
            $sudo = self::viaSudoPriv($priv);
            if ($sudo !== null) {
                return $sudo;
            }
        }

        // Already root (CLI).
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            if ($priv) {
                $output = array();
                $code = 0;
                @exec(escapeshellarg(self::PRIV) . ' ' . escapeshellarg($priv) . ' 2>&1', $output, $code);
                return array(
                    'ok' => ($code === 0),
                    'output' => $output,
                    'raw' => implode("\n", $output),
                    'method' => 'root-priv',
                );
            }
            $output = array();
            $code = 0;
            @exec($cmd . ' 2>&1', $output, $code);
            return array(
                'ok' => ($code === 0),
                'output' => $output,
                'raw' => implode("\n", $output),
                'method' => 'root-exec',
            );
        }

        return self::fail('unavailable', 'No privileged execution path available');
    }

    /**
     * @param string $cmd
     * @return string|null configtest|modules|graceful
     */
    private static function mapToPriv($cmd)
    {
        if (in_array($cmd, array(
            'configtest', 'modules', 'graceful', 'install-packages',
            'fix-audit', 'apply-setup', 'apply-managed', 'install-companion-fail2ban',
        ), true)) {
            return $cmd;
        }
        if (preg_match('/^crs-(enable|disable):[A-Za-z0-9._-]+\.conf$/', $cmd)) {
            return $cmd;
        }
        if ($cmd === '/usr/sbin/apachectl -t' || $cmd === 'apachectl -t') {
            return 'configtest';
        }
        if ($cmd === '/usr/sbin/httpd -M' || $cmd === 'httpd -M') {
            return 'modules';
        }
        return null;
    }

    /**
     * @param string $fullCmd
     * @return array|null
     */
    private static function viaCommand($fullCmd)
    {
        try {
            $Cmd = new Command($fullCmd);
            if (method_exists($Cmd, 'runAsRoot')) {
                $Cmd->runAsRoot();
            }
            if (method_exists($Cmd, 'exec')) {
                $Cmd->exec();
            }
            $output = method_exists($Cmd, 'getOutput') ? (array)$Cmd->getOutput() : array();
            $ok = true;
            if (method_exists($Cmd, 'wasSuccessful')) {
                $ok = (bool)$Cmd->wasSuccessful();
            }
            $raw = implode("\n", $output);
            if (stripos($raw, 'Syntax OK') !== false) {
                $ok = true;
            }
            return array(
                'ok' => $ok,
                'output' => $output,
                'raw' => $raw,
                'method' => 'iworx-command',
            );
        } catch (Exception $e) {
            try {
                $Cmd = new Command();
                if (method_exists($Cmd, 'runAsRoot')) {
                    $Cmd->runAsRoot();
                }
                if (method_exists($Cmd, 'setCmd')) {
                    $Cmd->setCmd($fullCmd);
                }
                if (method_exists($Cmd, 'exec')) {
                    $Cmd->exec();
                }
                $output = method_exists($Cmd, 'getOutput') ? (array)$Cmd->getOutput() : array();
                $ok = method_exists($Cmd, 'wasSuccessful') ? (bool)$Cmd->wasSuccessful() : true;
                return array(
                    'ok' => $ok,
                    'output' => $output,
                    'raw' => implode("\n", $output),
                    'method' => 'iworx-command-setcmd',
                );
            } catch (Exception $e2) {
                return null;
            }
        }
    }

    /**
     * @param string $priv
     * @return array|null
     */
    private static function viaSudoPriv($priv)
    {
        if (!is_executable(self::PRIV)) {
            return null;
        }
        $output = array();
        $code = 0;
        $line = 'sudo -n ' . escapeshellarg(self::PRIV) . ' ' . escapeshellarg($priv) . ' 2>&1';
        @exec($line, $output, $code);
        $raw = implode("\n", $output);
        if ($code !== 0 && stripos($raw, 'password') !== false) {
            return null;
        }
        // sudo missing / not allowed
        if ($code === 1 && stripos($raw, 'sudo:') !== false && stripos($raw, 'password') !== false) {
            return null;
        }
        if ($code !== 0 && stripos($raw, 'a password is required') !== false) {
            return null;
        }
        return array(
            'ok' => ($code === 0 || stripos($raw, 'Syntax OK') !== false),
            'output' => $output,
            'raw' => $raw,
            'method' => 'sudo-priv',
        );
    }

    /**
     * @param string $method
     * @param string $error
     * @return array
     */
    private static function fail($method, $error)
    {
        return array(
            'ok' => false,
            'output' => array(),
            'raw' => '',
            'method' => $method,
            'error' => $error,
        );
    }
}
