<?php
/**
 * Route: /nodeworx/modsecurity/setup
 *
 * Fresh install / adopt+integrate ModSecurity.
 * Optional: also install Fail2Ban companion for maximum security.
 *
 * @package    InterWorx
 * @subpackage Plugin
 */
class Ctrl_Nodeworx_ModsecuritySetup extends Ctrl_Nodeworx_Plugin
{
    public function indexAction()
    {
        $Plugin = $this->_getPlugin();
        $detect = $Plugin->detectSetup();
        $result = null;

        if (isset($_POST['setup_mode'])) {
            $csrfFail = Plugin_Modsecurity_Csrf::rejectIfInvalid();
            if ($csrfFail) {
                $result = array(
                    'ok' => false,
                    'message' => $csrfFail['message'],
                    'steps' => array(),
                );
            } else {
                $mode = ($_POST['setup_mode'] === 'fresh') ? 'fresh' : 'adopt';
                $withF2b = !empty($_POST['with_fail2ban']);
                $result = $Plugin->runSetup($mode);
                if ($withF2b && !empty($result['ok'])) {
                    $companion = $Plugin->installFail2banCompanion($mode);
                    $result['steps'] = array_merge(
                        isset($result['steps']) ? $result['steps'] : array(),
                        isset($companion['steps']) ? $companion['steps'] : array()
                    );
                    if (empty($companion['ok'])) {
                        $result['ok'] = false;
                        $result['message'] = rtrim($result['message'], '.')
                            . '; Fail2Ban companion failed: ' . $companion['message'];
                    } else {
                        $result['message'] = rtrim($result['message'], '.')
                            . '; ' . $companion['message'];
                    }
                } elseif ($withF2b && empty($result['ok'])) {
                    $result['message'] = rtrim($result['message'], '.')
                        . '; skipped Fail2Ban companion because ModSecurity setup failed.';
                }
                $detect = $Plugin->detectSetup();
            }
        }

        $status = $Plugin->getStatus();
        $this->getView()->assign('title', 'ModSecurity by MK — Setup');
        $this->getView()->assign('template', 'nw-setup');
        $this->getView()->assign('detect', $detect);
        $this->getView()->assign('preflight', $Plugin->getPreflight());
        $this->getView()->assign('companion', $Plugin->getFail2banCompanionAvailability());
        $this->getView()->assign('csrf', Plugin_Modsecurity_Csrf::token());
        $this->getView()->assign('result', $result);
        $this->getView()->assign('safe_mode', empty($status['apache_integration']));
        $this->getView()->assign('active_nav', 'setup');
        $this->getView()->assign('plugin_version', $Plugin->getVersion());
    }
}
