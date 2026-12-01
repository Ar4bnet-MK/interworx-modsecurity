<?php
/** Route: /nodeworx/modsecurity/settings */
class Ctrl_Nodeworx_ModsecuritySettings extends Ctrl_Nodeworx_Plugin
{
    public function indexAction()
    {
        $Plugin = $this->_getPlugin();
        $status = $Plugin->getStatus();
        $state = Plugin_Modsecurity_State::load();
        $result = null;

        $op = isset($_POST['ms_op']) ? (string)$_POST['ms_op'] : '';
        if ($op !== '') {
            $bad = Plugin_Modsecurity_Csrf::rejectIfInvalid();
            if ($bad) {
                $result = $bad;
            } elseif ($op === 'engine_mode' && isset($_POST['engine_mode'])) {
                $result = $Plugin->setEngineMode($_POST['engine_mode']);
            } elseif ($op === 'whitelist_add' && isset($_POST['entry'])) {
                $result = $Plugin->whitelistAdd($_POST['entry']);
            } elseif ($op === 'whitelist_remove' && isset($_POST['entry'])) {
                $result = $Plugin->whitelistRemove($_POST['entry']);
            } elseif ($op === 'refresh_server_ips') {
                $result = $Plugin->refreshServerWhitelist();
            } elseif ($op === 'deploy') {
                $result = $Plugin->deploy();
            }
        }

        $wl = $Plugin->getWhitelist();
        $this->getView()->assign('ms_nav', Plugin_Modsecurity_Ui::nodeworxNavHtml('settings'));
        $this->getView()->assign('title', 'ModSecurity by MK — Settings');
        $this->getView()->assign('template', 'nw-settings');
        $this->getView()->assign('status', $status);
        $this->getView()->assign('state', $state);
        $this->getView()->assign('result', $result);
        $this->getView()->assign('csrf', $Plugin->csrfToken());
        $this->getView()->assign('safe_mode', empty($status['apache_integration']));
        $this->getView()->assign('active_nav', 'settings');
        $this->getView()->assign('plugin_version', $Plugin->getVersion());
        $this->getView()->assign('managed_dir', Plugin_Modsecurity_Paths::MANAGED_DIR);
        $this->getView()->assign('state_file', Plugin_Modsecurity_Paths::STATE_FILE);
        $this->getView()->assign('whitelist', isset($wl['entries']) ? $wl['entries'] : array());
        $this->getView()->assign('whitelist_protected', isset($wl['protected']) ? $wl['protected'] : array());
        $this->getView()->assign('bridge', $Plugin->getBridgeStatus());
    }
}
