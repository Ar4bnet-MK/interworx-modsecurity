<?php
/** Route: /nodeworx/modsecurity/vendors */
class Ctrl_Nodeworx_ModsecurityVendors extends Ctrl_Nodeworx_Plugin
{
    public function indexAction()
    {
        $Plugin = $this->_getPlugin();
        $status = $Plugin->getStatus();
        $result = null;

        $op = isset($_POST['ms_op']) ? (string)$_POST['ms_op'] : '';
        if ($op !== '') {
            $bad = Plugin_Modsecurity_Csrf::rejectIfInvalid();
            if ($bad) {
                $result = $bad;
            } elseif ($op === 'file_on' && isset($_POST['file'])) {
                $result = $Plugin->setVendorFileEnabled($_POST['file'], true);
            } elseif ($op === 'file_off' && isset($_POST['file'])) {
                $result = $Plugin->setVendorFileEnabled($_POST['file'], false);
            } elseif ($op === 'wp_excl_on') {
                $result = $Plugin->setWordpressExclusions(true);
            } elseif ($op === 'wp_excl_off') {
                $result = $Plugin->setWordpressExclusions(false);
            }
        }

        $this->getView()->assign('ms_nav', Plugin_Modsecurity_Ui::nodeworxNavHtml('vendors'));
        $this->getView()->assign('title', 'ModSecurity by MK — Vendors');
        $this->getView()->assign('template', 'nw-vendors');
        $this->getView()->assign('vendors', $Plugin->getVendors());
        $this->getView()->assign('result', $result);
        $this->getView()->assign('csrf', $Plugin->csrfToken());
        $this->getView()->assign('safe_mode', empty($status['apache_integration']));
        $this->getView()->assign('active_nav', 'vendors');
        $this->getView()->assign('plugin_version', $Plugin->getVersion());
    }
}
