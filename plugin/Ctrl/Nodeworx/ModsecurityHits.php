<?php
/** Route: /nodeworx/modsecurity/hits */
class Ctrl_Nodeworx_ModsecurityHits extends Ctrl_Nodeworx_Plugin
{
    public function indexAction()
    {
        $Plugin = $this->_getPlugin();
        $status = $Plugin->getStatus();
        $result = null;
        $denialsOnly = !isset($_GET['all']);

        $op = isset($_POST['ms_op']) ? (string)$_POST['ms_op'] : '';
        if ($op !== '') {
            $bad = Plugin_Modsecurity_Csrf::rejectIfInvalid();
            if ($bad) {
                $result = $bad;
            } elseif ($op === 'whitelist_ip' && isset($_POST['ip'])) {
                $result = $Plugin->whitelistAdd($_POST['ip']);
            } elseif ($op === 'disable_rule' && isset($_POST['rule_id'])) {
                $result = $Plugin->disableRule($_POST['rule_id']);
            }
        }

        $this->getView()->assign('ms_nav', Plugin_Modsecurity_Ui::nodeworxNavHtml('hits'));
        $this->getView()->assign('title', 'ModSecurity by MK — Hits');
        $this->getView()->assign('template', 'nw-hits');
        $this->getView()->assign('hits', $Plugin->getHits(150, array(
            'denials_only' => $denialsOnly,
            'skip_noise' => true,
        )));
        $this->getView()->assign('top_rules', $Plugin->getTopRules(20));
        $this->getView()->assign('denials_only', $denialsOnly);
        $this->getView()->assign('result', $result);
        $this->getView()->assign('csrf', $Plugin->csrfToken());
        $this->getView()->assign('safe_mode', empty($status['apache_integration']));
        $this->getView()->assign('active_nav', 'hits');
        $this->getView()->assign('plugin_version', $Plugin->getVersion());
    }
}
