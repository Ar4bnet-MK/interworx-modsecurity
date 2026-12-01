<?php
/** Route: /nodeworx/modsecurity/rules */
class Ctrl_Nodeworx_ModsecurityRules extends Ctrl_Nodeworx_Plugin
{
    public function indexAction()
    {
        $Plugin = $this->_getPlugin();
        $status = $Plugin->getStatus();
        $rule = null;
        $ruleId = '';
        $result = null;

        $op = isset($_POST['ms_op']) ? (string)$_POST['ms_op'] : '';
        if ($op !== '') {
            $bad = Plugin_Modsecurity_Csrf::rejectIfInvalid();
            if ($bad) {
                $result = $bad;
            } elseif ($op === 'disable_rule' && isset($_POST['rule_id'])) {
                $result = $Plugin->disableRule($_POST['rule_id']);
            } elseif ($op === 'enable_rule' && isset($_POST['rule_id'])) {
                $result = $Plugin->enableRule($_POST['rule_id']);
            }
        }

        if (isset($_GET['id'])) {
            $ruleId = preg_replace('/[^0-9]/', '', (string)$_GET['id']);
            if ($ruleId !== '') {
                $rule = $Plugin->findRule($ruleId);
            }
        }

        $this->getView()->assign('ms_nav', Plugin_Modsecurity_Ui::nodeworxNavHtml('rules'));
        $this->getView()->assign('title', 'ModSecurity by MK — Rules');
        $this->getView()->assign('template', 'nw-rules');
        $this->getView()->assign('rule_files', $Plugin->getRuleFiles());
        $this->getView()->assign('lookup_id', $ruleId);
        $this->getView()->assign('lookup_rule', $rule);
        $this->getView()->assign('disabled_ids', $Plugin->getDisabledRules());
        $this->getView()->assign('result', $result);
        $this->getView()->assign('csrf', $Plugin->csrfToken());
        $this->getView()->assign('active_nav', 'rules');
        $this->getView()->assign('plugin_version', $Plugin->getVersion());
        $this->getView()->assign('safe_mode', empty($status['apache_integration']));
    }
}
