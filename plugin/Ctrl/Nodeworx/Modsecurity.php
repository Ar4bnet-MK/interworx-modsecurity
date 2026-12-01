<?php
/**
 * NodeWorx ModSecurity status controller.
 * Route: /nodeworx/modsecurity
 *
 * @package    InterWorx
 * @subpackage Plugin
 */
class Ctrl_Nodeworx_Modsecurity extends Ctrl_Nodeworx_Plugin
{
    public function indexAction()
    {
        $Plugin = $this->_getPlugin();
        $status = $Plugin->getStatus();
        $top = $Plugin->getTopRules(10);
        $test = $Plugin->configtest();

        $this->getView()->assign('ms_nav', Plugin_Modsecurity_Ui::nodeworxNavHtml('status'));
        $this->getView()->assign('title', 'ModSecurity by MK');
        $this->getView()->assign('template', 'nw-status');
        $this->getView()->assign('status', $status);
        $this->getView()->assign('top_rules', $top);
        $this->getView()->assign('configtest', $test);
        $this->getView()->assign('safe_mode', empty($status['apache_integration']));
        $this->getView()->assign('plugin_version', $Plugin->getVersion());
        $this->getView()->assign('active_nav', 'status');
    }
}
