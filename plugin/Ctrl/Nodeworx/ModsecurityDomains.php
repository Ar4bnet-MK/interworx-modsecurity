<?php
/** Route: /nodeworx/modsecurity/domains */
class Ctrl_Nodeworx_ModsecurityDomains extends Ctrl_Nodeworx_Plugin
{
    public function indexAction()
    {
        $Plugin = $this->_getPlugin();
        $status = $Plugin->getStatus();
        $result = null;
        $focusDomain = isset($_GET['domain']) ? (string)$_GET['domain'] : '';
        $exclusions = array();
        $googleOauth = false;

        $op = isset($_POST['ms_op']) ? (string)$_POST['ms_op'] : '';
        if ($op !== '') {
            $bad = Plugin_Modsecurity_Csrf::rejectIfInvalid();
            if ($bad) {
                $result = $bad;
            } else {
                $domain = isset($_POST['domain']) ? (string)$_POST['domain'] : '';
                if ($op === 'domain_on' && $domain !== '') {
                    $result = $Plugin->setDomainEnabled($domain, true);
                } elseif ($op === 'domain_off' && $domain !== '') {
                    $result = $Plugin->setDomainEnabled($domain, false);
                } elseif ($op === 'excl_add' && $domain !== '' && isset($_POST['rule_id'])) {
                    $result = $Plugin->addDomainExclusion($domain, $_POST['rule_id']);
                    $focusDomain = $domain;
                } elseif ($op === 'excl_remove' && $domain !== '' && isset($_POST['rule_id'])) {
                    $result = $Plugin->removeDomainExclusion($domain, $_POST['rule_id']);
                    $focusDomain = $domain;
                } elseif ($op === 'oauth_google_on' && $domain !== '') {
                    $result = $Plugin->setGoogleOauthEnabled($domain, true);
                    $focusDomain = $domain;
                } elseif ($op === 'oauth_google_off' && $domain !== '') {
                    $result = $Plugin->setGoogleOauthEnabled($domain, false);
                    $focusDomain = $domain;
                }
            }
        }

        if ($focusDomain !== '') {
            $exclusions = $Plugin->getDomainExclusions($focusDomain);
            $googleOauth = $Plugin->isGoogleOauthEnabled($focusDomain);
        }

        $this->getView()->assign('ms_nav', Plugin_Modsecurity_Ui::nodeworxNavHtml('domains'));
        $this->getView()->assign('title', 'ModSecurity by MK — Domains');
        $this->getView()->assign('template', 'nw-domains');
        $this->getView()->assign('domains', $Plugin->getDomains());
        $this->getView()->assign('result', $result);
        $this->getView()->assign('csrf', $Plugin->csrfToken());
        $this->getView()->assign('focus_domain', $focusDomain);
        $this->getView()->assign('exclusions', $exclusions);
        $this->getView()->assign('google_oauth', $googleOauth);
        $this->getView()->assign('safe_mode', empty($status['apache_integration']));
        $this->getView()->assign('active_nav', 'domains');
        $this->getView()->assign('plugin_version', $Plugin->getVersion());
    }
}
