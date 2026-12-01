<?php
/**
 * SiteWorx ModSecurity — domain On/Off for account domains.
 */
class Ctrl_Siteworx_Modsecurity extends Ctrl_Siteworx_Plugin
{
    public function indexAction()
    {
        $Plugin = $this->_getPlugin();
        $status = $Plugin->getStatus();
        $state = Plugin_Modsecurity_State::load();
        $result = null;
        $canToggle = !empty($status['apache_integration']) && !empty($state['allow_siteworx_disable']);

        $op = isset($_POST['ms_op']) ? (string)$_POST['ms_op'] : '';
        if ($op !== '' && $canToggle) {
            $bad = Plugin_Modsecurity_Csrf::rejectIfInvalid();
            if ($bad) {
                $result = $bad;
            } else {
                $domain = isset($_POST['domain']) ? (string)$_POST['domain'] : '';
                // Only allow toggling domains that belong to this account
                $allowed = array();
                foreach ($this->accountDomains($Plugin) as $row) {
                    $allowed[$row['domain']] = true;
                }
                if ($domain !== '' && isset($allowed[$domain])) {
                    if ($op === 'domain_on') {
                        $result = $Plugin->setDomainEnabled($domain, true);
                    } elseif ($op === 'domain_off') {
                        $result = $Plugin->setDomainEnabled($domain, false);
                    }
                } else {
                    $result = array('ok' => false, 'message' => 'Domain not allowed for this account');
                }
            }
        }

        $this->getView()->assign('title', 'ModSecurity by MK');
        $this->getView()->assign('template', 'sw-status');
        $this->getView()->assign('domains', $this->accountDomains($Plugin));
        $this->getView()->assign('result', $result);
        $this->getView()->assign('csrf', $Plugin->csrfToken());
        $this->getView()->assign('can_toggle', $canToggle);
        $this->getView()->assign('safe_mode', empty($status['apache_integration']));
        $this->getView()->assign('engine_mode', isset($status['engine_mode']) ? $status['engine_mode'] : 'Unknown');
        $this->getView()->assign('plugin_version', $Plugin->getVersion());
    }

    /**
     * @param Plugin_Modsecurity $Plugin
     * @return array
     */
    private function accountDomains($Plugin)
    {
        $account_domains = array();
        try {
            if (class_exists('IW') && method_exists('IW', 'SW') && IW::SW()) {
                $Sw = IW::SW();
                if (method_exists($Sw, 'getDomains')) {
                    foreach ((array)$Sw->getDomains() as $Domain) {
                        $name = is_object($Domain) && method_exists($Domain, 'getDomainName')
                            ? $Domain->getDomainName()
                            : (string)$Domain;
                        if ($name !== '') {
                            $account_domains[] = Plugin_Modsecurity_Domains::describe($name);
                        }
                    }
                } elseif (method_exists($Sw, 'getDomainName')) {
                    $account_domains[] = Plugin_Modsecurity_Domains::describe($Sw->getDomainName());
                }
            }
        } catch (Exception $e) {
        }

        if (empty($account_domains)) {
            try {
                $uniq = IW::SW()->getUniqname();
                foreach (Plugin_Modsecurity_Domains::listAll() as $row) {
                    $vhost = $row['vhost_file'];
                    if (is_readable($vhost)) {
                        $content = (string)@file_get_contents($vhost);
                        if (strpos($content, '/home/' . $uniq . '/') !== false) {
                            $account_domains[] = $row;
                        }
                    }
                }
            } catch (Exception $e) {
            }
        }
        return $account_domains;
    }
}
