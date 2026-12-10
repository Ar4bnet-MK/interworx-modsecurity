<?php
/**
 * MK ModSecurity — InterWorx WAF manager (branded by MK).
 *
 * @package    InterWorx
 * @subpackage Plugin
 */

require_once dirname(__DIR__) . '/lib/Paths.php';
require_once dirname(__DIR__) . '/lib/State.php';
require_once dirname(__DIR__) . '/lib/RootExec.php';
require_once dirname(__DIR__) . '/lib/Status.php';
require_once dirname(__DIR__) . '/lib/Hits.php';
require_once dirname(__DIR__) . '/lib/Domains.php';
require_once dirname(__DIR__) . '/lib/Vendors.php';
require_once dirname(__DIR__) . '/lib/Rules.php';
require_once dirname(__DIR__) . '/lib/Deploy.php';
require_once dirname(__DIR__) . '/lib/Installer.php';
require_once dirname(__DIR__) . '/lib/Ui.php';
require_once dirname(__DIR__) . '/lib/ManagedApply.php';
require_once dirname(__DIR__) . '/lib/ServerIps.php';
require_once dirname(__DIR__) . '/lib/Whitelist.php';
require_once dirname(__DIR__) . '/lib/DisabledRules.php';
require_once dirname(__DIR__) . '/lib/DomainExclusions.php';
require_once dirname(__DIR__) . '/lib/OauthGoogle.php';
require_once dirname(__DIR__) . '/lib/Bridge.php';
require_once dirname(__DIR__) . '/lib/Csrf.php';
require_once dirname(__DIR__) . '/lib/Preflight.php';
require_once dirname(__DIR__) . '/lib/Companion.php';

class Plugin_Modsecurity extends Plugin
{
    const VERSION = '0.5.7';

    protected function _init()
    {
        Plugin_Modsecurity_State::load();
        Plugin_Modsecurity_Deploy::ensureManagedSkeleton();
    }

    public function updateNodeworxMenu(IWorxMenuManager $MenuMan)
    {
        $new_data = array(
            'text' => 'ModSecurity by MK',
            'url' => '/nodeworx/modsecurity',
            'parent' => 'iw-menu-server',
            'class' => 'mdi-shield-check',
            'disabled_for_reseller' => '1',
        );
        $MenuMan->addMenuItemAfter('iw-menu-server-firewall', 'menu-modsecurity', $new_data);
    }

    public function updateSiteworxMenu(IWorxMenuManager $MenuMan)
    {
        $state = Plugin_Modsecurity_State::load();
        if (empty($state['allow_siteworx_disable'])) {
            return;
        }

        $new_data = array(
            'text' => 'ModSecurity by MK',
            'url' => '/siteworx/modsecurity',
            'class' => 'mdi-shield-check',
        );
        $MenuMan->addMenuItemAfter('iw-menu-features-ssl', 'menu-modsecurity', $new_data);
    }

    public function getStatus()
    {
        return Plugin_Modsecurity_Status::collect();
    }

    public function getHits($limit = 100, array $opts = array())
    {
        return Plugin_Modsecurity_Hits::recent($limit, null, $opts);
    }

    public function csrfToken()
    {
        return Plugin_Modsecurity_Csrf::token();
    }

    public function getDomainExclusions($domain)
    {
        return Plugin_Modsecurity_DomainExclusions::listIds($domain);
    }

    public function addDomainExclusion($domain, $ruleId)
    {
        return Plugin_Modsecurity_DomainExclusions::add($domain, $ruleId);
    }

    public function removeDomainExclusion($domain, $ruleId)
    {
        return Plugin_Modsecurity_DomainExclusions::remove($domain, $ruleId);
    }

    public function isGoogleOauthEnabled($domain)
    {
        return Plugin_Modsecurity_OauthGoogle::isEnabled($domain);
    }

    public function setGoogleOauthEnabled($domain, $enabled)
    {
        return Plugin_Modsecurity_OauthGoogle::setEnabled($domain, (bool)$enabled);
    }

    public function setVendorFileEnabled($file, $enabled)
    {
        return Plugin_Modsecurity_Vendors::setFileEnabled($file, (bool)$enabled);
    }

    public function setWordpressExclusions($enabled)
    {
        return Plugin_Modsecurity_Vendors::setWordpressExclusions((bool)$enabled);
    }

    public function getTopRules($limit = 20)
    {
        return Plugin_Modsecurity_Hits::topRules($limit);
    }

    public function getDomains()
    {
        return Plugin_Modsecurity_Domains::listAll();
    }

    public function setDomainEnabled($domain, $enabled)
    {
        return Plugin_Modsecurity_Domains::setEnabled($domain, (bool)$enabled);
    }

    public function getVendors()
    {
        return Plugin_Modsecurity_Vendors::listAll();
    }

    public function getRuleFiles()
    {
        return Plugin_Modsecurity_Rules::listFiles();
    }

    public function findRule($ruleId)
    {
        return Plugin_Modsecurity_Rules::findById($ruleId);
    }

    public function disableRule($ruleId)
    {
        return Plugin_Modsecurity_DisabledRules::disable($ruleId);
    }

    public function enableRule($ruleId)
    {
        return Plugin_Modsecurity_DisabledRules::enable($ruleId);
    }

    public function getDisabledRules()
    {
        return Plugin_Modsecurity_DisabledRules::listIds();
    }

    public function getWhitelist()
    {
        return Plugin_Modsecurity_Whitelist::listEntries();
    }

    public function whitelistAdd($entry)
    {
        return Plugin_Modsecurity_Whitelist::add($entry);
    }

    public function whitelistRemove($entry)
    {
        return Plugin_Modsecurity_Whitelist::remove($entry);
    }

    public function refreshServerWhitelist()
    {
        return Plugin_Modsecurity_Whitelist::ensureServerIps();
    }

    public function setEngineMode($mode)
    {
        return Plugin_Modsecurity_Deploy::setEngineMode($mode);
    }

    public function deploy()
    {
        return Plugin_Modsecurity_Deploy::deploy();
    }

    public function getBridgeStatus()
    {
        return Plugin_Modsecurity_Bridge::status();
    }

    public function configtest()
    {
        return Plugin_Modsecurity_Deploy::configtest();
    }

    public function getVersion()
    {
        return self::VERSION;
    }

    public function detectSetup()
    {
        return Plugin_Modsecurity_Installer::detect();
    }

    public function getPreflight()
    {
        return Plugin_Modsecurity_Preflight::checklist();
    }

    public function runSetup($mode = 'adopt')
    {
        return Plugin_Modsecurity_Installer::setup($mode);
    }

    public function getFail2banCompanionAvailability()
    {
        return Plugin_Modsecurity_Companion::availability();
    }

    public function installFail2banCompanion($mode = 'fresh')
    {
        return Plugin_Modsecurity_Companion::installFail2ban($mode);
    }
}
