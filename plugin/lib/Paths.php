<?php
/**
 * Path constants for the ModSecurity InterWorx plugin.
 *
 * Production safety: managed Apache paths exist for future deploys but are
 * NOT included by httpd until state.apache_integration is explicitly enabled.
 */

class Plugin_Modsecurity_Paths
{
    const PLUGIN_DIR = '/usr/local/interworx/plugins/modsecurity';
    const STATE_DIR = '/var/lib/iworx-modsecurity/state';
    const STAGING_DIR = '/var/lib/iworx-modsecurity/staging';
    const HITS_CACHE_DIR = '/var/lib/iworx-modsecurity/hits';
    const STATE_FILE = '/var/lib/iworx-modsecurity/state/plugin.json';

    const HTTPD_MODSEC_DIR = '/etc/httpd/modsecurity.d';
    const HTTPD_CONF_D = '/etc/httpd/conf.d';
    const MANAGED_DIR = '/etc/httpd/modsecurity.d/managed';
    const MANAGED_ENGINE = '/etc/httpd/modsecurity.d/managed/engine.conf';
    const MANAGED_USER_RULES = '/etc/httpd/modsecurity.d/managed/user_rules.conf';
    const MANAGED_DISABLED = '/etc/httpd/modsecurity.d/managed/disabled_rules.conf';
    const MANAGED_DOMAINS_DIR = '/etc/httpd/modsecurity.d/managed/domains';
    const MANAGED_VENDORS_DIR = '/etc/httpd/modsecurity.d/managed/vendors';
    const MANAGED_BACKUPS_DIR = '/etc/httpd/modsecurity.d/managed/backups';

    const LIVE_MODSEC_CONF = '/etc/httpd/conf.d/mod_security.conf';
    const LIVE_ENGINE_CONF = '/etc/httpd/modsecurity.d/modsecurity.conf';
    const LIVE_CRS_SETUP = '/etc/httpd/modsecurity.d/crs-setup.conf';
    const LIVE_WHITELIST = '/etc/httpd/modsecurity.d/whitelist.conf';
    const ACTIVATED_RULES = '/etc/httpd/modsecurity.d/activated_rules';

    const ERROR_LOG = '/var/log/httpd/error_log';
    const AUDIT_LOG = '/var/log/httpd/modsec_audit.log';
    const AUDIT_DIR = '/var/log/httpd/modsec_audit';
    const MODULES_CONF = '/etc/httpd/conf.modules.d/10-mod_security.conf';
}
