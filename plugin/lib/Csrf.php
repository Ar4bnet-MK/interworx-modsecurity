<?php
/**
 * Simple CSRF token for NodeWorx/SiteWorx plugin forms.
 */
class Plugin_Modsecurity_Csrf
{
    const KEY = 'iworx_modsec_csrf';

    /**
     * @return string
     */
    public static function token()
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            @session_start();
        }
        if (empty($_SESSION[self::KEY]) || !is_string($_SESSION[self::KEY])) {
            try {
                $_SESSION[self::KEY] = bin2hex(random_bytes(16));
            } catch (Exception $e) {
                $_SESSION[self::KEY] = sha1(uniqid((string)mt_rand(), true));
            }
        }
        return $_SESSION[self::KEY];
    }

    /**
     * @param string|null $posted
     * @return bool
     */
    public static function check($posted)
    {
        $posted = (string)$posted;
        if ($posted === '') {
            return false;
        }
        return hash_equals(self::token(), $posted);
    }

    /**
     * @return array{ok:bool,message:string}|null
     */
    public static function rejectIfInvalid()
    {
        $t = isset($_POST['csrf']) ? $_POST['csrf'] : '';
        if (!self::check($t)) {
            return array('ok' => false, 'message' => 'Invalid security token — refresh the page and try again');
        }
        return null;
    }
}
