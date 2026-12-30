<?php

# Sanitized lab-only DVWA configuration for the isolated local testinfra bridge.
# Never expose this container beyond loopback (127.0.0.1:8080:80).
$_DVWA = array();
$_DVWA['db_server']   = '127.0.0.1';
$_DVWA['db_database'] = 'dvwa';
$_DVWA['db_user']     = getenv('DVWA_DB_USER') ?: 'dvwa';
$_DVWA['db_password'] = getenv('DVWA_DB_PASSWORD') ?: 'lab-only-placeholder';

# ReCAPTCHA keys (not used on isolated loopback lab)
$_DVWA['recaptcha_public_key']  = '';
$_DVWA['recaptcha_private_key'] = '';

# Default security level for local reconnaissance verification
$_DVWA['default_security_level'] = 'low';

# PHPIDS disabled in local test range
$_DVWA['default_phpids_level']   = 'disabled';
$_DVWA['default_phpids_verbose'] = 'false';

?>
