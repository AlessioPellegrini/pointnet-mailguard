<?php
// Run with: php tests/updater.php
if (PHP_SAPI !== 'cli' || defined('ABSPATH')) {
    exit;
}
define('ABSPATH', __DIR__);
define('PN_MAILGUARD_VERSION', '1.9.8');
define('PN_MAILGUARD_PLUGIN_FILE', 'pointnet-mailguard/pointnet-mailguard.php');
define('PN_MAILGUARD_PLUGIN_URL', 'https://example.test/');
define('PN_MAILGUARD_MIN_PHP', '8.3');
define('PN_MAILGUARD_MIN_WP', '7.0');
define('PN_MAILGUARD_TESTED_WP', '7.1');

function add_filter($hook, $callback, ...$args) { $GLOBALS['hooks'][$hook] = $callback; }
function add_action($hook, $callback, ...$args) { add_filter($hook, $callback, ...$args); }
function current_user_can($cap) { return $cap === 'update_plugins' && $GLOBALS['can_update']; }
function wp_unslash($value) { return stripslashes($value); }
function sanitize_key($value) { return preg_replace('/[^a-z0-9_\-]/', '', strtolower($value)); }
function get_site_transient($key) { return $GLOBALS['cached'] ?? false; }
function set_site_transient($key, $value, $ttl) { $GLOBALS['cached'] = $value; }
function delete_site_transient($key) { unset($GLOBALS['cached']); }
function get_bloginfo($key) { return '7.0'; }
function home_url() { return 'https://example.test'; }
function plugin_basename($file) { return $file; }
function is_wp_error($result) { return false; }
function wp_remote_retrieve_response_code($result) { return $result === false ? 503 : 200; }
function wp_remote_retrieve_body($result) { return $result; }
function wp_remote_get($url, $args) {
    ++$GLOBALS['http_calls'];
    if (str_starts_with($url, 'https://raw.githubusercontent.com/')) {
        return "== Changelog ==\n= 1.9.9 =\n* Report fixes\n= 1.9.8 =\n* Previous version\n";
    }
    if (!empty($GLOBALS['offline'])) return false;
    return json_encode(str_contains($url, '/tags?') ? $GLOBALS['tags'] : $GLOBALS['releases']);
}
function esc_html($value) { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
function __($value, $domain) { return $value; }

function expect(bool $condition, string $label): void {
    if (!$condition) {
        throw new RuntimeException($label);
    }
    echo "PASS $label\n";
}

require __DIR__ . '/../includes/class-updater.php';
PN_Mailguard_Updater::init();
$can_update = false;
$http_calls = 0;
$plugin = PN_MAILGUARD_PLUGIN_FILE;
$cached = ['tag_name' => '1.9.8'];
$tags = [['name' => '1.9.9', 'zipball_url' => 'https://example.test/source.zip']];
$releases = [];
$write = $hooks['pre_set_site_transient_update_plugins'];
$read = $hooks['site_transient_update_plugins'];
$admin = $hooks['admin_init'];

$old = (object) ['no_update' => [$plugin => (object) []], 'response' => ['other.php' => (object) []]];
$result = $read(clone $old);
expect($http_calls === 0 && !isset($result->response[$plugin]), 'ordinary reads reuse cached GitHub metadata');
$result = $write(clone $old);
expect($http_calls === 2 && $result->response[$plugin]->new_version === '1.9.9', 'rebuild bypasses stale 1.9.8 cache and finds tag');
expect($result->response[$plugin]->package === 'https://example.test/source.zip', 'tag works without GitHub Release');
expect(!isset($result->no_update[$plugin]) && isset($result->response['other.php']), 'moves only Mail Guard into response');
$read(clone $old);
$write(clone $old);
expect($http_calls === 2, 'one pair of GitHub calls per request');

PN_Mailguard_Updater::clear_cache(null);
$cached = ['tag_name' => '1.9.8'];
$releases = [['tag_name' => '1.9.9', 'assets' => [
    ['name' => 'pointnet-mailguard.zip', 'browser_download_url' => 'https://example.test/plugin.zip'],
]]];
$_POST['action'] = 'do-core-recheck';
$admin();
expect(isset($cached), 'users without update permission do not invalidate cache');
$can_update = true;
$admin();
expect(!isset($cached), 'authorized manual recheck invalidates cache');
$result = $read(clone $old);
expect($http_calls === 4 && $result->response[$plugin]->new_version === '1.9.9', 'manual recheck finds update even when WordPress only reads list');
expect($result->response[$plugin]->package === 'https://example.test/plugin.zip', 'Release asset preferred over same-version tag');

PN_Mailguard_Updater::clear_cache(null);
$releases[] = ['tag_name' => '2.0.0', 'prerelease' => true, 'zipball_url' => 'https://example.test/pre.zip'];
$tags[] = ['name' => '2.0.0'];
$tags[] = ['name' => '3.0.0-rc.1'];
$result = $write(clone $old);
expect($result->response[$plugin]->new_version === '1.9.9', 'prerelease and suffixed tags excluded');
expect($result->response[$plugin]->requires === PN_MAILGUARD_MIN_WP, 'update declares minimum WordPress version');
$details = $hooks['plugins_api'](false, 'plugin_information', (object) ['slug' => 'pointnet-mailguard']);
expect($details->sections['changelog'] === '* Report fixes', 'details read changelog for the exact tag');
expect($details->download_link === 'https://example.test/plugin.zip', 'details use same package as update');

$saved = $cached;
PN_Mailguard_Updater::clear_cache(null);
$cached = $saved;
$offline = true;
$result = $write(clone $old);
expect($result->response[$plugin]->new_version === '1.9.9', 'API failure preserves usable cached update');