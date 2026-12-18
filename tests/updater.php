<?php
// Run with: php tests/updater.php
if (PHP_SAPI !== 'cli' || defined('ABSPATH')) {
    exit;
}
define('ABSPATH', __DIR__);
define('PN_MAILGUARD_VERSION', '1.9.8');
define('PN_MAILGUARD_PLUGIN_FILE', 'pointnet-mailguard/pointnet-mailguard.php');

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
function wp_remote_retrieve_response_code($result) { return 200; }
function wp_remote_retrieve_body($result) { return $result; }
function wp_remote_get($url, $args) {
    ++$GLOBALS['http_calls'];
    return json_encode(str_contains($url, '/tags?') ? $GLOBALS['tags'] : $GLOBALS['releases']);
}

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