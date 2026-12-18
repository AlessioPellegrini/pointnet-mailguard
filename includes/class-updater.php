<?php
if (!defined('ABSPATH')) exit;

/**
 * PN_Mailguard_Updater
 *
 * Lightweight native GitHub Release updater for PointNet Mail Guard.
 * Checks GitHub repository releases and git tags, informs WordPress of available updates,
 * and ensures safe installation with correct folder naming.
 */
class PN_Mailguard_Updater {

    private const GITHUB_REPO   = 'AlessioPellegrini/pointnet-mailguard';
    private const TRANSIENT_KEY = 'pn_mailguard_github_release';
    private const CACHE_TTL     = 3600; // 1 hour

    private static bool $manual_recheck = false;
    private static bool $fetched_this_request = false;
    private static ?array $request_release = null;

    /**
     * Hook updater into WordPress.
     */
    public static function init(): void {
        add_filter('pre_set_site_transient_update_plugins', [__CLASS__, 'check_update_force']);
        add_filter('site_transient_update_plugins',         [__CLASS__, 'check_update']);
        add_filter('plugins_api',                            [__CLASS__, 'plugin_info'], 20, 3);
        add_filter('upgrader_source_selection',             [__CLASS__, 'fix_folder_name'], 10, 4);
        add_action('upgrader_process_complete',             [__CLASS__, 'clear_cache'], 10, 2);
        add_action('admin_init',                            [__CLASS__, 'handle_admin_recheck'], 1);
    }

    /** Invalidate the GitHub cache before WordPress handles a manual recheck. */
    public static function handle_admin_recheck(): void {
        if (!current_user_can('update_plugins')) {
            return;
        }

        // This only refreshes cached public release metadata, not plugin files.
        // phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
        $manual = !empty($_GET['force-check']);
        foreach ([$_GET, $_POST] as $input) {
            if (isset($input['action']) && is_string($input['action']) && 'do-core-recheck' === sanitize_key(wp_unslash($input['action']))) {
                $manual = true;
            }
        }
        // phpcs:enable

        if ($manual) {
            self::$manual_recheck = true;
            delete_site_transient(self::TRANSIENT_KEY);
        }
    }

    /**
     * Retrieve the latest release or git tag from GitHub API with transient caching.
     */
    public static function get_latest_release(bool $force_refresh = false): ?array {
        // WordPress can read and write its update list several times per request.
        if (self::$fetched_this_request) {
            return self::$request_release;
        }

        $cached = get_site_transient(self::TRANSIENT_KEY);
        if (!$force_refresh && !self::$manual_recheck && is_array($cached) && !empty($cached['tag_name'])) {
            return $cached;
        }

        self::$fetched_this_request = true;
        $user_agent = 'WordPress/' . get_bloginfo('version') . '; PointNetMailGuard/' . PN_MAILGUARD_VERSION;

        // 1. Check formal GitHub Releases
        $rel_url = 'https://api.github.com/repos/' . self::GITHUB_REPO . '/releases';
        $rel_res = wp_remote_get($rel_url, [
            'timeout'    => 10,
            'user-agent' => $user_agent,
            'headers'    => ['Accept' => 'application/vnd.github.v3+json'],
        ]);

        $best_release = null;
        $excluded = [];
        $releases = null;
        if (!is_wp_error($rel_res) && wp_remote_retrieve_response_code($rel_res) === 200) {
            $releases = json_decode(wp_remote_retrieve_body($rel_res), true);
            if (is_array($releases) && !empty($releases)) {
                foreach ($releases as $rel) {
                    $tag = $rel['tag_name'] ?? '';
                    if (!self::is_stable_tag($tag)) continue;
                    $v = ltrim($tag, 'vV');
                    if (!empty($rel['draft']) || !empty($rel['prerelease'])) {
                        $excluded[$v] = true;
                        continue;
                    }
                    if (self::package_url($rel) === '') continue;
                    if (!$best_release || version_compare($v, ltrim($best_release['tag_name'], 'vV '), '>')) {
                        $best_release = $rel;
                    }
                }
            }
        }

        // 2. Also check Git Tags in case tags were pushed without creating a formal GitHub release
        $tags_url = 'https://api.github.com/repos/' . self::GITHUB_REPO . '/tags?per_page=100';
        $tags_res = wp_remote_get($tags_url, [
            'timeout'    => 10,
            'user-agent' => $user_agent,
            'headers'    => ['Accept' => 'application/vnd.github.v3+json'],
        ]);

        $tags = null;
        if (!is_wp_error($tags_res) && wp_remote_retrieve_response_code($tags_res) === 200) {
            $tags = json_decode(wp_remote_retrieve_body($tags_res), true);
            if (is_array($tags) && !empty($tags)) {
                foreach ($tags as $tag_item) {
                    $tag = $tag_item['name'] ?? '';
                    if (!self::is_stable_tag($tag)) continue;
                    $tv = ltrim($tag, 'vV');
                    if (isset($excluded[$tv])) continue;
                    $current_best_v = $best_release ? ltrim($best_release['tag_name'], 'vV ') : '0.0.0';
                    if (version_compare($tv, $current_best_v, '>')) {
                        $best_release = [
                            'tag_name'    => $tag_item['name'],
                            'zipball_url' => $tag_item['zipball_url'] ?? ('https://api.github.com/repos/' . self::GITHUB_REPO . '/zipball/refs/tags/' . $tag_item['name']),
                            'html_url'    => 'https://github.com/' . self::GITHUB_REPO . '/releases/tag/' . $tag_item['name'],
                            'body'        => '',
                            'assets'      => [],
                        ];
                    }
                }
            }
        }

        if ((!is_array($releases) || !is_array($tags)) && is_array($cached) && self::is_stable_tag($cached['tag_name'] ?? '') &&
            !isset($excluded[ltrim($cached['tag_name'], 'vV')]) && self::package_url($cached) !== '' &&
            (!$best_release || version_compare(ltrim($cached['tag_name'], 'vV'), ltrim($best_release['tag_name'], 'vV'), '>'))) {
            return self::$request_release = $cached;
        }

        if (!$best_release) {
            return null;
        }

        set_site_transient(self::TRANSIENT_KEY, $best_release, self::CACHE_TTL);
        self::$request_release = $best_release;
        return self::$request_release;
    }

    private static function is_stable_tag($tag): bool {
        return is_string($tag) && preg_match('/\Av?[0-9]+\.[0-9]+\.[0-9]+\z/i', $tag) === 1;
    }

    private static function package_url(array $release): string {
        foreach (($release['assets'] ?? []) as $asset) {
            if (($asset['name'] ?? '') === 'pointnet-mailguard.zip' && !empty($asset['browser_download_url'])) {
                return $asset['browser_download_url'];
            }
        }
        return $release['zipball_url'] ?? '';
    }

    private static function changelog(array $release): string {
        if (!empty($release['body'])) {
            return nl2br(esc_html($release['body']));
        }
        $tag = $release['tag_name'];
        if (self::is_stable_tag($tag)) {
            $response = wp_remote_get('https://raw.githubusercontent.com/' . self::GITHUB_REPO . '/' . rawurlencode($tag) . '/readme.txt', [
                'timeout' => 5,
                'limit_response_size' => 131072,
            ]);
            if (!is_wp_error($response) && wp_remote_retrieve_response_code($response) === 200) {
                $version = preg_quote(ltrim($tag, 'vV'), '/');
                $readme = explode('== Changelog ==', wp_remote_retrieve_body($response), 2);
                if (isset($readme[1]) && preg_match('/^= ' . $version . ' =\h*\r?\n(.*?)(?=^=|\z)/ms', $readme[1], $matches)) {
                    return nl2br(esc_html(trim($matches[1])));
                }
            }
        }
        return __('See the readme for this version on GitHub.', 'pointnet-mailguard');
    }

    /** Bypass GitHub cache when WordPress rebuilds its plugin update list. */
    public static function check_update_force($transient) {
        return self::check_update($transient, true);
    }

    /**
     * Check if a newer release is available and inject it into WordPress update transient.
     */
    public static function check_update($transient, bool $force_refresh = false) {
        if (!is_object($transient)) {
            return $transient;
        }

        $release = self::get_latest_release($force_refresh);
        if (!$release) {
            return $transient;
        }

        $plugin_file = plugin_basename(PN_MAILGUARD_PLUGIN_FILE);
        $latest_ver  = ltrim($release['tag_name'], 'vV ');

        $package = self::package_url($release);
        if ($package === '') return $transient;

        $item = (object) [
            'slug'         => 'pointnet-mailguard',
            'plugin'       => $plugin_file,
            'new_version'  => $latest_ver,
            'url'          => $release['html_url'] ?? 'https://github.com/' . self::GITHUB_REPO,
            'package'      => $package,
            'requires'     => PN_MAILGUARD_MIN_WP,
            'tested'       => PN_MAILGUARD_TESTED_WP,
            'requires_php' => PN_MAILGUARD_MIN_PHP,
            'icons'        => ['1x' => PN_MAILGUARD_PLUGIN_URL . 'assets/icon-128x128.png', '2x' => PN_MAILGUARD_PLUGIN_URL . 'assets/icon-256x256.png'],
            'banners'      => [],
        ];

        if (version_compare($latest_ver, PN_MAILGUARD_VERSION, '>')) {
            if (!isset($transient->response) || !is_array($transient->response)) {
                $transient->response = [];
            }
            $transient->response[$plugin_file] = $item;
            unset($transient->no_update[$plugin_file]);
        } else {
            if (!isset($transient->no_update) || !is_array($transient->no_update)) {
                $transient->no_update = [];
            }
            $transient->no_update[$plugin_file] = $item;
            unset($transient->response[$plugin_file]);
        }

        return $transient;
    }

    /**
     * Provide plugin information for the WordPress "View version details" modal.
     */
    public static function plugin_info($res, string $action, $args) {
        if ($action !== 'plugin_information') {
            return $res;
        }

        if (empty($args->slug) || $args->slug !== 'pointnet-mailguard') {
            return $res;
        }

        $release = self::get_latest_release();
        if (!$release) {
            return $res;
        }

        $latest_ver = ltrim($release['tag_name'], 'vV ');

        return (object) [
            'name'          => 'PointNet Mail Guard',
            'slug'          => 'pointnet-mailguard',
            'version'       => $latest_ver,
            'author'        => '<a href="https://www.pointnet.it/">PointNet</a>',
            'homepage'      => 'https://www.pointnet.it/',
            'requires'      => PN_MAILGUARD_MIN_WP,
            'tested'        => PN_MAILGUARD_TESTED_WP,
            'requires_php'  => PN_MAILGUARD_MIN_PHP,
            'download_link' => self::package_url($release),
            'sections'      => [
                'description' => __('Complete email deliverability monitoring. Checks DNSBL blacklists, PTR record and SMTP configuration natively in PHP — no external dependencies required.', 'pointnet-mailguard'),
                'changelog'   => self::changelog($release),
            ],
        ];
    }

    /**
     * Ensure the extracted directory is named 'pointnet-mailguard' so WordPress updates it in place.
     */
    public static function fix_folder_name($source, string $remote_source, $upgrader, array $hook_extra = []) {
        global $wp_filesystem;

        $plugin_file = plugin_basename(PN_MAILGUARD_PLUGIN_FILE);
        if (empty($hook_extra['plugin']) || $hook_extra['plugin'] !== $plugin_file) {
            return $source;
        }

        $correct_dir_name = dirname($plugin_file);
        $target = trailingslashit($remote_source) . $correct_dir_name;

        if (untrailingslashit($source) === untrailingslashit($target)) {
            return $source;
        }

        if (!$wp_filesystem) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
            WP_Filesystem();
        }

        if ($wp_filesystem && $wp_filesystem->move($source, $target)) {
            return trailingslashit($target);
        }

        return new WP_Error(
            'pn_mailguard_rename_failed',
            __('Failed to rename plugin update folder to pointnet-mailguard.', 'pointnet-mailguard')
        );
    }

    /**
     * Clear release transient cache when upgrade process finishes.
     */
    public static function clear_cache($upgrader, array $hook_extra = []): void {
        delete_site_transient(self::TRANSIENT_KEY);
        self::$fetched_this_request = false;
        self::$request_release = null;
    }
}
