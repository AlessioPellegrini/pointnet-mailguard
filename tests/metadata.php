<?php
if (PHP_SAPI !== 'cli' || defined('ABSPATH')) exit;

$root = dirname(__DIR__);
$php = file_get_contents($root . '/pointnet-mailguard.php');
$wordpress = file_get_contents($root . '/readme.txt');
$github = file_get_contents($root . '/README.md');

foreach ([
    'VERSION' => ['Version', 'Stable tag'],
    'MIN_WP' => ['Requires at least', 'Requires at least'],
    'MIN_PHP' => ['Requires PHP', 'Requires PHP'],
    'TESTED_WP' => [null, 'Tested up to'],
] as $constant => [$header, $label]) {
    if (!preg_match("/define\('PN_MAILGUARD_{$constant}',\s*'([0-9.]+)'\)/", $php, $match)) {
        throw new RuntimeException("Missing runtime constant: $constant");
    }
    $value = preg_quote($match[1], '/');
    if (($header !== null && !preg_match('/^\h*\*\h+' . $header . ':\h+' . $value . '\s*$/m', $php)) ||
        !preg_match('/^' . $label . ':\h+' . $value . '\s*$/m', $wordpress) ||
        !preg_match('/^\*\*' . $label . ':\*\*\h+(?:WordPress\h+)?' . $value . '\s*$/m', $github)) {
        throw new RuntimeException("Inconsistent $label metadata");
    }
    echo "PASS $label\n";
}

preg_match_all('/^### (\d+\.\d+\.\d+)\h*\r?$/m', $github, $github_versions);
preg_match_all('/^= (\d+\.\d+\.\d+) =\h*\r?$/m', $wordpress, $wordpress_versions);
if (!$github_versions[1] || $github_versions[1] !== $wordpress_versions[1]) {
    throw new RuntimeException('Inconsistent changelog versions');
}
echo "PASS changelog versions\n";