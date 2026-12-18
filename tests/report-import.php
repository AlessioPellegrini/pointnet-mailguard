<?php
// Run with: php tests/report-import.php
if (PHP_SAPI !== 'cli' || defined('ABSPATH')) {
    exit;
}
define('ABSPATH', __DIR__);

function __($message, $domain) { return $message; }
function wp_strip_all_tags($text) { return strip_tags($text); }
function wp_delete_file($path) { return unlink($path); }
function apply_filters($name, $value) { return $GLOBALS['report_test_limit'] ?? $value; }

require __DIR__ . '/../includes/class-report-input.php';
require __DIR__ . '/../includes/class-dmarc-parser.php';
require __DIR__ . '/../includes/class-tlsrpt-parser.php';

set_error_handler(static function (int $severity, string $message): bool {
    if (error_reporting() & $severity) {
        throw new RuntimeException($message);
    }
    return false;
});

function expect(bool $condition, string $label): void {
    if (!$condition) {
        throw new RuntimeException($label);
    }
    echo "PASS $label\n";
}

// Small, self-contained ZIP fixture, including a central directory for ext-zip.
function report_zip(string $name, string $document, int $method): string {
    $payload = $method === 8 ? gzdeflate($document) : $document;
    $fields = [0, $method, 0, 0, crc32($document), strlen($payload), strlen($document), strlen($name), 0];
    $local = "PK\x03\x04" . pack('v', 20) . pack('vvvvVVVvv', ...$fields) . $name . $payload;
    $directory = "PK\x01\x02" . pack('vv', 20, 20) . pack('vvvvVVVvv', ...$fields) . pack('vvvVV', 0, 0, 0, 0, 0) . $name;
    return $local . $directory . "PK\x05\x06" . pack('vvvvVVv', 0, 0, 1, 1, strlen($directory), strlen($local), 0);
}

$xml = '<?xml version="1.0" encoding="UTF-8"?><feedback><report_metadata><org_name>Example</org_name><report_id>dmarc-1</report_id></report_metadata></feedback>';
$json = '{"organization-name":"Example","report-id":"tls-1","policies":[]}';
foreach (['dmarc' => [$xml, 'report.xml', 'dmarc-1'], 'tlsrpt' => [$json, 'report.json', 'tls-1']] as $type => [$document, $name, $id]) {
    foreach (['plain' => $document, 'BOM' => "\xef\xbb\xbf" . $document, 'gzip' => gzencode($document),
        'stored ZIP' => report_zip($name, $document, 0), 'deflated ZIP' => report_zip($name, $document, 8)] as $format => $input) {
        $result = PN_Mailguard_Report_Input::parse($input);
        expect($result['success'] && $result['type'] === $type && $result['metadata']['report_id'] === $id, "$type $format");
    }
}

expect(!PN_Mailguard_Report_Input::parse('')['success'], 'empty input rejected');
$path = tempnam(sys_get_temp_dir(), 'pn_mg_test_');
try {
    file_put_contents($path, $xml);
    expect(!PN_Mailguard_Dmarc_Parser::parse($path)['success'], 'local path is not a report');
    file_put_contents($path, $json);
    expect(!PN_Mailguard_Tlsrpt_Parser::parse($path)['success'], 'local path is not JSON');
} finally {
    unlink($path);
}
expect(!PN_Mailguard_Report_Input::parse(str_repeat(' ', PN_Mailguard_Report_Input::MAX_INPUT_BYTES) . $json)['success'], 'oversized input rejected');
expect(!PN_Mailguard_Report_Input::parse('{')['success'], 'malformed JSON rejected');
expect(!PN_Mailguard_Report_Input::parse('{"report-id":[]}')['success'], 'non-string REPORT ID rejected');
expect(!PN_Mailguard_Report_Input::parse('<!DOCTYPE feedback><feedback></feedback>')['success'], 'DTD rejected');
expect(!PN_Mailguard_Report_Input::parse(substr(gzencode($json), 0, 12))['success'], 'truncated GZIP rejected');
expect(!PN_Mailguard_Report_Input::parse(report_zip('report.txt', $json, 0))['success'], 'unrecognized ZIP member rejected');
$GLOBALS['report_test_limit'] = strlen($json);
expect(PN_Mailguard_Report_Input::parse(gzencode($json))['success'], 'exact decompression limit accepted');
foreach ([$json . ' ', gzencode($json . ' '), report_zip('report.json', $json . ' ', 8)] as $index => $input) {
    expect(!PN_Mailguard_Report_Input::parse($input)['success'], "oversized document rejected ($index)");
}
echo 'ZIP reader: ' . (class_exists('ZipArchive') ? 'ext-zip' : 'PHP fallback') . "\n";
echo 'XML parser: ' . (function_exists('simplexml_load_string') ? 'SimpleXML' : 'PHP fallback') . "\n";