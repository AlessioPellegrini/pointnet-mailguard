<?php
if (!defined('ABSPATH')) exit;

/** Shared input bounds and format detection for manual and IMAP report imports. */
class PN_Mailguard_Report_Input {
    const int MAX_INPUT_BYTES = 8 * 1024 * 1024;
    const int MAX_UNCOMPRESSED_BYTES = 15 * 1024 * 1024;

    /** Read a single XML or JSON document without extracting files to disk. */
    public static function unpack(string $input): string|false {
        $size = strlen($input);
        if ($size === 0 || $size > self::MAX_INPUT_BYTES) {
            return false;
        }

        // The filter can lower the safety cap, but cannot disable it.
        $max = max(1, min(self::MAX_UNCOMPRESSED_BYTES, (int) apply_filters(
            'pn_mailguard_max_uncompressed_bytes', self::MAX_UNCOMPRESSED_BYTES
        )));

        if (str_starts_with($input, "\x1f\x8b")) {
            $document = function_exists('gzdecode') ? @gzdecode($input, $max + 1) : false;
        } elseif (str_starts_with($input, "PK\x03\x04")) {
            $document = class_exists('ZipArchive') ? self::read_zip($input, $max) : self::read_simple_zip($input, $max);
        } else {
            $document = $input;
        }

        if ($document === false || strlen($document) > $max) {
            return false;
        }

        if (str_starts_with($document, "\xef\xbb\xbf")) {
            $document = substr($document, 3);
        }
        $start = ltrim($document, " \t\r\n");
        return str_starts_with($start, '<') || str_starts_with($start, '{') ? $document : false;
    }

    public static function parse(string $input): array {
        $document = self::unpack($input);
        if ($document === false) {
            return [
                'success' => false,
                'error'   => __('Invalid report or size limit exceeded. Use XML, JSON, GZIP, or ZIP (8 MiB input, 15 MiB decompressed).', 'pointnet-mailguard'),
            ];
        }

        if (str_starts_with(ltrim($document, " \t\r\n"), '{')) {
            return PN_Mailguard_Tlsrpt_Parser::parse_document($document);
        }

        return PN_Mailguard_Dmarc_Parser::parse_document($document);
    }

    private static function read_zip(string $input, int $max): string|false {
        $tmp = tempnam(sys_get_temp_dir(), 'pn_mg_zip_');
        if ($tmp === false) {
            return false;
        }

        $zip = new ZipArchive();
        $opened = false;
        try {
            if (file_put_contents($tmp, $input) !== strlen($input)) {
                return false;
            }
            $opened = $zip->open($tmp, ZipArchive::RDONLY) === true;
            if (!$opened || $zip->numFiles > 256) {
                return false;
            }

            for ($i = 0; $i < $zip->numFiles; $i++) {
                $entry = $zip->statIndex($i);
                if ($entry === false || !preg_match('/\.(xml|json)$/iD', $entry['name'])) {
                    continue;
                }
                if ($entry['size'] < 1 || $entry['size'] > $max) {
                    return false;
                }
                $document = $zip->getFromIndex($i, $max + 1);
                if ($document === false || strlen($document) !== $entry['size'] || crc32($document) !== $entry['crc']) {
                    return false;
                }
                return $document;
            }
            return false;
        } finally {
            if ($opened) {
                $zip->close();
            }
            wp_delete_file($tmp);
        }
    }

    /** Basic ZIP support without ext-zip: the first member must have sizes in its local header. */
    private static function read_simple_zip(string $input, int $max): string|false {
        if (strlen($input) < 30) {
            return false;
        }

        $entry = unpack('@6/vflags/vmethod/@14/Vcrc/Vcompressed/Vsize/vname_len/vextra_len', $input);
        if ($entry === false || ($entry['flags'] & 0x2049) !== 0 || $entry['size'] < 1 || $entry['size'] > $max) {
            return false;
        }

        $start = 30 + $entry['name_len'] + $entry['extra_len'];
        $name = substr($input, 30, $entry['name_len']);
        if (!preg_match('/\.(xml|json)$/iD', $name) || $entry['compressed'] < 1 || $entry['compressed'] > strlen($input) - $start) {
            return false;
        }

        $payload = substr($input, $start, $entry['compressed']);
        $document = match ($entry['method']) {
            0       => $payload,
            8       => function_exists('gzinflate') ? @gzinflate($payload, $max + 1) : false,
            default => false,
        };

        return $document !== false && strlen($document) === $entry['size'] && crc32($document) === $entry['crc'] ? $document : false;
    }
}