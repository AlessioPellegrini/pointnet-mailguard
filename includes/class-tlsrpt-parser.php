<?php
if (!defined('ABSPATH')) exit;

/**
 * PN_Mailguard_Tlsrpt_Parser
 *
 * Decompresses and parses RFC 8460 SMTP TLS Reporting (TLSRPT) JSON Reports.
 * Supports raw JSON, GZIP (.json.gz, .gz), and ZIP (.zip) inputs.
 *
 * Usage:
 *   $result = PN_Mailguard_Tlsrpt_Parser::parse($reportBytes);
 */
class PN_Mailguard_Tlsrpt_Parser {

    /** Parse report bytes; the input is never treated as a path. */
    public static function parse(string $input): array {
        $document = PN_Mailguard_Report_Input::unpack($input);
        return $document === false
            ? self::error_response('Invalid TLSRPT report or size limit exceeded.')
            : self::parse_document($document);
    }

    /** Parse a document already unpacked by the shared import reader. */
    public static function parse_document(string $document): array {
        $result = self::parse_json($document);
        $result['type'] = 'tlsrpt';
        return $result;
    }

    /**
     * Safely parse RFC 8460 TLSRPT JSON string into structured data array.
     *
     * @param string $json_string
     * @return array
     */
    private static function parse_json(string $json_string): array {
        $decoded = json_decode($json_string, true, 32);
        if (!is_array($decoded)) {
            return self::error_response('Invalid TLSRPT report format: Payload is not valid JSON.');
        }

        if (empty($decoded['organization-name']) && empty($decoded['report-id']) && empty($decoded['policies'])) {
            return self::error_response('Invalid TLSRPT report schema: Missing organization-name or policies root attributes.');
        }

        foreach (['organization-name', 'contact-info', 'report-id'] as $field) {
            if (isset($decoded[$field]) && !is_string($decoded[$field])) {
                return self::error_response('Invalid TLSRPT report schema: Invalid metadata field.');
            }
        }

        // --- 1. Report Metadata ---
        $org_name     = strval($decoded['organization-name'] ?? 'Unknown');
        $contact_info = strval($decoded['contact-info'] ?? '');
        $report_id    = strval($decoded['report-id'] ?? '');

        $date_range   = $decoded['date-range'] ?? [];
        $start_time   = self::string_value($date_range['start-datetime'] ?? null);
        $end_time     = self::string_value($date_range['end-datetime'] ?? null);

        $metadata = [
            'org_name'     => $org_name,
            'contact_info' => $contact_info,
            'report_id'    => $report_id,
            'date_begin'   => $start_time,
            'date_end'     => $end_time,
        ];

        // --- 2. Policies & Summaries ---
        $policies_raw     = $decoded['policies'] ?? [];
        $policies_parsed  = [];
        $records          = [];
        $total_successful = 0;
        $total_failed     = 0;
        $primary_domain   = '';

        if (is_array($policies_raw)) {
            foreach ($policies_raw as $p_item) {
                $policy        = $p_item['policy'] ?? [];
                $policy_type   = self::string_value($policy['policy-type'] ?? null, 'sts');
                $policy_domain = self::string_value($policy['policy-domain'] ?? null);
                if (empty($primary_domain) && !empty($policy_domain)) {
                    $primary_domain = $policy_domain;
                }

                $policy_strings = $policy['policy-string'] ?? [];
                if (is_array($policy_strings)) {
                    $policy_strings = array_values(array_filter($policy_strings, 'is_string'));
                } else {
                    $policy_strings = [];
                }

                $mx_hosts = $policy['mx-host'] ?? [];
                if (is_array($mx_hosts)) {
                    $mx_hosts = array_values(array_filter($mx_hosts, 'is_string'));
                } else {
                    $mx_hosts = [];
                }

                $summary    = $p_item['summary'] ?? [];
                $successful = intval($summary['total-successful-session-count'] ?? 0);
                $failed     = intval($summary['total-failure-session-count'] ?? 0);

                $total_successful += $successful;
                $total_failed     += $failed;

                // Extract Failure Details
                $failures_raw = $p_item['failure-details'] ?? [];
                $failures     = [];
                if (is_array($failures_raw)) {
                    foreach ($failures_raw as $f) {
                        $failures[] = [
                            'result_type'          => self::string_value($f['result-type'] ?? null, 'unknown'),
                            'sending_mta_ip'       => self::string_value($f['sending-mta-ip'] ?? null),
                            'receiving_ip'         => self::string_value($f['receiving-ip'] ?? null),
                            'receiving_mx_hostname'=> self::string_value($f['receiving-mx-hostname'] ?? null),
                            'failed_session_count' => intval($f['failed-session-count'] ?? 1),
                            'additional_info'      => self::string_value($f['additional-information'] ?? null),
                        ];
                    }
                }

                $policy_entry = [
                    'policy_type'    => $policy_type,
                    'policy_domain'  => $policy_domain,
                    'policy_string'  => $policy_strings,
                    'mx_hosts'       => $mx_hosts,
                    'successful'     => $successful,
                    'failed'         => $failed,
                    'failures'       => $failures,
                ];

                $policies_parsed[] = $policy_entry;

                $records[] = [
                    'policy_type'    => $policy_type,
                    'policy_domain'  => $policy_domain,
                    'successful'     => $successful,
                    'failed'         => $failed,
                    'failures_count' => count($failures),
                    'failures'       => $failures,
                ];
            }
        }

        $total_sessions = $total_successful + $total_failed;
        $success_rate   = $total_sessions > 0 ? round(($total_successful / $total_sessions) * 100, 1) : 100.0;

        return [
            'success'   => true,
            'metadata'  => $metadata,
            'domain'    => $primary_domain,
            'summary'   => [
                'total_sessions'       => $total_sessions,
                'successful_sessions' => $total_successful,
                'failed_sessions'     => $total_failed,
                'success_rate_percent'=> $success_rate,
                'policies_count'       => count($policies_parsed),
            ],
            'policies'  => $policies_parsed,
            'records'   => $records,
            'error'     => '',
        ];
    }

    /**
     * Standard error response helper.
     *
     * @param string $message
     * @return array
     */
    private static function error_response(string $message): array {
        return [
            'success'  => false,
            'metadata' => [],
            'domain'   => '',
            'summary'  => [
                'total_sessions'       => 0,
                'successful_sessions' => 0,
                'failed_sessions'     => 0,
                'success_rate_percent'=> 0.0,
                'policies_count'       => 0,
            ],
            'policies' => [],
            'records'  => [],
            'error'    => $message,
        ];
    }

    private static function string_value(mixed $value, string $default = ''): string {
        return is_string($value) ? $value : $default;
    }
}
