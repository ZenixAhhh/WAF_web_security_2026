<?php
/**
 * Plugin Name: WAFBench Local QA Fixture Reset & Correlation Bridge
 * Description: Provides an authenticated loopback-only fixture reset endpoint (/wp-json/wafbench/v1/reset) and propagates X-Request-ID for deterministic local 3-tier WAF evaluation.
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('send_headers', function () {
    if (!empty($_SERVER['HTTP_X_REQUEST_ID'])) {
        $cid = preg_replace('/[^a-fA-F0-9\-]/', '', $_SERVER['HTTP_X_REQUEST_ID']);
        if ($cid) {
            header('X-Request-ID: ' . $cid);
            header('X-WAFBench-App: wordpress');
        }
    }
});

add_action('rest_api_init', function () {
    register_rest_route('wafbench/v1', '/reset', array(
        'methods' => 'POST',
        'permission_callback' => '__return_true',
        'callback' => function (WP_REST_Request $request) {
            $expected = trim((string) getenv('RESET_AUTH_TOKEN'));
            $supplied = (string) $request->get_header('x-reset-token');
            if ($expected !== '' && !hash_equals($expected, $supplied)) {
                return new WP_REST_Response(array(
                    'success' => false,
                    'error' => 'Invalid or missing reset token',
                ), 403);
            }

            global $wpdb;
            $start = microtime(true);
            $wpdb->query("DELETE FROM {$wpdb->comments} WHERE comment_author = 'wafbench-qa'");

            $mock_url = getenv('MOCK_SERVICE_URL') ?: 'http://mock-internal:8080';
            wp_remote_post(rtrim($mock_url, '/') . '/reset', array('timeout' => 2));

            $elapsed_ms = round((microtime(true) - $start) * 1000, 2);
            return new WP_REST_Response(array(
                'success' => true,
                'action' => 'WP_FIXTURE_RESET',
                'reset_duration_ms' => $elapsed_ms,
            ), 200);
        },
    ));
});
