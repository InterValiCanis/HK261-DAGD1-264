<?php
// GT v3 (notes/gt_v3_spec.md §2.1 R): CHAY TRONG container WordPress khi dung GT (php wp_routes.php), KHONG gui request.
// In JSON: rewrite_rules (option), route REST (rest_get_server()->get_routes(): methods + co permission_callback),
// permalink_structure, va du lieu moi toi thieu (khoa chinh nho nhat) cho G1/G2 (chi ghi, quyet dinh o Python).
$_SERVER['HTTP_HOST'] = getenv('GT_HOST') ?: 'localhost';
$_SERVER['REQUEST_URI'] = '/';
define('WP_USE_THEMES', false);
require getenv('GT_DOCROOT') ? rtrim(getenv('GT_DOCROOT'), '/') . '/wp-load.php' : '/var/www/html/wp-load.php';
$server = rest_get_server();
$rest = array();
foreach ($server->get_routes() as $route => $handlers) {
    $m = array(); $perm = false;
    foreach ($handlers as $h) {
        foreach ((array) $h['methods'] as $k => $v) { if ($v) { $m[] = is_string($k) ? $k : $v; } }
        if (!empty($h['permission_callback'])) { $perm = true; }
    }
    $rest[] = array('route' => $route, 'methods' => array_values(array_unique($m)), 'permission_callback' => $perm);
}
global $wpdb;
$seed = array(
    'post' => $wpdb->get_row("SELECT ID, post_name, post_type, post_date FROM {$wpdb->posts} WHERE post_status='publish' AND post_type='post' ORDER BY ID LIMIT 1", ARRAY_A),
    'page' => $wpdb->get_row("SELECT ID, post_name FROM {$wpdb->posts} WHERE post_status='publish' AND post_type='page' ORDER BY ID LIMIT 1", ARRAY_A),
    'category' => $wpdb->get_row("SELECT t.term_id, t.slug FROM {$wpdb->terms} t JOIN {$wpdb->term_taxonomy} x ON x.term_id=t.term_id WHERE x.taxonomy='category' ORDER BY t.term_id LIMIT 1", ARRAY_A),
    'post_tag' => $wpdb->get_row("SELECT t.term_id, t.slug FROM {$wpdb->terms} t JOIN {$wpdb->term_taxonomy} x ON x.term_id=t.term_id WHERE x.taxonomy='post_tag' ORDER BY t.term_id LIMIT 1", ARRAY_A),
    'user' => $wpdb->get_row("SELECT ID, user_nicename FROM {$wpdb->users} ORDER BY ID LIMIT 1", ARRAY_A),
    'post_count' => (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_status='publish' AND post_type='post'"),
);
echo json_encode(array(
    'wp_version' => get_bloginfo('version'),
    'permalink_structure' => get_option('permalink_structure'),
    'posts_per_page' => (int) get_option('posts_per_page'),
    'rewrite_rules' => get_option('rewrite_rules'),
    'rest_prefix' => rest_get_url_prefix(),
    'rest' => $rest,
    'seed' => $seed,
), JSON_UNESCAPED_SLASHES);
