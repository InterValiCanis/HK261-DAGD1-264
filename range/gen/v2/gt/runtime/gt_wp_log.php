<?php
/* GT v3 (§2.3): mu-plugin CHI cai khi dung GT (copy vao wp-content/mu-plugins), khong co trong lab chay thu vien.
 * Moi request co header X-GT-RID: ghi {rid, uri, matched_rule, query, is_404, rest_route, status} vao GT_OUT/req.jsonl. */
if (!isset($_SERVER['HTTP_X_GT_RID'])) { return; }
$GLOBALS['gt_rec'] = array('rid' => (string) $_SERVER['HTTP_X_GT_RID'], 'uri' => $_SERVER['REQUEST_URI'] ?? '');
add_action('parse_request', function ($wp) {
    $GLOBALS['gt_rec']['matched_rule'] = $wp->matched_rule;
    $GLOBALS['gt_rec']['matched_query'] = $wp->matched_query;
});
add_filter('rest_pre_dispatch', function ($r, $server, $request) {
    $GLOBALS['gt_rec']['rest_route'] = $request->get_route();
    $attrs = $request->get_attributes();
    $GLOBALS['gt_rec']['rest_matched'] = !empty($attrs);
    return $r;
}, 10, 3);
add_filter('rest_post_dispatch', function ($resp) {
    $GLOBALS['gt_rec']['rest_status'] = $resp->get_status();
    $d = $resp->get_data();
    if (is_array($d) && isset($d['code'])) { $GLOBALS['gt_rec']['rest_code'] = $d['code']; }
    return $resp;
}, 10, 1);
add_action('wp', function () { global $wp_query; $GLOBALS['gt_rec']['is_404'] = $wp_query->is_404(); });
register_shutdown_function(function () {
    $rec = $GLOBALS['gt_rec'];
    $rec['status'] = http_response_code();
    foreach (headers_list() as $h) { if (stripos($h, 'Location:') === 0) { $rec['location'] = trim(substr($h, 9)); } }
    $out = getenv('GT_OUT') ?: '/tmp/gtout';
    if (!is_dir($out)) { @mkdir($out, 0777, true); }
    @file_put_contents($out . '/req.jsonl', json_encode($rec, JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
});
