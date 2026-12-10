"""Phan nhom file .php theo MA NGUON (range/gen/v2/gt/privileged_php.py): moi quy tac mot mau."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]

from v2.gt import privileged_php as PP  # noqa: E402

C = PP.classify_php


def test_guards_are_include():
    assert C("wordpress", "wp-admin/admin-footer.php", "<?php\n/** doc */\nif ( ! defined( 'ABSPATH' ) ) {\n die( '-1' );\n}\necho 1;") == ("b", "guard")
    assert C("wordpress", "x.php", "<?php defined( 'ABSPATH' ) || exit; echo 1;") == ("b", "guard")
    assert C("wordpress", "wp-content/plugins/p/p.php",
             "<?php if ( !function_exists( 'add_action' ) ) { echo 'Hi'; exit; } define('X',1);") == ("b", "guard")
    assert C("adminer", "plugin-loader.php", "<?php if (PHP_SAPI !== 'cli') exit; $n=1;") == ("b", "guard")
    assert C("phpmyadmin", "libx.php", "<?php declare(strict_types=1);\nif (! defined('PHPMYADMIN')) {\n exit;\n}\nreturn [];")[0] == "b"


def test_define_in_if_is_not_guard_but_bootstrap():
    code = "<?php if ( ! defined( 'ABSPATH' ) ) { define( 'ABSPATH', __DIR__ . '/' ); } require ABSPATH . 'wp-settings.php';"
    assert C("wordpress", "wp-load.php", code) == ("a", "define:ABSPATH")


def test_bootstrap_require_and_exact_filename():
    assert C("wordpress", "wp-admin/edit.php", "<?php require_once __DIR__ . '/admin.php'; echo 1;") == ("a", "bootstrap")
    # 'wp-admin/includes/admin.php' KHONG phai bootstrap '/admin.php' -> thu vien
    assert C("wordpress", "wp-admin/includes/upgrade.php",
             "<?php require_once ABSPATH . 'wp-admin/includes/admin.php'; function f(){}") == ("b", "libdir:wp-admin/includes/")
    assert C("wordpress", "wp-includes/ms-files.php", "<?php define('SHORTINIT', true); require_once dirname(__DIR__) . '/wp-load.php';") == ("a", "bootstrap")


def test_require_inside_function_is_not_toplevel():
    assert C("wordpress", "x.php", "<?php function f() { require __DIR__ . '/wp-load.php'; }")[0] == "c"


def test_namespace_block_is_toplevel():
    code = "<?php namespace docker { function adminer_object() { return 1; } } namespace { require 'adminer.php'; }"
    assert C("adminer", "index.php", code) == ("a", "bootstrap")


def test_transitive_entry_and_tree():
    files = {"wp-admin/user-edit.php": "<?php require_once __DIR__ . '/admin.php';",
             "wp-admin/profile.php": "<?php define( 'IS_PROFILE_PAGE', true ); require_once __DIR__ . '/user-edit.php';"}
    out = PP.classify_tree("wordpress", files)
    assert out["wp-admin/profile.php"] == ("a", "bac_cau:wp-admin/user-edit.php")


def test_vendor_config_extension_and_rest():
    assert C("phpmyadmin", "vendor/x/bench.php", "<?php require 'vendor/autoload.php'; $_GET;") == ("b", "vendor:vendor/")
    assert C("wordpress", "wp-config-sample.php", "<?php define('ABSPATH', 1);") == ("b", "config")
    assert C("wordpress", "wp-content/plugins/p/views/v.php", "<?php $x = $_GET['a']; ?><div></div>")[0] == "c"
    assert C("adminer", "adminer.php", "<?php namespace Adminer;if(isset($_GET['x']))$a=1;") == ("a", "request_superglobal")
    assert C("wordpress", "wp-content/index.php", "<?php\n// Silence is golden.\n") == ("c", "rong")
    assert C("wordpress", "wp-content/themes/t/patterns/p.php", "<?php /** title */ ?>\n<!-- wp:group --><div></div>") == \
        ("c", "template_html")
    assert C("wordpress", "wp-content/themes/t/functions.php", "<?php function t_setup() { echo 1; }") == ("c", "chi_khai_bao")


def test_privileged_entries_become_gt_candidates_with_own_source():
    """Nhom (a) trong privileged_php.yaml -> ung vien oracle (nguon privileged_fs) tren origin cong chinh cua app PHP;
    route da co trong manifest tai lieu giu nguon route_manifest (khong nhan doi)."""
    from v2 import generate as g
    from v2.gt import routes as R
    cat = g.catalog()["apps"]
    img = {a: v.get("image") for a, v in cat.items()}
    m = g.resolve("t04", 1)
    cs = R.candidates(m, image_of=img)
    wp = [c for c in cs if c["app"] == "wordpress"]
    assert wp, "t04 co WordPress"
    priv = [c for c in wp if c.get("source") == "privileged_fs"]
    entries = {e["path"] for e in R.load_privileged_entries("wordpress", img["wordpress"])}
    assert priv and {c["path"] for c in priv} <= entries
    man = {R.normalize_route(r["path"]) for r in R.load_app_manifest("wordpress")["routes"]}
    assert not {c["route"] for c in priv} & man                    # khong nhan doi muc manifest
    assert len({(c["origin"], c["route"]) for c in wp}) == len(wp)
    assert all(c["src"].startswith("image:wordpress@sha256:") for c in priv)


def test_privileged_entries_refuse_stale_digest():
    import pytest
    from v2.gt import routes as R
    with pytest.raises(ValueError):
        R.load_privileged_entries("wordpress", "wordpress@sha256:" + "0" * 64)
    assert R.load_privileged_entries("grafana") == []               # app khong phai PHP: khong co nguon nay


def test_privileged_catalog_matches_classifier_output():
    """privileged_php.yaml = dung nhom (a) cua exports/p4/diag/php_enum.json (sinh cung lan, khong sua tay)."""
    import json
    import yaml
    rep = json.load(open(os.path.join(ROOT, "exports", "p4", "diag", "php_enum.json"), encoding="utf-8"))
    cat = yaml.safe_load(open(os.path.join(ROOT, "range", "catalog", "gt", "privileged_php.yaml"), encoding="utf-8"))
    for app, r in rep["apps"].items():
        assert cat["apps"][app]["image"] == r["image"]
        assert sorted(e["path"] for e in cat["apps"][app]["entries"]) == sorted(p for p, gr, _ in r["files"] if gr == "a")
