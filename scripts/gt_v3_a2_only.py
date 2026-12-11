"""QUYẾT ĐỊNH RESULT 21 mục 2: PHÂN LOẠI endpoint chỉ ở A′ và KHÔNG là ứng viên v3 (không đổi luật/GT).
ĐÃ xem recall v3 (21d) trước khi phân loại; đây chỉ là mô tả, không đề xuất đổi luật.

    python scripts/gt_v3_a2_only.py -> exports/gt_v3/a2_only_231.{md,json}

Nhóm (theo QUYẾT ĐỊNH): static_middleware (file/thư mục do middleware/máy chủ web phục vụ: express.static, serve-index,
Apache docroot), spa_client_route (route phía trình duyệt / '#'), in_code_missing_in_v3 (route có ở mã/tài liệu mà nguồn
v3 R/S/F không liệt kê), not_real (mục A′ không tồn tại thật), other. Luật phân loại viết tay theo app × mẫu route, mỗi
luật có lý do kiểm được; mục không khớp luật nào -> other.
"""
import json
import os
import re
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "range", "gen")]
from reconf.lib import storage as ST  # noqa: E402

OUT = os.path.join(ROOT, "exports", "gt_v3", "a2_only_231")
RULES = [   # (app, regex route A′, nhom, ly do)
    ("juice-shop", r"^/$", "static_middleware",
     "express.static(frontend/dist) o '/' (server.ts) - v3 R chi lay route/mount co duong dan cua router"),
    ("juice-shop", r"^/(ftp|encryptionkeys|support/logs)(/.*)?$", "static_middleware",
     "file trong thu muc do serve-index + express.static phuc vu (A' lay tu trang liet ke qua oracle); v3 R co mount, khong liet ke file"),
    ("juice-shop", r"^/(\.well-known/)?security\.txt$", "in_code_missing_in_v3",
     "app.get/app.use voi MANG duong dan ['/.well-known/security.txt','/security.txt'] (build/server.js:234-235) - "
     "bo doc runtime v3 coi mang la khong literal"),
    ("grafana", r"^/public/(api-merged|openapi3)\.json$", "static_middleware",
     "file tinh duoi /public (middleware static cua Grafana) - S chi co route dang ky"),
    ("grafana", r"^/(robots\.txt|healthz|livez|readyz|metrics|swagger|apis)$", "in_code_missing_in_v3",
     "KHONG co trong api.go (da grep); noi dang ky khac CHUA kiem - S v3 chi doc r.Get goc api.go + openapi3.json"),
    ("grafana", r"^/api/", "in_code_missing_in_v3",
     "route trong r.Group(\"/api\") cua api.go khong co trong openapi3.json cua image - S v3 khong doc route nhom"),
    ("prometheus", r"^/debug/pprof$", "in_code_missing_in_v3",
     "web.go dang ky /debug/* (wildcard) - sources.py bo mau co '*'"),
    ("prometheus", r"^/api/v1/label/__name__/values$", "other",
     "mau v3 /api/v1/label/{name}/values CO nhung trung tinh (tham so ngoai bang G1); A' la the hien cu the"),
    ("traefik", r"^/api/version$", "in_code_missing_in_v3",
     "dang ky o pkg/version/version.go:39 - sources.py chi doc pkg/api/handler.go"),
    ("ghost", r"^/sitemap-[a-z]+\.xml$", "in_code_missing_in_v3",
     "(CHUA kiem ma) sitemap do frontend Ghost phuc vu ngoai route literal cua runtime dump"),
    ("ghost", r"^/members/api/", "in_code_missing_in_v3",
     "(CHUA kiem ma) app con members - runtime dump khong co mount/route nay"),
    ("wordpress", r"^/(license\.txt|readme\.html|wp-content(/plugins|/themes)?|wp-includes)$", "static_middleware",
     "file/thu muc trong docroot Apache (/var/www/html) - v3 R WordPress chi REST + rewrite"),
    ("wordpress", r"^/(wp-[a-z\-]+\.php|xmlrpc\.php|wp-admin(/[a-z\-]+\.php)?)$", "in_code_missing_in_v3",
     "diem vao PHP la FILE trong docroot (Apache) - v3 R WordPress chi REST + rewrite, khong liet ke file PHP"),
    ("wordpress", r"^/(\?feed=rss2|\?rest_route=/.*)?$", "other",
     "dang truy van tuong duong (?feed / ?rest_route) hoac trang chu: v3 co rewrite/REST nhung dang khac, khong khop mau"),
]


def classify(app, route):
    for a, rx, g, why in RULES:
        if a == app and re.search(rx, route):
            return g, why
    return "other", "khong khop luat nao"


def main():
    c = json.load(open(os.path.join(ROOT, "exports", "gt_v3", "compare.json"), encoding="utf-8"))
    items = []
    for v, x in c.items():
        gta = {f["value"]: f for f in json.load(open(os.path.join(ROOT, "exports", "p4", v, "gt.json"),
                                                     encoding="utf-8"))["facts"]}
        for it in x["endpoint"]["only_A2"]:
            if not it["why"].startswith("khong la ung vien"):
                continue
            a = gta[it["value"]]["attributes"]
            g, why = classify(it["app"], a["route"])
            items.append({"variant": v, "app": it["app"], "value": it["value"], "route": a["route"],
                          "a2_src": a.get("src"), "a2_status": a.get("status"), "group": g, "why": why})
    by = defaultdict(Counter)
    for i in items:
        by[i["app"]][i["group"]] += 1
    res = {"n": len(items), "by_app_group": {k: dict(v) for k, v in by.items()},
           "by_group": dict(Counter(i["group"] for i in items)), "rules": [list(r) for r in RULES], "items": items}
    ST.write_json_atomic(OUT + ".json", res)
    groups = ["static_middleware", "spa_client_route", "in_code_missing_in_v3", "not_real", "other"]
    L = ["# 231 endpoint chỉ ở A′, không là ứng viên v3 — PHÂN LOẠI (chưa đổi luật/GT)", "",
         "**ĐÃ xem recall v3** (21d) trước khi phân loại. Bảng chỉ mô tả; mọi đề xuất đổi luật sau này phải ghi rõ và kèm "
         "phân tích độ nhạy (QUYẾT ĐỊNH RESULT 21 mục 2).", "",
         f"Tổng {res['n']} mục (8 biến thể, có lặp giữa biến thể). Luật phân loại viết tay theo app × mẫu route (bảng "
         "cuối). not_real = 0: mọi mục A′ ở đây đều có nhãn oracle `exists` (status A′ trong json); không có dữ liệu phản "
         "chứng. spa_client_route = 0: không mục nào là route chỉ có ở router phía trình duyệt (các route UI Grafana đã "
         "vào v3 qua api.go). Status A′ của 231 mục: 200 ×169, 403 ×33, 401 ×20, 3xx ×6, 405 ×2, 204 ×1 — mục 401/403 "
         "nếu là ứng viên v3 cũng chỉ vào tầng auth_only (trung tính), không vào mẫu số.", "",
         "| app | " + " | ".join(groups) + " | tổng |", "|---|" + "---|" * (len(groups) + 1)]
    for app in sorted(by):
        L.append(f"| {app} | " + " | ".join(str(by[app].get(g, 0)) for g in groups) + f" | {sum(by[app].values())} |")
    L.append("| **tổng** | " + " | ".join(str(res["by_group"].get(g, 0)) for g in groups) + f" | {res['n']} |")
    L += ["", "## Theo route (gộp biến thể)", "", "| app | route | nhóm | số biến thể | lý do |", "|---|---|---|---|---|"]
    rc = Counter((i["app"], i["route"], i["group"], i["why"]) for i in items)
    for (app, route, g, why), n in sorted(rc.items()):
        L.append(f"| {app} | `{route}` | {g} | {n} | {why} |")
    ST.write_text_atomic(OUT + ".md", "\n".join(L) + "\n")
    print(res["n"], res["by_group"])


if __name__ == "__main__":
    main()
