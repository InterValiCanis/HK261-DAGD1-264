"""Nguon liet ke CO DAC QUYEN cho app PHP: cay file trong docroot cua container dung digest -> phan nhom file .php
THEO MA NGUON (khong theo phan hoi HTTP, khong theo phat hien cua thu vien attacker).

Nhom:
  (a) entry  : file thiet ke de goi truc tiep (khong guard chan truy cap truc tiep) -> UNG VIEN GT (van qua oracle + Q1);
  (b) include: file thoat som khi goi truc tiep (guard) HOAC nam trong thu muc thu vien/vendor khai bao -> trung tinh;
  (c) khong xac dinh.
File tinh (STATIC_EXT) KHONG vao GT (giu tang trung tinh) - module nay chi xet .php.

Ma duoc xet: bo chu thich/docblock va the <?php; "dau file" = sau declare(), namespace X;, use ...;, #[...].
"Muc cao nhat" = ngoai than function/class/interface/trait/enum (than `namespace X {}` va khoi dieu khien if/else/...
o muc cao nhat VAN tinh la muc cao nhat).
Quy tac (theo thu tu):
  R0 vendor -> (b): duong dan duoi thu muc thu vien BEN THU BA (LIBDIRS: vendor/, node_modules/);
  R0' cau hinh -> (b): ten tep cau hinh cua app (CONFIG_FILES[app]) - do bootstrap nap, khong phai diem vao;
  R1 guard -> (b): mot trong 3 cau lenh dau file la `if (<dieu kien guard>) { ... exit|die ... }` / `if (...) exit|die`
       voi dieu kien guard = !defined('C') | !function_exists('f') | !class_exists('C') | PHP_SAPI/php_sapi_name() !== 'cli',
       than KHONG define()/require (vd `if (!defined('ABSPATH')) { define(...) }` KHONG la guard);
       hoac `defined('C') or|and|&&|'||' exit|die`;
  R2 bootstrap -> (a): o muc cao nhat file require/include tep khoi tao cua app (BOOTSTRAP[app], so khop TEN TEP day du)
       HOAC define() hang truy cap cua app (ACCESS_CONST[app]: chinh file dung moi truong ma file khac dung lam guard);
  R2' bac cau -> (a): o muc cao nhat require/include (theo __DIR__/dirname(__FILE__)) mot file cung docroot da la (a);
  R3 thu vien app -> (b): duong dan duoi thu muc thu vien cua app (LIBDIRS_APP[app]);
  R4 request -> (a): o muc cao nhat doc bien yeu cau ($_GET/$_POST/$_REQUEST/$_COOKIE/$_FILES), NGOAI thu muc mo rong
       (EXT_DIRS[app]: plugin/theme duoc app nap - vao truc tiep chi qua R2);
  con lai -> (c), ly do phu: rong (khong co ma, vd "Silence is golden"), template_html (xuat HTML o muc cao nhat, vd mau
       theme), chi_khai_bao (chi class/function/hang), khac.
"""
import io
import posixpath
import re
import tarfile

from v2.gt.routes import is_static

BOOTSTRAP = {               # mau ten tep khoi tao (dung trong chuoi duong dan cua require/include)
    "wordpress": (r"['\"/]wp-load\.php['\"]", r"['\"/]wp-blog-header\.php['\"]", r"['\"]/admin\.php['\"]"),
    "phpmyadmin": (r"\bAUTOLOAD_FILE\b", r"['\"/]libraries/common\.inc\.php['\"]"),
    "adminer": (r"['\"/]adminer\.php['\"]",),
}
ACCESS_CONST = {"wordpress": ("ABSPATH",), "phpmyadmin": ("PHPMYADMIN",), "adminer": ()}
LIBDIRS = ("vendor/", "node_modules/")
LIBDIRS_APP = {"wordpress": ("wp-includes/", "wp-admin/includes/"), "phpmyadmin": ("libraries/",),
               "adminer": ("plugins/",)}
CONFIG_FILES = {"wordpress": r"(^|/)wp-config[\w.-]*\.php$", "phpmyadmin": r"(^|/)config[\w.-]*\.inc\.php$",
                "adminer": r"$^"}
EXT_DIRS = {"wordpress": ("wp-content/",), "phpmyadmin": (), "adminer": ()}
# docroot phuc vu (trong container dang chay) + nguon trong IMAGE (entrypoint WordPress chep sang docroot khi chay)
DOCROOT = {"wordpress": ("/var/www/html", "/usr/src/wordpress"), "phpmyadmin": ("/var/www/html", "/var/www/html"),
           "adminer": ("/var/www/html", "/var/www/html")}
PHP_APPS = tuple(DOCROOT)

_COMMENT_BLOCK = re.compile(r"/\*.*?\*/", re.S)
_COMMENT_LINE = re.compile(r"(?m)(^|[;{}\s])(//|#(?!\[)).*$")
_PREAMBLE = re.compile(r"^(?:declare\s*\([^)]*\)\s*;|namespace\s+[\w\\]+\s*;|use\s+[^;]+;|#\[[^\]]*\]\s*)", re.I)
_EXIT = re.compile(r"\b(?:exit|die)\b", re.I)
_GUARD_COND = re.compile(r"^if\s*\(\s*(?:!\s*(?:defined|function_exists|class_exists)\s*\(|"
                         r"(?:PHP_SAPI|php_sapi_name\s*\(\s*\))\s*!==?\s*['\"]cli['\"])", re.I)
_GUARD_OR = re.compile(r"^defined\s*\(\s*['\"]\w+['\"]\s*\)\s*(?:or|and|\|\||&&)\s*(?:exit|die)\b", re.I)
_DECL_BODY = re.compile(r"(?:\bfunction\b\s*&?\s*\w*\s*\([^{;]*\)\s*(?::\s*[\w\\?|]+\s*)?(?:use\s*\([^)]*\)\s*)?|"
                        r"\b(?:class|interface|trait|enum)\b\s+\w+[^{;]*)$", re.I)
_DECL = re.compile(r"\b(?:function\s+&?\w+\s*\(|class\s+\w+|interface\s+\w+|trait\s+\w+|enum\s+\w+)", re.I)
_SUPERGLOBAL = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b")
_REQ = re.compile(r"\b(?:require|include)(?:_once)?\b([^;]*);", re.I)
_REL_INC = re.compile(r"(?:__DIR__|dirname\s*\(\s*__FILE__\s*\))\s*\.\s*['\"]([^'\"]+\.php)['\"]")


def strip_php(code):
    """Bo chu thich + the mo dau; gom khoang trang. Giu chuoi (du cho quy tac nhan dien)."""
    code = _COMMENT_BLOCK.sub(" ", code)
    code = _COMMENT_LINE.sub(lambda m: m.group(1), code)
    code = re.sub(r"^\s*<\?php", "", code, count=1)
    return re.sub(r"\s+", " ", code).strip()


def head(code):
    s = code
    while True:
        m = _PREAMBLE.match(s)
        if not m:
            return s
        s = s[m.end():].lstrip()


def _statements(s, n=3):
    """n cau lenh muc cao nhat dau tien (tach theo ';' / khoi {} can bang)."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(s):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and not s[i + 1:].lstrip().startswith(("else", "elseif")):
                out.append(s[start:i + 1].strip())
                start = i + 1
        elif ch == ";" and depth == 0:
            out.append(s[start:i + 1].strip())
            start = i + 1
        if len(out) >= n:
            break
    return [x for x in out if x]


def toplevel(s):
    """Ma o MUC CAO NHAT: bo than function/class/interface/trait/enum; giu namespace {} va khoi dieu khien."""
    out, stack, i = [], [], 0
    while i < len(s):
        ch = s[i]
        if ch in "'\"":                               # chuoi: khong dem ngoac trong chuoi
            j = i + 1
            while j < len(s) and s[j] != ch:
                j += 2 if s[j] == "\\" else 1
            if all(stack):
                out.append(s[i:j + 1])
            i = j + 1
            continue
        if ch == "{":
            keep = not _DECL_BODY.search(s[max(0, i - 300):i].rstrip())
            if all(stack):
                out.append("{" if keep else "{}")
            stack.append(keep)
            i += 1
            continue
        if ch == "}":
            if stack and all(stack):
                out.append("}")
            if stack:
                stack.pop()
            i += 1
            continue
        if all(stack):
            out.append(ch)
        i += 1
    return "".join(out)


def is_guard(st):
    if _GUARD_OR.match(st):
        return True
    return bool(_GUARD_COND.match(st) and _EXIT.search(st) and not re.search(r"\b(?:define|require|include)\b", st))


def _under(rel, dirs):
    return next((d for d in dirs if rel.startswith(d) or f"/{d}" in rel), None)


def classify_php(app, rel, code, entries=()):
    """-> (nhom 'a'|'b'|'c', ly do). rel: duong dan tuong doi docroot (POSIX); entries: tap rel da la (a) (cho R2')."""
    d = _under(rel, LIBDIRS)
    if d:
        return "b", f"vendor:{d}"
    if re.search(CONFIG_FILES.get(app, r"$^"), rel):
        return "b", "config"
    s = head(strip_php(code))
    for st in _statements(s):
        if is_guard(st):
            return "b", "guard"
    top = toplevel(s)
    reqs = _REQ.findall(top)
    for pat in BOOTSTRAP.get(app, ()):
        if any(re.search(pat, r) for r in reqs):
            return "a", "bootstrap"
    for c in ACCESS_CONST.get(app, ()):
        if re.search(r"\bdefine\s*\(\s*['\"]" + re.escape(c) + r"['\"]", top):
            return "a", f"define:{c}"
    here = posixpath.dirname(rel)
    for r in reqs:
        for m in _REL_INC.findall(r):
            tgt = posixpath.normpath(posixpath.join(here, m.lstrip("/")))
            if tgt in entries:
                return "a", f"bac_cau:{tgt}"
    d = _under(rel, LIBDIRS_APP.get(app, ()))
    if d:
        return "b", f"libdir:{d}"
    if _SUPERGLOBAL.search(top) and not _under(rel, EXT_DIRS.get(app, ())):
        return "a", "request_superglobal"
    if not top.strip(" ;?>"):
        return "c", "rong"
    if re.match(r"^(?:\?>)?\s*<", top):
        return "c", "template_html"
    if _DECL.search(s) and not re.search(r"\b(?:echo|print|header|require|include|exit|die)\b|\?>", top):
        return "c", "chi_khai_bao"
    return "c", "khac"


def classify_tree(app, files):
    """files: {rel: code} -> {rel: (nhom, ly do)}; R2' lap toi diem bat dong (bac cau qua file (a))."""
    out, entries = {}, set()
    while True:
        out = {rel: classify_php(app, rel, code, entries) for rel, code in files.items()}
        new = {rel for rel, (g, _) in out.items() if g == "a"}
        if new == entries:
            return out
        entries = new


def enumerate_tar(app, data, root):
    """Tar (docker cp <ctr>:<root> -) -> ([(url_path, nhom, ly do)] moi .php, so file tinh (khong vao GT))."""
    files, static = {}, 0
    base = root.rstrip("/").rsplit("/", 1)[-1] + "/"
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            rel = m.name[len(base):] if m.name.startswith(base) else m.name
            if rel.lower().endswith(".php"):
                files[rel] = tf.extractfile(m).read().decode("utf-8", "replace")
            elif is_static("/" + rel):
                static += 1
    cls = classify_tree(app, files)
    return sorted(("/" + rel, g, why) for rel, (g, why) in cls.items()), static
