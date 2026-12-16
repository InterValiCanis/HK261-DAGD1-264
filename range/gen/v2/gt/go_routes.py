"""Doc bang dinh tuyen tu MA NGUON Go cua Gitea (modules/web.Router tren chi): Group long nhau, Get, Any, Methods, Combo,
PathGroup/MatchPath, ham con addXxx(). Chi doc van ban, khong chay Go, khong mang. Dung boi sources_heldout.gitea (§2.1 S).

Quy uoc mau (dac ta, nhat ky 16/12):
  {ten}              tham so du lieu
  {ten:chu}          regex la MOT chu literal -> thay bang chinh chu do
  {ten:a|b}          liet ke -> {ten} + params.kind = enum (G3)
  {ten:regex}        -> {ten}
  /*  o cuoi route   -> /{tail}: phan duoi duong dan (bo dung GT ghi '**' trong mau endpoint)
  <ten:*>, <ten>     (MatchPath) nhu tren; <ten:*> truoc '/' la tham so {ten}
Trung mau: dang ky SAU thang (chi ghi de endpoint cung mau, cung method).
"""
import re

METHODS = ("Get", "Head", "Post", "Put", "Patch", "Delete", "Any", "Methods", "Combo", "Group", "PathGroup", "Mount",
           "MatchPath", "MatchPattern", "NotFound", "BeforeRouting", "AfterRouting", "Handle")
_CALL = re.compile(r"\b[mrg]\.(%s)\(" % "|".join(METHODS))


def strip_comments(t):
    """Thay chu thich bang dau cach (giu vi tri va so dong); bo qua chuoi \"..\" va `..`."""
    out, i, q = list(t), 0, None
    while i < len(t):
        c = t[i]
        if q:
            if c == "\\" and q == '"':
                i += 1
            elif c == q:
                q = None
        elif c in "\"`":
            q = c
        elif c == "'":                                   # rune: 'x' hoac '\n'
            i = t.index("'", i + (2 if t[i + 1] == "\\" else 1) + (1 if t[i + 1] == "\\" else 0))
        elif t.startswith("//", i):
            while i < len(t) and t[i] != "\n":
                out[i] = " "
                i += 1
            continue
        elif t.startswith("/*", i):
            j = t.index("*/", i) + 2
            for k in range(i, j):
                if t[k] != "\n":
                    out[k] = " "
            i = j
            continue
        i += 1
    return "".join(out)


def close(t, i):
    """t[i] la ngoac mo -> vi tri ngoac dong tuong ung."""
    depth, q = 0, None
    while i < len(t):
        c = t[i]
        if q:
            if c == "\\" and q == '"':
                i += 1
            elif c == q:
                q = None
        elif c in "\"`":
            q = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("ngoac khong dong")


def args(t, i):
    """t[i] = '(' -> ([(dau, cuoi)] cac doi so cap cao nhat, vi tri ')')."""
    end = close(t, i)
    out, s, j = [], i + 1, i + 1
    q = None
    while j < end:
        c = t[j]
        if q:
            if c == "\\" and q == '"':
                j += 1
            elif c == q:
                q = None
        elif c in "\"`":
            q = c
        elif c in "([{":
            j = close(t, j)
        elif c == ",":
            out.append((s, j))
            s = j + 1
        j += 1
    out.append((s, end))
    return [(a, b) for a, b in out if t[a:b].strip()], end


def literal(s):
    s = s.strip()
    return s[1:-1] if len(s) > 1 and s[0] == s[-1] and s[0] in "\"`" else None


def _param(body, params):
    name, _, rx = body.partition(":")
    if re.fullmatch(r"\w+", rx):
        return rx
    if rx and re.fullmatch(r"\w+(\|\w+)+", rx):
        params.append({"name": name, "kind": "enum", "alts": rx.split("|")})
    else:
        params.append({"name": name, "kind": "data"})
    return "{" + name + "}"


def convert(p, match_path=False):
    """Mau chi / MatchPath -> (mau {x}, params). Dau '*' chi duoc o cuoi (chi)."""
    out, params, i = "", [], 0
    while i < len(p):
        if p[i] == "{":
            j = close(p, i)
            out += _param(p[i + 1:j], params)
            i = j + 1
        elif p[i] == "<" and match_path:
            j = p.index(">", i)
            body = p[i + 1:j]
            i = j + 1
            if body.endswith(":*"):
                body = body[:-2] or "tail"
                body = "tail" if body == "*" else body
            out += _param(body, params)
        elif p[i] == "*":
            if i != len(p) - 1:
                raise ValueError("'*' giua mau: " + p)
            params.append({"name": "tail", "kind": "data"})
            out += "{tail}"
            i += 1
        else:
            out += p[i]
            i += 1
    return out, params


class Walker:
    def __init__(self, files, auth_names, external=None):
        """files: {rel: text}; auth_names: middleware xac thuc; external: {ten ham goi: (rel, ten ham Go)}."""
        self.files = {k: strip_comments(v) for k, v in files.items()}
        self.auth, self.external = tuple(auth_names), external or {}
        self.out, self.skipped, self.dups = {}, [], []

    def _auth(self, t, spans):
        found = []
        for a, b in spans:
            s = " ".join(t[a:b].split())
            mo = re.match(r"([\w.]+)", s)
            if mo and mo.group(1) in self.auth and not s.startswith("func"):
                found.append(mo.group(1))
        return found

    def _emit(self, rel, t, pos, pattern, auth, match_path=False):
        full = pattern if pattern.startswith("/") else "/" + pattern
        full = full if full == "/" else (full[:-1] if full.endswith("/") else full)
        pat, params = convert(full, match_path)
        item = {"pattern": pat, "source": "S", "ref": f"{rel}:{t.count(chr(10), 0, pos) + 1}",
                "params": params, "auth": sorted(set(auth))}
        if pat in self.out:
            self.dups.append((pat, self.out.pop(pat)["ref"], item["ref"]))
        self.out[pat] = item

    def func(self, rel, name, prefix="", auth=()):
        """Di vao than ham Go cap cao nhat `name`."""
        t = self.files[rel]
        mo = re.search(r"(?m)^func %s\(" % re.escape(name), t)
        i = t.index("{", close(t, mo.end() - 1))
        self.walk(rel, i + 1, close(t, i), prefix, list(auth), {})

    def walk(self, rel, i, end, prefix, auth, env, in_path_group=False):
        t, env = self.files[rel], dict(env)
        rx_def = re.compile(r"\b(\w+) := func\(")
        rx_call = re.compile(r"(?<![\w.])((?:\w+\.)?\w+)\(")
        while i < end:
            cands = [x for x in (_CALL.search(t, i, end), rx_def.search(t, i, end)) if x]
            c2 = rx_call.search(t, i, end)
            while c2 and not (c2.group(1) in env or c2.group(1) in self.external):
                c2 = rx_call.search(t, c2.end(), end)
            if c2:
                cands.append(c2)
            if not cands:
                return
            mo = min(cands, key=lambda x: x.start())
            par = mo.end() - 1
            if mo.re is rx_def:
                b = t.index("{", close(t, par))
                env[mo.group(1)] = (b + 1, close(t, b))
                i = close(t, b) + 1
                continue
            sp, stop = args(t, par)
            if mo.re is rx_call:
                if mo.group(1) in env:
                    self.walk(rel, *env[mo.group(1)], prefix, auth, env)
                else:
                    r2, fn = self.external[mo.group(1)]
                    self.func(r2, fn, prefix, auth + self._auth(t, sp[1:]))
                i = stop + 1
                continue
            kind = mo.group(1)
            i = stop + 1
            if kind in ("Group", "PathGroup"):
                p = literal(t[sp[0][0]:sp[0][1]])
                if p is None:
                    self.skipped.append(f"{rel}:{t.count(chr(10), 0, mo.start()) + 1}")
                    continue
                a2 = auth + self._auth(t, sp[2:])
                body = t[sp[1][0]:sp[1][1]].strip()
                if kind == "PathGroup":
                    assert p.endswith("/*"), p
                    p = p[:-2]
                if body.startswith("func"):
                    b = t.index("{", close(t, t.index("(", sp[1][0])))
                    self.walk(rel, b + 1, close(t, b), prefix + p, a2, env)
                else:
                    self.walk(rel, *env[body], prefix + p, a2, env)
            elif kind in ("Get", "Any", "Methods", "MatchPath"):
                k = 1 if kind in ("Methods", "MatchPath") else 0
                if k and "GET" not in re.split(r"[,\s]+", literal(t[sp[0][0]:sp[0][1]]) or ""):
                    continue
                p = literal(t[sp[k][0]:sp[k][1]])
                if p is None:
                    self.skipped.append(f"{rel}:{t.count(chr(10), 0, mo.start()) + 1}")
                    continue
                self._emit(rel, t, mo.start(), prefix + p, auth + self._auth(t, sp[k + 1:-1]), kind == "MatchPath")
            elif kind == "MatchPattern":
                if "GET" in re.split(r"[,\s]+", literal(t[sp[0][0]:sp[0][1]]) or ""):
                    self.skipped.append(f"{rel}:{t.count(chr(10), 0, mo.start()) + 1}")
            elif kind == "Combo":
                p = literal(t[sp[0][0]:sp[0][1]])
                while True:                                  # .Get(...).Post(...)
                    nx = re.compile(r"\s*\.\s*(\w+)\(").match(t, i)
                    if not nx:
                        break
                    s2, e2 = args(t, nx.end() - 1)
                    if nx.group(1) == "Get":
                        self._emit(rel, t, nx.start(1), prefix + p, auth + self._auth(t, sp[1:] + s2[:-1]))
                    i = e2 + 1
