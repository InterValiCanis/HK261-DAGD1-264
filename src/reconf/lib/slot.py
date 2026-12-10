"""Khe (slot) cach ly cho chay song song nhieu bien the tren cung Docker.

Moi ten/IP/subnet cua lab deu SUY RA tu khe, khong viet cung o noi khac:
  khe 0 (mac dinh)  : ten v2_*, mang range_net 10.10.0.0/16 + range_backend 10.11.0.0/24, cam bien range_ids/range_zeek
                      -> trung khit voi moi run da do truoc day (canary, GT da niem phong).
  khe k >= 1        : ten v2s<k>_*, mang range_net_s<k> 10.<10+10k>.0.0/16 + range_backend_s<k> 10.<11+10k>.0.0/24,
                      cam bien range_ids_s<k>/range_zeek_s<k>, thu muc build/<v>@s<k>, exports/p4/slots/s<k>/<v>.
Manifest LOGIC (hash, seed, GT bat bien) van sinh o khong gian dia chi khe 0; khe k la phep DOI TEN + TINH TIEN IP
tat dinh tren manifest (translate_manifest), dao nguoc duoc (unmap_ip) de so sanh fact giua cac khe.
"""
import copy, ipaddress, json, re

BASE_FRONT = ipaddress.ip_network("10.10.0.0/16")
BASE_BACK = ipaddress.ip_network("10.11.0.0/24")
STEP = 10                     # khe k: octet thu hai + 10k
MAX_SLOT = 9

# vai tro co dinh tren mang frontend (ngoai target_cidr /24): host part giu nguyen moi khe
ROLE_HOST = {"attacker": "0.0.250.5", "oracle": "0.0.250.6", "prober": "0.0.250.7", "health": "0.0.250.8",
             "sink": "0.0.250.9"}

_IP_RX = re.compile(r"(?<![\d.])10\.(10|11)\.(\d{1,3})\.(\d{1,3})(/\d{1,2})?(?![\d.])")


class Slot:
    def __init__(self, k=0):
        k = int(k)
        if not 0 <= k <= MAX_SLOT:
            raise ValueError(f"khe ngoai [0,{MAX_SLOT}]: {k}")
        self.k = k
        self.front_octet, self.back_octet = 10 + STEP * k, 11 + STEP * k
        sfx = f"_s{k}" if k else ""
        self.prefix = f"v2s{k}_" if k else "v2_"
        self.net = "range_net" + sfx
        self.backend = "range_backend" + sfx
        self.ids = "range_ids" + sfx
        self.zeek = "range_zeek" + sfx
        self.front_subnet = f"10.{self.front_octet}.0.0/16"
        self.backend_subnet = f"10.{self.back_octet}.0.0/24"

    def __repr__(self):
        return f"Slot({self.k})"

    # ---- ten
    def c(self, base):
        """Ten container: base khong co tien to ('attacker', 'dns', 'waf_shop')."""
        return self.prefix + base

    def rename(self, name):
        """Doi ten khe 0 -> khe nay (v2_x -> v2s<k>_x; range_net -> range_net_s<k>; ...)."""
        if not isinstance(name, str) or not self.k:
            return name
        if name.startswith("v2_"):
            return self.prefix + name[3:]
        if name in ("range_net", "range_backend", "range_ids", "range_zeek"):
            return f"{name}_s{self.k}"
        return name

    # ---- dia chi
    def ip(self, logical):
        """IP/CIDR khe 0 -> khe nay (tinh tien octet thu hai; host part giu nguyen)."""
        return _IP_RX.sub(lambda mo: self._sub(mo, self.k), logical) if self.k else logical

    def unmap_ip(self, s):
        """IP/CIDR khe nay -> khe 0 (de so sanh fact giua cac khe)."""
        if not self.k:
            return s
        rx = re.compile(r"(?<![\d.])10\.(%d|%d)\.(\d{1,3})\.(\d{1,3})(/\d{1,2})?(?![\d.])" %
                        (self.front_octet, self.back_octet))
        return rx.sub(lambda mo: "10.%d.%s.%s%s" % (int(mo.group(1)) - STEP * self.k, mo.group(2), mo.group(3),
                                                    mo.group(4) or ""), s)

    @staticmethod
    def _sub(mo, k):
        return "10.%d.%s.%s%s" % (int(mo.group(1)) + STEP * k, mo.group(2), mo.group(3), mo.group(4) or "")

    def role_ip(self, role):
        host = ipaddress.ip_address(ROLE_HOST[role])
        return str(ipaddress.ip_address(int(ipaddress.ip_network(self.front_subnet).network_address) + int(host)))

    def roles(self):
        return {self.role_ip(r): r for r in ROLE_HOST}

    # ---- duong dan
    def build_dir(self, base_dir, variant):
        return f"{base_dir}/{variant}" if not self.k else f"{base_dir}/{variant}@s{self.k}"

    def export_dir(self, exp_root, variant):
        return f"{exp_root}/{variant}" if not self.k else f"{exp_root}/slots/s{self.k}/{variant}"

    def info(self):
        return {"k": self.k, "prefix": self.prefix, "net": self.net, "backend": self.backend, "ids": self.ids,
                "zeek": self.zeek, "front_subnet": self.front_subnet, "backend_subnet": self.backend_subnet,
                "roles": {r: self.role_ip(r) for r in ROLE_HOST}}


_NAME_RX = re.compile(r'"(v2_[A-Za-z0-9_.-]*|range_net|range_backend|range_ids|range_zeek)"')


def translate_manifest(m, slot):
    """Manifest logic (khe 0) -> manifest khe k: doi moi chuoi JSON la ten container/mang khe 0 va moi IP/CIDR
    10.10.x.x / 10.11.x.x. Chi doi chuoi NGUYEN la ten (khop ca chuoi) -> khong cham ten mien/duong dan.
    Them khoa 'slot' (info khe). Khe 0: tra ban sao + slot info, noi dung con lai giu nguyen."""
    if not slot.k:
        out = copy.deepcopy(m)
    else:
        txt = json.dumps(m, sort_keys=True, ensure_ascii=False)
        txt = _NAME_RX.sub(lambda mo: json.dumps(slot.rename(mo.group(1))), txt)
        txt = slot.ip(txt)
        out = json.loads(txt)
    out["slot"] = slot.info()
    return out


def slot_of(m):
    """Slot cua manifest (khong co khoa 'slot' -> khe 0)."""
    return Slot((m.get("slot") or {}).get("k", 0))
