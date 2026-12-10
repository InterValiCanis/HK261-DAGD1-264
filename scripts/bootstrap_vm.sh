#!/usr/bin/env bash
# Chuan bi mot may Linux (Ubuntu 22.04/24.04) chay lab range-v2. Dung o loi DAU TIEN; hash/ID lech -> DUNG.
#
#   bash scripts/bootstrap_vm.sh --help
#
# Buoc: Docker (+compose) -> KIEM KHO IMAGE (= may tham chieu: containerd) -> venv -> pull image theo digest ->
#       image tu build: --load-images DIR (canon-manifest + sha256) nap MOI *.tar TRUOC; image da co dung ID ghim ->
#       bo qua build; chua co -> build; lech -> DUNG -> SecLists + nuclei-templates dung commit, sinh lai
#       wordlist/allowlist so voi git -> pytest -q -> canary_check -> exports/machine_profile.json.
# Moi lan tai (apt, docker pull, git clone, build) o muc HOST; lab khong ra Internet.
set -euo pipefail

usage() {
  cat <<'EOF'
Dung: bash scripts/bootstrap_vm.sh [--load-images DIR] [--no-canary] [--help]

  --load-images DIR  thu muc tu scripts/export_canon_images.py (may tham chieu): canon-manifest.json + <ten>.tar.
                     Kiem sha256 tung tar, docker load MOI tar TRUOC; image tu build da dung ID ghim -> bo qua build.
  --no-canary        bo qua canary_check (chi dung khi go loi bootstrap).
  --help             in huong dan nay.

Bien moi truong:
  RECON_MACHINE_ID   ten may (mac dinh: hostname viet thuong), vd azure | oracle | may-nha
  RECON_DATA_DIR     thu muc du lieu lon (cache, wordlist). Mac dinh: ~/recon-data (khong can sudo)

Vi du:
  RECON_MACHINE_ID=azure bash scripts/bootstrap_vm.sh --load-images ~/canon
EOF
}

LOAD_DIR=""
CANARY=1
while [ $# -gt 0 ]; do
  case "$1" in
    --load-images)
      [ $# -ge 2 ] || { usage >&2; exit 2; }
      LOAD_DIR="$(cd "$2" && pwd)"; shift 2 ;;
    --no-canary) CANARY=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "tham so la: $1" >&2; usage >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."
die() { echo "DUNG: $*" >&2; exit 1; }
: "${RECON_DATA_DIR:=$HOME/recon-data}"
: "${RECON_MACHINE_ID:=$(hostname -s | tr '[:upper:]' '[:lower:]')}"
export RECON_DATA_DIR RECON_MACHINE_ID
mkdir -p "$RECON_DATA_DIR/lab-cache"
echo "== may $RECON_MACHINE_ID, du lieu $RECON_DATA_DIR, commit $(git rev-parse HEAD)"

[ -z "$(git status --porcelain --untracked-files=no)" ] || die "cay git co thay doi chua commit"

# ---- 1. Docker
if ! command -v docker >/dev/null 2>&1; then
  sudo apt-get update -q
  sudo apt-get install -y -q docker.io docker-compose-v2 docker-buildx zstd openssl git python3-venv
  sudo usermod -aG docker "$USER" || true
  die "da cai Docker: dang nhap lai (nhom docker) roi chay lai script"
fi
docker compose version >/dev/null 2>&1 || die "thieu docker compose plugin (apt install docker-compose-v2)"
for t in zstd openssl git python3; do command -v "$t" >/dev/null || die "thieu $t"; done

# Kien truc phai giong may tham chieu (x86_64): image tu build chi co ban amd64; image cong khai ghim theo digest
# se keo ban kien truc KHAC tren arm64 -> lab khong con giong nhau giua cac may.
[ "$(uname -m)" = "x86_64" ] || die "kien truc $(uname -m) != x86_64 cua may tham chieu (vd VM Ampere/ARM): doi sang VM x86_64"

# ---- 2. kho image phai giong may tham chieu (in DUNG lenh can chay neu khac; khong tu sua cau hinh he thong)
python3 scripts/vm_prereq.py store || exit 1

# ---- 3. venv
[ -d .venv ] || python3 -m venv .venv
# shellcheck disable=SC1091
. .venv/bin/activate
pip install -q --upgrade pip
pip install -q -r requirements-lab.txt

# ---- 4. image: cong khai theo digest; tu build: nap truoc, bo qua build neu dung ID ghim
python scripts/vm_prereq.py pull || die "pull image theo digest"
if [ -n "$LOAD_DIR" ]; then
  python scripts/vm_prereq.py local --load "$LOAD_DIR" || die "image tu build: canon/ID lech (xem dong DUNG o tren)"
else
  python scripts/vm_prereq.py local || die "image tu build lech ID ghim (dung --load-images DIR)"
fi

# ---- 5. wordlist / allowlist
python scripts/vm_prereq.py resources || die "SecLists/nuclei-templates/wordlist lech hash"

# ---- 6. test + canary
set +e
python -m pytest -q
PYTEST_RC=$?
CANARY_RC=""
if [ "$PYTEST_RC" -eq 0 ] && [ "$CANARY" -eq 1 ]; then
  python scripts/canary_check.py
  CANARY_RC=$?
fi
set -e
ARGS=(--pytest "$PYTEST_RC")
if [ -n "$CANARY_RC" ]; then ARGS+=(--canary "$CANARY_RC"); fi

# ---- 7. ho so may
python scripts/vm_prereq.py profile "${ARGS[@]}" || die "may chua san sang (xem exports/machine_profile.json)"
echo "== san sang: exports/machine_profile.json"
