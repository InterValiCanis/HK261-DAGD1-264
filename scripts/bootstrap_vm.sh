#!/usr/bin/env bash
# Chuan bi mot may Linux (Ubuntu 22.04/24.04) chay lab range-v2. Dung o loi DAU TIEN (set -e); hash lech -> DUNG.
#
#   git clone <repo> && cd <repo> && git checkout <commit duoc giao>
#   RECON_MACHINE_ID=azure RECON_DATA_DIR=/data/recon bash scripts/bootstrap_vm.sh [--load-images DIR] [--no-canary]
#
# Buoc: Docker (+compose plugin, containerd image store) -> venv + requirements -> pull image theo digest ->
#       image build tai cho (MinIO/PetClinic/caddy-ratelimit; ID phai bang digest ghim) -> SecLists + nuclei-templates
#       dung commit, sinh lai wordlist/allowlist so voi git -> pytest -q -> canary_check -> exports/machine_profile.json.
# Moi lan tai (apt, docker pull, git clone, build) o muc HOST; lab khong ra Internet.
set -euo pipefail

cd "$(dirname "$0")/.."
LOAD_DIR=""
CANARY=1
while [ $# -gt 0 ]; do
  case "$1" in
    --load-images) LOAD_DIR="$2"; shift 2 ;;
    --no-canary) CANARY=0; shift ;;
    *) echo "tham so la: $1" >&2; exit 2 ;;
  esac
done

die() { echo "DUNG: $*" >&2; exit 1; }
: "${RECON_DATA_DIR:=$HOME/recon-data}"
: "${RECON_MACHINE_ID:=$(hostname -s | tr 'A-Z' 'a-z')}"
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
# Image build tai cho duoc ghim bang ID (= digest tren containerd image store, nhu Docker Desktop).
if ! docker info -f '{{json .DriverStatus}}' | grep -q 'io.containerd.snapshotter'; then
  die "Docker chua bat containerd image store: them {\"features\":{\"containerd-snapshotter\":true}} vao /etc/docker/daemon.json, restart docker"
fi

# ---- 2. venv
[ -d .venv ] || python3 -m venv .venv
# shellcheck disable=SC1091
. .venv/bin/activate
pip install -q --upgrade pip
pip install -q -r requirements-lab.txt

# ---- 3-4. image
python scripts/vm_prereq.py pull || die "pull image theo digest"
if [ -n "$LOAD_DIR" ]; then
  python scripts/vm_prereq.py local --load "$LOAD_DIR" || die "image build tai cho lech digest"
else
  python scripts/vm_prereq.py local || die "image build tai cho lech digest"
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
[ -n "$CANARY_RC" ] && ARGS+=(--canary "$CANARY_RC")

# ---- 7. ho so may
python scripts/vm_prereq.py profile "${ARGS[@]}" || die "may chua san sang (xem exports/machine_profile.json)"
echo "== san sang: exports/machine_profile.json"
