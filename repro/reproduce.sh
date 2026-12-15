#!/usr/bin/env bash
# Tai lap MOT o cua pilot bang mot lenh: chuan bi may -> dung lab -> chay mot chinh sach -> cham GT v3 -> bang so voi pilot.
#   bash repro/reproduce.sh [--canon DIR] [--variant t01-s1] [--policy greedy_static] [--budget 1000] [--skip-bootstrap]
# Chi bien the dev (t01..t04). Lab chay tren mang Docker --internal, khong ra Internet. Xem repro/README.md.
set -euo pipefail

PILOT_COMMIT=8c5fa25          # thu vien + runner + Gateway cua pilot
GT3_COMMIT=50df12d            # GT v3 chinh (nhanh results/may-nha-gt3-20261211)
VARIANT=t01-s1; POLICY=greedy_static; BUDGET=1000; CANON=""; BOOT=1
while [ $# -gt 0 ]; do
  case "$1" in
    --canon) CANON="$(cd "$2" && pwd)"; shift 2 ;;
    --variant) VARIANT="$2"; shift 2 ;;
    --policy) POLICY="$2"; shift 2 ;;
    --budget) BUDGET="$2"; shift 2 ;;
    --skip-bootstrap) BOOT=0; shift ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) echo "tham so la: $1" >&2; exit 2 ;;
  esac
done
[[ "$VARIANT" =~ ^t0[1-4]-s[12]$ ]] || { echo "chi nhan bien the dev t01..t04, hat giong 1-2: $VARIANT" >&2; exit 2; }

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LIB="${REPRO_LIB:-$ROOT/../recon-pilot-$PILOT_COMMIT}"
GT3="$LIB/repro_gt_v3"
export RECON_MACHINE_ID="${RECON_MACHINE_ID:-repro}"

echo "== 1. Ma nguon pilot $PILOT_COMMIT"
for c in "$PILOT_COMMIT" "$GT3_COMMIT"; do
  git -C "$ROOT" cat-file -e "$c^{commit}" 2>/dev/null || { echo "thieu commit $c: git fetch origin '+refs/heads/*:refs/remotes/origin/*'" >&2; exit 3; }
done
[ -d "$LIB" ] || git -C "$ROOT" worktree add --detach "$LIB" "$PILOT_COMMIT"
[ "$(git -C "$LIB" rev-parse HEAD)" = "$(git -C "$ROOT" rev-parse "$PILOT_COMMIT^{commit}")" ] || { echo "$LIB khong o $PILOT_COMMIT" >&2; exit 3; }
rm -rf "$GT3"; mkdir -p "$GT3"
git -C "$ROOT" archive "$GT3_COMMIT" exports/gt_v3/may-nha | tar -x -C "$GT3"

if [ "$BOOT" = 1 ]; then
  echo "== 2. Chuan bi may (Docker, image ghim digest, wordlist, template, test, canary)"
  ( cd "$LIB" && bash scripts/bootstrap_vm.sh ${CANON:+--load-images "$CANON"} )
fi
PY="$LIB/.venv/bin/python"; [ -x "$PY" ] || PY=python3

echo "== 3. Chay $POLICY, B=$BUDGET tren $VARIANT"
cd "$ROOT"
export PYTHONPATH="$ROOT/src"
# qua nhom docker khi phien hien tai chua co quyen (ngay sau bootstrap)
run() { if docker info >/dev/null 2>&1; then "$@"; else sg docker -c "$(printf '%q ' "$@")"; fi; }
run "$PY" -m reconf --lib-root "$LIB" run --variant "$VARIANT" --policy "$POLICY" --budget "$BUDGET"

echo "== 4. Cham GT v3 va so voi pilot"
"$PY" repro/compare.py --lib "$LIB" --gt-v3 "$GT3/exports/gt_v3/may-nha" --variant "$VARIANT" --policy "$POLICY" --budget "$BUDGET"
