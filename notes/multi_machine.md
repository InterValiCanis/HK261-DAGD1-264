# Chạy nhiều máy: chuẩn bị VM và hiệu chuẩn

Máy tham chiếu: máy nhà (Windows, Docker Desktop 27.5.1). Kho image là containerd image store; kiểm bằng:

```
docker info -f "{{.Driver}} {{json .DriverStatus}}"
# overlayfs [["driver-type","io.containerd.snapshotter.v1"]]
```

ID ghim của image tự build (`range/minio`, `range/petclinic`, `range/caddy-ratelimit`) là ID theo kho
containerd, tức digest của OCI index trong `index.json`. Kho overlay2 cổ điển nạp cùng tar đó qua `manifest.json`
và lấy digest của config làm ID, nên ra ID khác. Vì vậy mọi VM phải dùng cùng kho containerd. `bootstrap_vm.sh`
kiểm điều này; nếu khác, script dừng và in đúng lệnh cần chạy.

## 1. Trên máy nhà: xuất bản chuẩn của image tự build

```
python scripts/export_canon_images.py            # -> %USERPROFILE%\canon\{minio,petclinic,caddy-ratelimit}.tar + canon-manifest.json
```

## 2. Chép lên từng VM

```
scp -r "%USERPROFILE%\canon" <user>@<vm>:~/canon
```

## 3. Trên từng VM

```
git fetch && git checkout <commit>
RECON_MACHINE_ID=<azure|oracle> bash scripts/bootstrap_vm.sh --load-images ~/canon
. .venv/bin/activate
RECON_MACHINE_ID=<azure|oracle> python scripts/calibrate.py --push
```

`RECON_DATA_DIR` mặc định là `~/recon-data`, không cần sudo.

## 4. Trên máy nhà: hiệu chuẩn và so sánh

```
RECON_MACHINE_ID=may-nha python scripts/calibrate.py --push
git fetch origin "refs/heads/results/*:refs/heads/results/*"
python scripts/compare_runs.py --calib results/may-nha-calib results/azure-calib results/oracle-calib
```
