# Auto-Recon (nguyenminhlinh/recon @da835ab1, MIT) + bản vá baselines/autorecon/vuln_allowlist.patch (range-v2).
# Ngữ cảnh dựng = clone NGOÀI repo đã áp bản vá (mã không chép vào repo đề tài). Dựng ở mức host.
FROM golang@sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191 AS build
RUN apk add --no-cache gcc musl-dev libpcap-dev
WORKDIR /src
COPY . .
RUN CGO_ENABLED=1 go build -trimpath -o /out/recon . && sha256sum /out/recon > /out/recon.sha256

FROM golang@sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191
RUN apk add --no-cache nmap nmap-scripts libpcap libcap \
 && apk info -v > /apk-versions.txt \
 && addgroup -g 1000 tool && adduser -D -u 1000 -G tool tool
COPY --from=build /out/recon /out/recon.sha256 /app/
COPY --chown=1000:1000 pkg/data /app/pkg/data
# công cụ chạy uid 1000 (cổng lọc theo owner); quét raw (nmap -O, naabu SYN) cần NET_RAW qua file capability
# chown TRƯỚC setcap: chown xoá file capability (run thử 1, 14/12: /app/recon mất cap_net_raw)
RUN chown -R 1000:1000 /app \
 && setcap cap_net_raw+eip /usr/bin/nmap && setcap cap_net_raw+eip /app/recon \
 && getcap /usr/bin/nmap /app/recon | grep -c cap_net_raw | grep -qx 2
ENV NMAP_PRIVILEGED=1 HOME=/tmp
USER 1000
WORKDIR /app
ENTRYPOINT ["/app/recon"]
