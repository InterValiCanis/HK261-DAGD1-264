# Cổng 34c/33b: python (PYIMG ghim, Alpine) + iptables + NFQUEUE. Dựng ở mức host (tải apk/pip khi dựng, không phải lab).
FROM python@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612
RUN apk add --no-cache iptables iproute2 libnetfilter_queue libnetfilter_queue-dev gcc musl-dev linux-headers \
 && pip install --no-cache-dir NetfilterQueue==1.1.0 \
 && apk del gcc musl-dev linux-headers libnetfilter_queue-dev \
 && apk info -v > /apk-versions.txt && pip freeze > /pip-freeze.txt
ENTRYPOINT ["python", "/w/legacy_gate_daemon.py"]
