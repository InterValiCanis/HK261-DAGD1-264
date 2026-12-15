# Cổng 34c/33b: python (PYIMG ghim, Alpine) + iptables + NFQUEUE. Dựng ở mức host (tải apk/pip khi dựng, không phải lab).
FROM python@sha256:f78d4aeebc7903c6a445e7480e2d765dc0f67e6d235564e66f1f556172e60612
RUN apk add --no-cache iptables iproute2 libnetfilter_queue libnetfilter_queue-dev gcc musl-dev linux-headers \
 && printf 'openssl_conf=d\n[d]\nssl_conf=s\n[s]\nsystem_default=t\n[t]\nGroups=X25519:P-256\n' > /tmp/o.cnf \
 && OPENSSL_CONF=/tmp/o.cnf pip install --no-cache-dir NetfilterQueue==1.1.0 && rm /tmp/o.cnf \
 && apk del gcc musl-dev linux-headers libnetfilter_queue-dev \
 && apk info -v > /apk-versions.txt && pip freeze > /pip-freeze.txt
# OPENSSL_CONF chỉ cho lệnh pip: bắt tay TLS có khoá hậu lượng tử (OpenSSL 3.5) tới PyPI bị treo trên mạng azure4 (15/12)
ENTRYPOINT ["python", "/w/legacy_gate_daemon.py"]
