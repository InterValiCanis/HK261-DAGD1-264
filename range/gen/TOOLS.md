# TOOLS — image digests đã pin (reproducibility)

Mọi image dùng theo digest `@sha256` để cố định bản dựng range + adapter.

## Range (compose.py)

| image | tag nguồn | digest |
|---|---|---|
| nginx | 1.27-alpine | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` |
| httpd | 2.4-alpine | `httpd@sha256:070da7661f0be8a05430b2c125c0cde9e53176b4048c813024021969a0e3893c` |
| owasp/modsecurity-crs (nginx) | nginx | `owasp/modsecurity-crs@sha256:7698c48a41a43138ae317feeec964d1515b861cc1d9e50617bc1cdfe9f314e1d` |
| owasp/modsecurity-crs (apache) | apache | `owasp/modsecurity-crs@sha256:e387db49158de654328b5cc5eff9588ff03131d9b081ddfae29a953ecf92b66a` |
| coredns/coredns | 1.11.3 | `coredns/coredns@sha256:9caabbf6238b189a65d0d6e6ac138de60d6a1c419e5a341fbbb7c78382559c6e` |
| jasonish/suricata | 7.0.7 | `jasonish/suricata@sha256:b76d6bc42a572757d01b9289f1da250c6414ae69183505f694f75cd14025129f` |
| zeek/zeek | latest | `zeek/zeek@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0` |

## Adapter recon

| image | tag nguồn | digest | nơi pin |
|---|---|---|---|
| projectdiscovery/dnsx | latest | `projectdiscovery/dnsx@sha256:8fced0bedf3655e06c9f1805f6277d60d4988a4b13209e24b3d7cde7baa656ec` | src/reconf/actions/passive_dns.py |
| projectdiscovery/httpx | latest | `projectdiscovery/httpx@sha256:f8275a7c6aaec187249df9eaf4ad9196f4677adfc6a51a47b4aaa1d4db4f8ffc` | src/reconf/actions/http_probe.py |
