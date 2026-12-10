# Kiem capability TINH (t01-s1, khe 0) - tu compose sinh ra + co 'docker run' cua Lab; CHUA docker inspect

Cap hieu dung = mac dinh Docker + CapAdd - CapDrop. NET_ADMIN/NET_RAW chi duoc o sniffer + cam bien.

| container | network_mode | vuot toi thieu |
|---|---|---|
| (nuclei, docker run --rm) | container:v2_attacker | cap mang khong duoc phep: NET_RAW |
| range_ids | host | cap them ngoai mac dinh: NET_ADMIN,SYS_NICE |
| range_zeek | host | cap them ngoai mac dinh: NET_ADMIN |
| v2_attacker | range_net | cap mang khong duoc phep: NET_RAW |
| v2_ct | range_net | cap mang khong duoc phep: NET_RAW |
| v2_dns | range_net | cap mang khong duoc phep: NET_RAW |
| v2_health | range_net | cap mang khong duoc phep: NET_RAW |
| v2_metrics | range_net | cap mang khong duoc phep: NET_RAW |
| v2_oracle | range_net | cap mang khong duoc phep: NET_RAW |
| v2_proxy | range_backend,range_net | cap mang khong duoc phep: NET_RAW |
| v2_shop | range_backend | cap mang khong duoc phep: NET_RAW |
| v2_sink | range_net | cap mang khong duoc phep: NET_RAW |
| v2_sniffer | host | cap them ngoai mac dinh: NET_ADMIN |
| v2_storage | range_net | cap mang khong duoc phep: NET_RAW |
| v2_waf_shop | range_backend | cap mang khong duoc phep: NET_RAW |
| v2_www | range_backend | cap mang khong duoc phep: NET_RAW |
