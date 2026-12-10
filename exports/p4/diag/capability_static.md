# Kiem capability TINH (t01-s1, khe 0) - tu compose sinh ra + co 'docker run' cua Lab; CHUA docker inspect

Cap hieu dung = mac dinh Docker + CapAdd - CapDrop. Ky vong P9: NET_ADMIN/NET_RAW chi o sniffer + cam bien + attacker (naabu SYN; Nuclei trong netns attacker); moi container khac cap_drop NET_RAW; Suricata khong SYS_NICE.
Xac nhan bang docker inspect: GOP vao lan do tran vong 1 (khong chay lab rieng).

ky vong dat: True

| container | network_mode | vuot toi thieu |
|---|---|---|
| (nuclei, docker run --rm) | container:v2_attacker | - |
| range_ids | host | - |
| range_zeek | host | - |
| v2_attacker | range_net | - |
| v2_ct | range_net | - |
| v2_dns | range_net | - |
| v2_health | range_net | - |
| v2_metrics | range_net | - |
| v2_oracle | range_net | - |
| v2_proxy | range_backend,range_net | - |
| v2_shop | range_backend | - |
| v2_sink | range_net | - |
| v2_sniffer | host | - |
| v2_storage | range_net | - |
| v2_waf_shop | range_backend | - |
| v2_www | range_backend | - |
