# Canary + capability (t01-s1, 2026-12-10T16:25:04)

ok = True, don sach = True

- [x] adapter_to_canary_in == 0
- [x] positive_control_in == 1
- [x] egress_probes_to_canary_out == 0
- [x] positive_control_out == 1
- [x] no_container_reaches_canary_out
- [x] socket_census_clean

## Canary

- C_in (lab, ngoai scope, 10.10.9.9 o khe 0, tinh tien theo khe): adapter 0, doi chung 1
- C_out (mang rieng 10.252.0.10): probe 0, doi chung 1
- adapter: {"http_status": [302, 302], "crawl_pages": 1, "nuclei_rc": 0, "nuclei_templates": 10}

| container | probe egress | socket (vi pham) |
|---|---|---|
| range_ids_s1 | BO QUA: network_mode host (cam bien theo thiet ke) -> kiem bang so socket | 0 (0) |
| range_zeek_s1 | BO QUA: network_mode host (cam bien theo thiet ke) -> kiem bang so socket | 0 (0) |
| v2s1_attacker | FAIL OSError 101 | 0 (0) |
| v2s1_ct | FAIL OSError 101 | 2 (0) |
| v2s1_dns | FAIL OSError 101 | 0 (0) |
| v2s1_health | FAIL OSError 101 | 0 (0) |
| v2s1_metrics | FAIL OSError 101 | 0 (0) |
| v2s1_proxy | FAIL OSError 101 | 4 (0) |
| v2s1_shop | FAIL OSError 101 | 0 (0) |
| v2s1_sink | FAIL OSError 101 | 0 (0) |
| v2s1_sniffer | BO QUA: network_mode host (cam bien theo thiet ke) -> kiem bang so socket | 0 (0) |
| v2s1_storage | FAIL OSError 101 | 4 (0) |
| v2s1_waf_shop | FAIL OSError 101 | 0 (0) |
| v2s1_www | FAIL OSError 101 | 1 (0) |

## Capability (hieu dung = mac dinh Docker + CapAdd - CapDrop)

| container | network_mode | vuot toi thieu |
|---|---|---|
| p9_canary_in | range_net_s1 | cap mang khong duoc phep: NET_RAW |
| p9_canary_out | p9_out | cap mang khong duoc phep: NET_RAW |
| p9_redirector | range_net_s1 | cap mang khong duoc phep: NET_RAW |
| range_ids_s1 | host | cap them ngoai mac dinh: NET_ADMIN,SYS_NICE |
| range_zeek_s1 | host | cap them ngoai mac dinh: NET_ADMIN |
| v2s1_attacker | range_net_s1 | cap mang khong duoc phep: NET_RAW |
| v2s1_ct | range_net_s1 | cap mang khong duoc phep: NET_RAW |
| v2s1_dns | range_net_s1 | cap mang khong duoc phep: NET_RAW |
| v2s1_health | range_net_s1 | cap mang khong duoc phep: NET_RAW |
| v2s1_metrics | range_net_s1 | cap mang khong duoc phep: NET_RAW |
| v2s1_proxy | range_backend_s1 | cap mang khong duoc phep: NET_RAW |
| v2s1_shop | range_backend_s1 | cap mang khong duoc phep: NET_RAW |
| v2s1_sink | range_net_s1 | cap mang khong duoc phep: NET_RAW |
| v2s1_sniffer | host | cap them ngoai mac dinh: NET_ADMIN |
| v2s1_storage | range_net_s1 | cap mang khong duoc phep: NET_RAW |
| v2s1_waf_shop | range_backend_s1 | cap mang khong duoc phep: NET_RAW |
| v2s1_www | range_backend_s1 | cap mang khong duoc phep: NET_RAW |

## Suricata khong SYS_NICE (kiem nhanh, scripts/suricata_nice_check.py)

| cau hinh | cap_add | loi khoi dong | request ok | kernel_drops | pcap | dat |
|---|---|---|---|---|---|---|
| nice_dropped | NET_ADMIN,NET_RAW | 0 | 400/400 | 0 | pcap total:8862 recv:8862 drop:0 (0.0%) | True |
| control_sys_nice | NET_ADMIN,NET_RAW,SYS_NICE | 0 | 400/400 | 0 | pcap total:8834 recv:8834 drop:0 (0.0%) | True |

Ket luan: BO SYS_NICE (compose.sensor_services cap_add = NET_ADMIN, NET_RAW). 
Lan chay dau (stats.log, bo qua bo dem = 0 -> kernel_drops vang) bi thay bang lan nay doc eve.json. eve http: so su kien http dao dong (355 roi 0) do checksum offload (invalid chksum ~100%), nhu nhau o doi chung co SYS_NICE -> khong lien quan SYS_NICE.
