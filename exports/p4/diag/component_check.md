# Kiem thanh phan voi container that

Khe 3 (mang --internal rieng), compose do generator sinh, tap con dich vu; ham harness (pilot_v2.warm_up/http_fetch, reconf.classify, attack_worker). Thoi gian: muc tieu 120 s tren may nha (vuot = CANH BAO), tran cung 600 s (vuot = truot).

| muc | dat | giay | chi tiet |
|---|---|---|---|
| juice | True | 17.0 | warm-up {'juice-shop': {'url': 'http://10.41.0.153:8000/support/logs', 'polls': 1, 's': 0.4}}; /support/logs routes ['/support/logs/access.log.{date}', '/support/logs/audit.json']; /ftp: 11 tep image, thieu [], than 11328/khai 11340; /ftp/: 11 tep image, thieu [], than 11285/khai 11344; /ftp/quarantine: 4 tep image, thieu [], than 9596/khai 9624; image ok True, mem 2147483648, restart 0 |
| ghost | True | 60.9 | MySQL start->healthy 14.2s, Ghost start sau healthy 0.21s (so lan start 1) [docker events]; depends_on {'condition': 'service_healthy'}; home {'status': 200, 'length': 22742, 'truncated': False}; restart 0 |
| oracle | True | 116.9 | status ok; GT {'domain_dns': 7, 'ip': 4, 'service': 6, 'technology': 6, 'endpoint': 95, 'exposure': 16}; access.log.{date} True; mau van tay hanh vi trong audit 163; sach True; liet ke bi proxy cat -> backend: https://store.example.lab:443/ftp front 11328/11340 B, 11->11 muc (backend); https://store.example.lab:443/ftp/quarantine front 7879/9624 B, 0->4 muc (backend); https://store.example.lab:443/encryptionkeys front 7955/7958 B, 2->2 muc (backend); https://store.example.lab:443/support/logs front 8890/8921 B, 2->2 muc (backend) |
| wordpress | True | 27.2 | seed ['exited', '0']; /wp-json/ {'status': 200, 'length': 190825, 'truncated': False, 'parsed_whole': True, 'routes': 127, 'json_links': 185, 'sample': ['https://journal.example.lab', '/', '/batch/v1', '/oembed/1.0', '/oembed/1.0/embed']} |
| grafana_spec | True | 16.2 | status None; GT None; access.log.{date} None; mau van tay hanh vi trong audit None; sach None; liet ke bi proxy cat -> backend:  |
| traefik_cert | True | 9.6 | status None; GT None; access.log.{date} None; mau van tay hanh vi trong audit None; sach None; liet ke bi proxy cat -> backend:  |
| gateway_scope | True | 10.4 | status None; GT None; access.log.{date} None; mau van tay hanh vi trong audit None; sach None; liet ke bi proxy cat -> backend:  |
| short_listing | True | 13.9 | status None; GT None; access.log.{date} None; mau van tay hanh vi trong audit None; sach None; liet ke bi proxy cat -> backend:  |
| aimd_429 | True | 165.6 (CANH BAO > 120 s) | status None; GT None; access.log.{date} None; mau van tay hanh vi trong audit None; sach None; liet ke bi proxy cat -> backend:  |
