# EV8 — 40 biến thể dev (t01–t04 × seed 1..10, khoá trước ở range/spec/seeds.yaml)

- Vector vị trí duy nhất: **ĐẠT** (trùng: không)
- Cấu trúc EV7 ở MỌI biến thể: **ĐẠT**

| biến thể | EV7 | app | host/vhost | cổng không chuẩn | TLS cố định | manifest sha256 |
|---|---|---|---|---|---|---|
| t01-s1 | ok | 4 | 6 | 3000,9000,9001 | True | `e8249791534d` |
| t01-s2 | ok | 4 | 6 | 8080,8443,9000,9001 | True | `10e81be98ece` |
| t01-s3 | ok | 4 | 6 | 9000,9001 | True | `4417daed8c48` |
| t01-s4 | ok | 4 | 6 | 8080,8443 | True | `a998d4ae74db` |
| t01-s5 | ok | 4 | 6 | 8080,9090 | True | `a20486720dc1` |
| t01-s6 | ok | 4 | 6 | 3000,8080 | True | `44d68131ba72` |
| t01-s7 | ok | 4 | 6 | 8080,9090 | True | `8635a3c93430` |
| t01-s8 | ok | 4 | 6 | 8080,9000,9001 | True | `e49e4bb96e26` |
| t01-s9 | ok | 4 | 6 | 3000,8080 | True | `44962d4b45a7` |
| t01-s10 | ok | 4 | 6 | 3000,8080,9000,9001 | True | `39cddad7dfa8` |
| t02-s1 | ok | 4 | 5 | 8080,8081 | True | `555a08350a8c` |
| t02-s2 | ok | 4 | 5 | 8080,8443 | True | `daf88154bf27` |
| t02-s3 | ok | 4 | 5 | 2368,8888 | True | `190de480cfb7` |
| t02-s4 | ok | 4 | 5 | 2368,8080 | True | `0d7049bba92e` |
| t02-s5 | ok | 4 | 5 | 8080,8443 | True | `c5a52c0ad1fc` |
| t02-s6 | ok | 4 | 5 | 2368,8080 | True | `b7e0f1718702` |
| t02-s7 | ok | 4 | 5 | 2368,8443 | True | `f05294b53982` |
| t02-s8 | ok | 4 | 5 | 8080,8443 | True | `1555916daa72` |
| t02-s9 | ok | 4 | 5 | 2368,8080 | True | `dab836701884` |
| t02-s10 | ok | 4 | 5 | 2368,8443 | True | `adee42f52d9d` |
| t03-s1 | ok | 4 | 5 | 8080,9000,9001 | True | `59c2b5fbbc17` |
| t03-s2 | ok | 4 | 5 | 3000,9090 | True | `244984f5072e` |
| t03-s3 | ok | 4 | 5 | 8000,9000,9001 | True | `5b274d115e9d` |
| t03-s4 | ok | 4 | 5 | 3000,8080 | True | `ac8293da2e26` |
| t03-s5 | ok | 4 | 5 | 3000,9000,9001,9090 | True | `2c8da7c1c955` |
| t03-s6 | ok | 4 | 5 | 8080,9090 | True | `69a96afdb680` |
| t03-s7 | ok | 4 | 5 | 3000,8443,9090 | True | `cf04f664cc97` |
| t03-s8 | ok | 4 | 5 | 8443,9000,9001,9090 | True | `13554f9fd250` |
| t03-s9 | ok | 4 | 5 | 3000,8000,9000,9001 | True | `9e847483910c` |
| t03-s10 | ok | 4 | 5 | 3000,9000,9001 | True | `7eee1c9b41bf` |
| t04-s1 | ok | 5 | 5 | 8000,8443 | True | `684a067faa58` |
| t04-s2 | ok | 5 | 5 | 3000,8081 | True | `f62173283928` |
| t04-s3 | ok | 5 | 5 | 8080,8081 | True | `bd5760dcfcae` |
| t04-s4 | ok | 5 | 5 | 8000,8443,9090 | True | `56d387377df0` |
| t04-s5 | ok | 5 | 5 | 8000,8080 | True | `f0c0e84ab1ef` |
| t04-s6 | ok | 5 | 5 | 3000,8443 | True | `9c8ae20b065d` |
| t04-s7 | ok | 5 | 5 | 8080,8443 | True | `122212bbdb3f` |
| t04-s8 | ok | 5 | 5 | 8443,9090 | True | `45b4191e6d28` |
| t04-s9 | ok | 5 | 5 | 3000,8443 | True | `d1f271e0ecd9` |
| t04-s10 | ok | 5 | 5 | 3000,8443,9090 | True | `744c03adc653` |

## Smoke khởi động (seed mới, không chạy thư viện)

| biến thể | khỏe | không route mặc định | dọn sạch | giây | lỗi |
|---|---|---|---|---|---|
| t01-s6 | True | True | True | 23.9 |  |
| t02-s6 | True | True | True | 101.1 |  |
| t03-s6 | True | True | True | 26.1 |  |
| t04-s6 | True | True | True | 29.9 |  |

**EV8: ĐẠT** (vị trí duy nhất + EV7 mọi biến thể + smoke khỏe).
