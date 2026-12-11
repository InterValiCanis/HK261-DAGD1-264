# P6/EV7 held-out — smoke hạ tầng + niêm phong (KHÔNG trinh sát, KHÔNG recall)

| biến thể | EV7 | khỏe | không route mặc định | dọn sạch | canary ok/sạch | manifest sha256 | GT |
|---|---|---|---|---|---|---|---|
| t05-s1 | True | True | True | True | True/True | `5424612268783348139f373112185281b87bb9e8610cf2c6977054fbe682d81f` | chua dung: thieu manifest route GT petclinic/petstore3/gitea |
| t06-s1 | True | True | True | True | True/True | `d9a5f37bf480316d49f9c4307ae3a41db59f8b1570f825ff2c0f4e503cd20230` | chua dung: thieu manifest route GT petclinic/petstore3/gitea |

template sha256: t05-s1 `8c96b744247fe59a`, t06-s1 `81b2c5e82d44d96c`
catalog_heldout sha256: `3a34780a98592084`

Hạ tầng held-out: **ĐẠT**. GT held-out chưa dựng (thiếu manifest route).
