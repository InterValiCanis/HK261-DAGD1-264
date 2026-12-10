# Nang luc bo sinh (t01-t04, offline)

resolve seed 1..30 (moi seed: lan rut dau tien dat EV7 va vector vi tri khac moi seed nho hon, <= 500 lan rut); mau tho 30 seed x 40 lan rut. Jaccard = do TUONG TU tren tap tuple (app, cong, scheme, sau_proxy); 1 = trung tap tuple (vector van khac nhau o vai tro).

| topology | seed resolve duoc | vector khac nhau | seed that bai dau tien | Jaccard min (cap) | Jaccard max (cap) | Jaccard TB | cap trung tap tuple | min J seed 1-5 | mau tho: hop le / vector khac nhau |
|---|---|---|---|---|---|---|---|---|---|
| t01 | 30 | 30 | - | 0.125 (1, 4) | 0.6667 (1, 8) | 0.3321 | 0 | 0.125 | 822/1200 / 60 |
| t02 | 30 | 30 | - | 0.1429 (1, 2) | 0.6 (1, 13) | 0.3435 | 0 | 0.1429 | 623/1200 / 36 |
| t03 | 30 | 30 | - | 0.0 (1, 2) | 0.6667 (1, 17) | 0.241 | 0 | 0.0 | 990/1200 / 166 |
| t04 | 30 | 30 | - | 0.0 (1, 7) | 0.6667 (2, 14) | 0.2328 | 0 | 0.1111 | 712/1200 / 395 |

So 'vector khac nhau' cua mau tho la CAN DUOI kich thuoc khong gian (chua bao hoa duoc chung minh); cot 'vector khac nhau' cua resolve = so seed da cho vector moi (khong seed nao trong 1..N that bai).

Chi bao cao: danh sach seed dung trong thi nghiem KHONG doi.
