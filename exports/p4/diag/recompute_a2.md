# Tinh lai offline vong 0 theo A' (GT doc lap voi cong cu)

Ba GT tren cung fact attacker vong 0:
  GT0   : gt.json vong 0 nhu luc chay (quy tac trung tinh tat) - moc "truoc";
  d970  : so do da bao o d970cb2 (GT + 1464 muc rut tu FP) - doc tu exports/p4/diag/fp_adjudication.json (khong tinh lai);
  A'    : GT vong 0 + U1/tien to (quy tac oracle k = 1) + bang dinh tuyen (gt["routing"]) + diem vao PHP nhom (a) tu
          liet ke co dac quyen (range/catalog/gt/privileged_php.yaml). KHONG chep muc nao tu FP vao GT.
          Muc (ii) co that, origin khai bao, KHONG thuoc nguon dac quyen nao -> verified_unlisted (trung tinh).
          Muc (iv) -> alias_origin neu bang dinh tuyen chung minh cung backend (bo cham, origin_rule), con lai FP.
  Diem vao PHP chua duoc oracle xac minh (can lab) -> bao HAI CAN:
    A'_tren : chi them diem vao attacker da thay VA quan sat lai la exists (gia dinh phan con lai khong ton tai);
    A'_duoi : them MOI diem vao tren moi origin khai bao cua app PHP (gia dinh tat ca ton tai -> phan attacker chua thay
              la truot). Tran that nam giua; so chinh xac co o lan oracle cua hieu chuan.

| run | macro: GT0 -> d970 -> A' (duoi..tren) | GT endpoint A' (duoi..tren) | FP endpoint GT0 -> A' | precision ep A' | U1 A' (tren) | verified_unlisted | alias (cham) | (iii) con |
|---|---|---|---|---|---|---|---|---|
| t01-s1 | 0.6716 -> 0.6717 -> 0.6677..0.6677 | 96..96 | 3367 -> 17 | 0.7671 | 0.5002 | 6 | 11 | 15 |
| t01-s2 | 0.7582 -> 0.7656 -> 0.7567..0.7567 | 128..128 | 49 -> 25 | 0.7024 | 0.5932 | 14 | 4 | 7 |
| t02-s1 | 0.6189 -> 0.7028 -> 0.6647..0.6756 | 199..181 | 1731 -> 432 | 0.2354 | -1.0453 | 299 | 232 | 203 |
| t02-s2 | 0.8429 -> 0.9127 -> 0.8789..0.893 | 181..162 | 18326 -> 391 | 0.2567 | -1.2791 | 308 | 26 | 168 |
| t03-s1 | 0.7914 -> 0.7934 -> 0.7844..0.7844 | 129..129 | 793 -> 7 | 0.8986 | 0.6856 | 15 | 22 | 8 |
| t03-s2 | 0.7336 -> 0.743 -> 0.7302..0.7302 | 147..147 | 115 -> 15 | 0.8 | 0.562 | 22 | 38 | 16 |
| t04-s1 | 0.8378 -> 0.8779 -> 0.852..0.8607 | 265..247 | 20472 -> 707 | 0.2153 | -0.6487 | 224 | 206 | 726 |
| t04-s2 | 0.8227 -> 0.8673 -> 0.8371..0.844 | 301..284 | 5057 -> 369 | 0.3682 | -0.4859 | 321 | 1067 | 361 |

## Nhom FP theo bien the

- t01-s1: `ii_verified_unlisted` 6, `iii_classifier_error` 15, `iv_alias_proven` 9, `p_prefix` 485
- t01-s2: `ii_verified_unlisted` 14, `iii_classifier_error` 7, `iv_alias_proven` 20, `p_prefix` 2
- t02-s1: `i_static` 669, `ii_privileged_fs` 99, `ii_verified_unlisted` 299, `iii_classifier_error` 203, `iv_alias_proven` 447, `p_prefix` 14
- t02-s2: `i_static` 336, `ii_privileged_fs` 99, `ii_verified_unlisted` 308, `iii_classifier_error` 168, `iv_alias_proven` 242, `p_prefix` 7
- t03-s1: `i_static` 1, `ii_verified_unlisted` 15, `iii_classifier_error` 8, `iv_alias_proven` 20, `p_prefix` 264
- t03-s2: `ii_verified_unlisted` 22, `iii_classifier_error` 16, `iv_alias_proven` 32, `p_prefix` 11
- t04-s1: `i_static` 331, `ii_privileged_fs` 99, `ii_verified_unlisted` 224, `iii_classifier_error` 726, `iv_alias_proven` 166, `iv_alias_unproven` 6, `p_prefix` 1510
- t04-s2: `i_static` 1333, `ii_privileged_fs` 102, `ii_verified_unlisted` 321, `iii_classifier_error` 361, `iv_alias_proven` 1040, `iv_alias_unproven` 4, `p_prefix` 296
