# TASK-507 client secret の保存の記録

対象: `SECR-8`・`OCL-18`・`OCL-19`・`OCL-5`。判定・確定は人が行う（`ACPT-7`）。
`SECR-8`・`OCL-19` は検討中のままで、この記録は充足を主張しない（`CG-2`）。spec の本文は写さず ID で引く。

## 1/4（#696）client secret を使う登録の判定

置き場: `LIB-15` の判定が未記録なので、今の置き場（core の `client_registry`、crate 内）に置く（`D-2026-12-03-20` の (4)(c)(ii)）。
関数は `client_registry::client_secret::uses_client_secret`（仮称）。登録された種別と方式だけから導き、secret の値も有無も見ない。

| 種別 | 認証方式 | 使うか | 受理される `client_secret_hash` |
| --- | --- | --- | --- |
| public | なし | 使わない | 空 |
| confidential | `private_key_jwt` | 使わない | 空（あれば `credentials` が拒否） |
| confidential | `client_secret_basic` | 使う | あり（無ければ `credentials` が拒否） |
| 上記以外（public に方式あり、confidential に方式なし） | - | 使わない | `credentials` が拒否 |

`client_secret_post` は方式の列挙子に無く、判定が真になる経路は無い（`OCL-19`）。
読み込みでの拒否の試験は `load_tests` にある。表 24 通りの受理は `credentials/tests.rs`。

## 担当の振り分け

- 空の secret と PHC の形: #697（2/4）
- 保存形の検査: #698（3/4）
- 走査: #699（4/4）
- 自社 RP の secret の禁止（`OCL-29`）: TASK-309 / #3048
- `client_secret_post`・`allow_post`: TASK-305
