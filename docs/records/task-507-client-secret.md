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

## 2/4（#697）保存値の形の検査

`client_secret::check_client_secret_storage`（仮称）が、`load_registrations` の中で `check_credentials` の後に必ず呼ばれる。
使う登録の `client_secret_hash` は、argon2id の PHC 文字列の形だけを受ける。使わない登録に値があれば拒否する（`credentials` と重ねた防御）。
拒否は項目名と理由（無い・空・形が違う・使わない登録に値あり）だけを持ち、値も salt・hash の部分も出さない（`SECR-11`・`SECR-13`・`SECR-30`）。

受理の文法（Claude の案。spec に定めは無い）: `$argon2id$v=19$m=<M>,t=<T>,p=<P>$<salt>$<hash>` の 1 形。完全一致で、空白・大文字小文字の違いは許さない。
`m`・`t`・`p` はこの順で、10 進（先頭の 0・符号なし）の `u32`。`t >= 1`、`1 <= p <= 2^24-1`、`m >= 8p`（RFC 9106 の定義域）。
salt・hash は詰めなしの B64 で、長さ mod 4 が 1 は拒否。salt は 11〜64 文字、hash は 6〜86 文字。全体は 256 バイト以下。

限界: 字句と構造だけを見る。ハッシュの計算・デコード・照合はせず（暗号の基本処理は作らない）、PHC 形の平文と本物のハッシュは見分けられない。
`argon2`・`password-hash` は `Cargo.lock` に無く、core の本番依存の新規になるため足していない。

人の判断事項: (1) 照合の実装で使う crate の採否（`DPOL-10`・`DPOL-11`）、(2) 受理の厳しさ（`v=19` 必須・長さの範囲・他のパラメータの拒否）、
(3) m・t・p の強さの下限（spec に値が無い）、(4) 名前と公開の範囲（`LIB-15` の判定の後）。`SECR-8` は検討中のまま。

## 担当の振り分け

- 空の secret と PHC の形: #697（2/4）
- 保存形の検査: #698（3/4）
- 走査: #699（4/4）
- 自社 RP の secret の禁止（`OCL-29`）: TASK-309 / #3048
- `client_secret_post`・`allow_post`: TASK-305
