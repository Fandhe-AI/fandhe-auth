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

## 3/4（#698）保存形の検査の試験

置き場: `crates/core/src/client_registry/client_secret/storage_form_tests.rs`（`#[cfg(test)]` だけ。本番コードは変えない）。
「列」は登録の項目 `client_secret_hash` と読む（Claude の読みで、決定ではない）。DB の表の検査は組込み先の担当（`D-2026-10-30-1`）。

- A: 種別 × 方式 × 鍵 × secret の種類（なし・PHC・平文・空）の 48 通りを読み、受理は 3 通りだけで、残った列が PHC の形か空であること。
- B: 受理される 3 種を各 3 件の混在の集合で、使う登録は PHC 3 件・使わない登録は列が空 6 件であること。
- C: 集合の中ほどに平文・空があると全体が拒否され、位置・理由が合い、出力に値が出ないこと。
- D: secret を持つ項目名が `client_secret_hash` だけで、平文の名前（`client_secret`）は位置だけで拒否されること。`ClientRegistration` の欄を `..` なしで列挙し、欄が増えるとコンパイルが失敗する。
- E: 違反の登録を直接組み立て、集計が違反を数えること（検査が空振りでないこと）。

期待は試験側のリテラルと素朴な字句の判定で持ち、実装の関数（`is_phc_form` 等）から導かない。値は実行時に組み立てる（`SECR-23`）。
限界: 形だけを見て、本当に argon2id のハッシュかは確かめない。照合・強さの下限・受理の厳しさは人が決める（2/4 の人の判断事項）。
`SECR-8` は検討中のままで、この記録は充足を主張しない（`ACPT-7`・`CG-2`）。

## 4/4（#699）全登録のダンプの走査

- 置き場: `crates/core/src/client_registry/client_secret/dump_scan_tests.rs`（`#[cfg(test)]` だけ。本番コードは変えない）。
- 「全表のダンプ」の読み: 読み込んだ登録の集合の全登録・全項目を書き出したバイト列（Claude の読みで、決定ではない）。欄は `..` なしで分解し、欄が増えるとコンパイルが失敗する。`Debug` は使わない（`client_secret_hash` を出さないため）。
- 針は平文ごとに生・base64 標準・base64 URL 安全・16 進の小文字と大文字（`SECR-2` の形に沿う Claude の読み）。使う文字が `A-Za-z0-9-_` の平文では標準と URL 安全が同じ列になるため、針は重複を畳む。各形の検出力は `>`・`?` を含む別の平文で確かめる。
- 件数: public・`private_key_jwt`・`client_secret_basic` を各 100 件（計 300 件）、平文 100 件。一致は 0 件。
- 対照・変異: ダンプが全 id・全 PHC 値・18 欄 × 300 行を含むこと、`client_name` に平文を置いた集合と、`load` を迂回して列に平文を置いた登録を `Raw` で 1 件検知すること、各形が 1 件ずつ検知されること。
- fail-closed: 空のダンプ・針なし・短すぎる針は走査不成立（`AUDB-6`）。走査の結果と誤りは件数だけを持ち、値・位置を出さない（`SECR-11`・`SECR-23`）。
- 限界: PHC 値は平文から計算した値でない（argon2 の依存は足していない）。DB の実物の表・バックアップのダンプの走査は組込み先の担当で範囲外（`D-2026-10-30-1`・`OCL-18` の分担。参照実装 `adapter-pg` には client の表が無く、`task-504-storage-forms.md` も分母の外）。メモリ・ログは見ない。
- `SECR-8` は検討中のまま。この試験の合格は充足・確定の根拠にしない（`ACPT-7`・`CG-2`）。

## 担当の振り分け

- 空の secret と PHC の形: #697（2/4）
- 保存形の検査: #698（3/4）
- 走査: #699（4/4）
- 自社 RP の secret の禁止（`OCL-29`）: TASK-309 / #3048
- `client_secret_post`・`allow_post`: TASK-305

2026-12-31 追記（#3563。上の文は記録した時点のもので、書き換えない）: 項目 `allow_post` が増え、ダンプの走査は 19 欄になった。秘密を持つ列は `client_secret_hash` だけのまま。
