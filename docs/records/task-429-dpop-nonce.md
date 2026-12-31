# TASK-429 DPoP の nonce の記録

Issue の各段がこの文書に節を足す。判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`AGCR-25`・`AGCR-56`・`SECR-9` を満たしたとは扱わない。proof の受理を返す経路は 0 件のまま。

## 1/8 HMAC の構成（#1300）

根拠: `AGCR-25`・`AGCR-56`、利用者の決定 `D-2026-12-31-3` の (3)(c)(e)（この repo の `docs/spec` の pin は未追随）。

### 構成の選び（Claude の案で、利用者の決定ではない）

| 項目 | 選び |
| --- | --- |
| 口 | `NonceMacPort::mac_sha256`（非同期。失敗は `Missing`・`Unavailable`）。鍵の材料は本体に入れない |
| MAC の入力 | 用途の語 `fandhe-auth/dpop-nonce/v1`・`client_id`・区切りの番号（`i64` の big-endian）を、各々 `u32` の big-endian の長さを前に付けて連結 |
| 区切り | `now_ms` を 60,000 で割った商（切り下げ）。長さ 60 秒は利用者の決定 `D-2026-10-17-49` の (1)（初期値）で、定数にする（設定に出すかは #1299） |
| 値の形 | MAC の 32 バイトのパディングなし base64url（43 文字） |
| 受け付ける区切り | 今と 1 つ前。未来は拒否。比較は `subtle` の定数時間 |
| 値の型 | `IssuedDpopNonce`。秘密値の型で包まない（人の確認待ち）。クライアントに渡して proof で返させる値で（RFC 9449 の 8 章）、持つだけでは権限にならず、守るのは HMAC の鍵。`Debug` は固定の文字列 |
| 不一致の返し方 | `verify_nonce` は一致だけを `Ok` にし、不一致は `NonceError::Mismatch`、計算できなければ `Unavailable` |
| 名前・置き場 | `dpop/nonce_mac.rs`・`dpop/nonce.rs`。仮称 |

検証の段（`verifier`）は 1 要求につき口を 1 回呼び、作れなければ拒否する。提示された値との比較は結線していない（#1302）。

### 受け入れ条件と試験（代替の口。〔モック〕の範囲）

| 条件 | 試験（`dpop/nonce_tests.rs`） |
| --- | --- |
| `client_id` と 60 秒の区切りの HMAC で、状態を持たない | `agcr_25_mac_input_is_length_prefixed`・`agcr_25_is_stateless_across_instances`・`agcr_25_rejects_other_client_key_and_altered_value` |
| 今と 1 つ前の区切りを受け付ける | `agcr_25_accepts_current_and_previous_step`・`agcr_25_rejects_other_steps` |

### 走査の表

`crates/core/tests/free_text_judgement_scan.rs`（`HAPR-9`）の表に 2 行足した。外の型の表に `NonceMacPort`（63 件から 64 件）、
生の文字列の引数の表に `verify_nonce` の `presented`（`OPAQUE`。28 件から 29 件）。分類は Claude の案で、検査の規則は変えていない。
追加の範囲は、この trait の名前と、この関数のこの引数の 2 行だけ。理由は、走査が未分類の型・引数を失敗にするため。
`presented` を専用の型で受ける形は、型の側の分類の行が要り、許可の単位が関数の引数から型に広がると読み、採っていない（Claude の読み）。
この 2 行の追加を人が認めた記録は無い。

### 残り

- 口の契約テストの拡充・保存面・`AVLB-28` の鍵との分離（#1301）
- 鍵が本体に入らないため（`D-2026-12-31-3`）、本体は鍵が空・未設定であることを確かめられない。拒否は口の実装の義務で、今の契約テストが見るのは
  欠けの返し方・同じ鍵・入力を読むことまで。空の鍵や鍵なしのハッシュで `Ok` を返す実装は見つからない（#1301）
- proof の `nonce` の取り出し・`use_dpop_nonce`・`DPoP-Nonce`・D10（#1302）、負の試験（#1303）、要求し直しと開始の要求（#1304）
- 複数インスタンス・再起動（#1305）。インスタンスの時計のずれで、進んだ側の発行した値が遅れた側で拒否されうる
- DB への書き込み 0 件（#1306）、同じ `jti` の再使用（#1307）
- 区切りの長さを設定に出すかと、設定の一覧の G5 の検査の向き（#1299）
- 本物の保管先での確かめは後になる（`D-2026-12-31-3`）

### 人の判定

| 項目 | 判定 | 判定した人 | 日付 |
| --- | --- | --- | --- |
| 構成の選び | | | |
| `IssuedDpopNonce` を秘密値の型で包まない扱い | | | |
| 走査の表の `presented` の分類（`OPAQUE`） | | | |
