# TASK-352 クレームの集合の記録

必須・禁止クレームの集合の案と根拠。人の確認待ちで、この記録があっても `SIGN-11`・`SIGN-12` を満たしたことにはならない（`ACPT-7`）。
人のセキュリティレビュー（`TASK-83`）の代わりにならない（`CG-2`）。

## 2/8: ID トークンの集合の案

対象は `SIGN-12`（検討中）。この PR は案を置くだけで、`SIGN-12` を確定にしない。

出発点は `SIGN-12` の前提にある PoC の検証部の集合で、client の薄い検証部と同じ。

- 必須 6: `iss`・`sub`・`aud`・`exp`・`iat`・`sid`
- 禁止 4: `events`・`scope`・`client_id`・`jti`

実装は `crates/core/src/jws_verify/claim_sets.rs`。client のリテラルとは独立に持つ。

### 確定・検討中の行との照合

| ID | 状態 | 案との関係 |
| --- | --- | --- |
| `OPRV-38` | 確定 | `nonce` の無い認可要求でも発行が成功する。`nonce`・`at_hash` は必須にも禁止にも入れない。関係の照合は #1210・`TASK-320` |
| `CLM-2` | 確定（PoC-4 の範囲） | `auth_time`・`acr`・`amr` は発行側の性質。`SIGN-11` のアクセストークンの必須 9 も含めない扱いに揃え、ID の必須にも足さない |
| `CLM-4`・`CLM-13` | 確定 | ID トークンの `sub`・`sid`。必須と整合 |
| `CLM-24` | 確定 | 利用者を示すクレームは `sub` と認証の 3 つに限る。禁止の `scope`・`client_id` と矛盾しない |
| `CLM-17`・`CLM-32` | 検討中 | 認証イベント ID のクレーム。確定でないため足さない |

core に ID トークンのペイロードを組み立てる箇所は無く（`access_claims::id_token_authn` は認証の 3 クレームだけ）、禁止の 4 つと衝突する発行は現状 0。

### 未決（決める人は利用者）

- `auth_time`・`acr`・`amr` を必須に足すか（`CLM-2`）
- 認証イベント ID のクレームを足すか（`CLM-17`・`CLM-32`）
- `azp`（OIDC Core 3.1.3.7）の扱い。`claims_stage` の範囲外で集合には入れていない
- 禁止に `jti` を置くことを続けるか（PoC の値。OIDC は ID トークンの `jti` を禁じていない）

### 振る舞いの変化

ID トークンの `iss`・`aud`・`exp` の欠けは `malformed` から `missing_claim` になり、client と揃った。
どちらも拒否のままで、受理は増えない（`AUDB-6`）。
`TASK-353` の検証部間の一致の記録（`docs/records/` 配下）の「範囲外の既知の差（必須クレームの欠け）」のうち ID の分が解ける。

### 範囲外

Logout Token の集合（#1205）、件数の行列（#1206・#1207）、`org_id` のポリシー（#1208・#1209）、`nonce`・`at_hash` の関係（#1210）。

## 3/8: Logout Token の集合

対象は `SIGN-12`（検討中）。集合の持ち主は `RVPG-7`（確定。PoC-7 の範囲）・`RVPG-14`（検討中）で、`SIGN-12` は検証部がそれを設定として使う側。この PR は案を読み込ませるだけで、`SIGN-12` を確定にしない（ACPT-7）。

実装は `crates/core/src/jws_verify/claim_sets/logout.rs`（定義）と `claim_sets.rs`（設定への読み込み）。client のリテラルとは独立に持つ。

- 必須 6: `iss`・`aud`・`exp`・`iat`・`jti`・`events`
- 禁止 4: `nonce`・`scope`・`at_hash`・`client_id`（最上位の名前だけ。入れ子のキーは当たらない）
- 少なくとも 1 つ: `sub` か `sid`。`RVPG-14` の組の一覧の通知は `sid` を持たないので、両方の必須にはしない
- `events`: object で、Back-Channel Logout 1.0 の 2.4 のイベント名のメンバーを持つ。メンバーの値の形は見ない（client の薄い検証部と同じ）
- 型: `iat` は整数、`jti` は空でない文字列、`sub`・`sid` はあるときだけ空でない文字列

拒否の綴りは client と揃える。`events` が object でなければ `malformed`、イベント名が無ければ `missing_claim`。

### 振る舞いの変化

Logout Token の必須の欠けは `malformed` から `missing_claim` になり、禁止クレームは `forbidden_claim` で拒否される。受理は増えない（`AUDB-6`）。
`TASK-353` の検証部間の一致の記録の「範囲外の既知の差（必須クレームの欠け）」のうち Logout の分が解ける（当該の記録は書き換えない）。

### 未決（決める人は利用者）

- クライアントごとの通知で `sub`・`sid` の両方を求めるか（`RVPG-7`・`RVPG-14`）
- `events` のメンバーの値の形（`{}`）まで見るか
- `RVPG-13` の独自のイベント名・クレーム名との関係

### 範囲外

件数の行列（#1206・#1207）、`org_id` のポリシー（#1208・#1209）、`nonce`・`at_hash` の関係（#1210）、`exp − iat`（`RVPG-9`）、`jti` の一意・再送（`RVPG-8`）、`sid`・`sub` と通知の値の一致（`TASK-379`）。

## 4/8: クレームの形の取り違え

対象は `SIGN-11`（補助で `SIGN-12`〔検討中〕）。`typ`・署名・`iss`・`aud` が正しく、クレームの形だけが別の種別のトークンを、検証部が拒否することの件数の試験。〔モック〕で、`SIGN-11`・`SIGN-12` を確定にしない（ACPT-7）。人のレビュー（TASK-83）の代わりにならない（CG-2）。

実装は `crates/core/src/jws_verify/claim_shape_confusion_tests.rs`。ES256 は試験専用 `ring` の実署名・実検証、RS256 は合成の署名と既知の組の口。

件数の読み（記録者の読みで、spec の決定ではない）: `SIGN-11` の操作は「アクセストークンの検証部 × 方式ごと 100 件」。PoC は方式ごと 300（検証部の種別 3 × 100）で、この試験はそれを包む区画にした。

| 検証部 | 形 | 方式ごとの件数 | 拒否の理由 |
| --- | --- | --- | --- |
| Access（受け入れ） | ID | 100 | 50 は `missing_claim`（`nonce` なし）、50 は `forbidden_claim`（`nonce` あり） |
| Access（受け入れ） | Logout | 100 | `forbidden_claim` |
| Id（補助） | Access・Logout | 各 100 | `forbidden_claim` |
| Logout（補助） | Access | 100 | `forbidden_claim` |
| Logout（補助） | ID | 100 | 50 は `missing_claim`、50 は `forbidden_claim` |

受理は全区画で 0 件。拒否は署名の段の後（クレームの段）で起き、署名の口の呼び出し回数で確かめる。陽性対照として、自分の種別の形は自分の種別の検証部で全段を通る。失敗の表示にトークンを出さない（SECR-23）。

### 振る舞いの変化

無し。本番の型・集合・拒否の理由は変えない（試験と記録だけ）。

### 範囲外

必須を 1 つ欠く・禁止を 1 つ足す行列（#1207）、`org_id` のポリシー（#1208・#1209）、`nonce`・`at_hash` の関係（#1210）、下流の検証部での同じ区分（`TASK-371`）。
