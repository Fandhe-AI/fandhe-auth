# TASK-330 sub の導出部品の設計の下書き

## 位置づけ

- 対象: `TASK-330` の 1/8（#471。親 #470）。行は `CLM-4`・`CLM-6`・`CLM-7`。
- 基準: 実装の base は `origin/main` の `268d1fa3`、`docs/spec` の pin は `fbc28b71`。
- 事実の記録と設計の案で、判定と「確定」への変更は人が行う（`ACPT-7`）。判定の欄は空けておく。
- 置き場・型・module の名前はすべて仮称で、人の確認待ち。`D-2026-12-03-20` の線引きで置き場が動く予定でも、`LIB-15` の判定が記録されるまでは今の行の要求のまま扱う。
- spec の本文は写さず ID で引く。自社 RP の上限の値は書かない。この段で Rust のコードは変えない。

## 入力

- 本人: 既存の `PrincipalId`（`crates/core/src/db_contract/principal.rs`）。空でない不透明なバイト列で、`Debug` は値を出さない。復旧の前後で本人 ID は変わらない（`CLM-6`・`LIFE-57`）。
- sector: 登録の sector の識別子を使う。持たないクライアントは自分の `client_id` を sector とみなす（`TASK-330` の内容・`CLM-7` の確定の範囲・`A-2026-10-16-22` の (1)）。
- 確かめた差: 今の `ClientRegistration`（`crates/core/src/client_registry.rs`）は `sector_identifier` を必須の欄として持ち、「持たない」場合を型で表せない。この差は #472 に渡す。この段では `client_registry` に手を入れない。
- 案: 導出の入口は、解決済みの sector を 1 つの型（仮称。登録の sector か `client_id` によるみなし）で受ける。
- 論点（人に伺う）: みなしで使う `client_id` と、別のクライアントの登録の sector の識別子が同じ文字列になったときの扱い。同じ名前空間とするか区別するか。`OCL-39` の検査（#2137）との関係もある。決めつけない。

## 導出（決定的）

- 同じ（本人, sector）と同じ鍵からは常に同じ値が出る。ログインごと・認証セッションごとの値（乱数・時刻）を入力に入れない（`CLM-6`）。
- 入力の符号化は曖昧さを無くす。各要素の長さを前置きし、用途を示す領域の語を付ける。（本人, sector）の組どうしが衝突せず、同じ鍵を使う `sid` の導出（`TASK-335`。`TASK-334` は `sub` と `sid` に同じ鍵を使う前提）とも値が混ざらない。領域の語の文字列は提案で、ここでは決めない。
- 出力の形の案: HMAC-SHA-256 の 32 バイトをパディングなしの base64url（43 文字）にする。符号化は既存の `crate::dpop::base64url::encode` を使う。43 文字は `CLM-4` では PoC の観測値で要件ではなく、導き方の規定は検討中の `CLM-9`（`TASK-331`）にある。したがって案であり、`CLM-9` を満たしたとは書かない。
- `sub` が内部の本人 ID と一致しないことは導出の性質から言えるが、数える試験は `CLM-5`（`TASK-332`）が持つ。
- この部品は、まだ導いていない新しい組の初回の導出にだけ使う（`D-2026-10-23-5`）。保存の契約は `TASK-707`（`AUDB-72`）、保存つきの取得に通す作業は `TASK-708`、接続点の記録は #477。

## 鍵の扱い

- 暗号は自作しない（`DPOL-4`・`DPOL-47`・`LIB-21`）。鍵つきの MAC は、既存の `Sha256Port`・`Es256SignPort` と同じ形で口として受ける案にする。
- 鍵の材料は口の実装が持ち、core に渡さない。既定の実装・feature による迂回は置かない（`HOST-23`）。
- 失敗は拒否に倒す。鍵が無い、または口が失敗したときは発行しない。プロセスごとの乱数の鍵で代わりに導く道は作らない（PoC-10 で不一致になった形。`CLM-11`）。失敗は種別だけを運び、値や原因の細目は運ばない。
- 鍵を表す型を作る場合は秘密値の型（`fandhe-auth-secret`）に入れ、`Debug` は固定の表示にする（`SECR-11`・`SECR-16`）。バイト列の秘密値の型が要るかは人に伺う（`SECR-31`）。
- 保存した対応を外へ返す口は作らない（`CLM-41`・`CLM-42`・`AUDB-72`）。
- 導出の鍵の、インスタンス間の共有は `TASK-334`（`CLM-11`・`CLM-15`・`AVLB-28`）が持つ。鍵の回転・喪失の試験は `TASK-709`、鍵の更新の手順は `TASK-509`（`SECR-9`）。

## 確かめたこと

| 確かめたこと | 見た場所 | 結果 |
| --- | --- | --- |
| 本人 ID の型の形 | `crates/core/src/db_contract/principal.rs` | `PrincipalId(Vec<u8>)`。空は作れず `Debug` は値を出さない |
| sector 欄が必須か | `crates/core/src/client_registry.rs` | 必須。「持たない」場合は型で表せない（#472 へ） |
| 本番の HMAC・SHA-256 の依存 | `crates/core/Cargo.toml` | `ring` は dev 依存だけで、本番の MAC の採用は未決（下の未決） |
| 鍵の材料の口 | `crates/core/src/secret_provider.rs` | 範囲が未決（G6。`D-2026-11-21-12`）として置いていない |
| 用途を限った鍵の口の先例 | `crates/core/src/dpop/nonce_key.rs` | `NonceKeyProvider` がある |
| 口で受ける暗号処理の先例 | `crates/core/src/dpop/thumbprint.rs`・`crates/core/src/es256_sign.rs` | `Sha256Port`・`Es256SignPort` がある |
| base64url の符号化 | `crates/core/src/dpop/base64url.rs` | `encode` がある |

## 未決（提案のまま。人に伺う）

- 鍵の材料の口の範囲（G6・`D-2026-11-21-12`）。用途を `sub`・`sid` の導出に限る口にするか。
- 本番で使う MAC の crate（`DPOL-10`・`DPOL-11`）。core への本番の依存を足すかは毎回伺う。
- バイト列の秘密値の型（`SECR-31`）。
- module の置き場と名前（`LIB-15`。core の中に閉じて置く案）。
- 上の入力の節の、みなしの名前空間の論点。
- 試験用の口の代替は、dev 依存の HMAC で作る案（4/8 以降。本番の依存の木に入れない）。

## 段ごとの受け先

| 段 | issue | 範囲 |
| --- | --- | --- |
| 2/8 | #472 | sector のみなし規則を含む導出部品 |
| 3/8 | #473 | `sub` の形式条件の検査 |
| 4/8 | #474 | 3 クライアント × 1,000 件の発行の試験 |
| 5/8 | #475 | ログインをまたいだ安定性の試験 |
| 6/8 | #476 | SSO のブラウザ E2E |
| 7/8 | #477 | 保存つきの取得との接続点の記録 |
| 8/8 | #478 | 導出の試験をまとめて流す |

範囲外: `TASK-331`（sector 単位・上限）、`TASK-332`、`TASK-334`、`TASK-335`、`TASK-707`〜`TASK-709`。

## 判定

- 判定: （人が記入する）

## 2/8 の記録（#472）

- 基準: `origin/main` の `7800d295`、`docs/spec` の pin は `fbc28b71`。
- 登録の sector の欄を `Option<SectorId>` にした。表現だけで、必須か任意かは #420 と人が決める。
- 解決の置き場は `crates/core/src/access_claims/sub.rs` の `SubjectSector::of`（登録の値か、`client_id` によるみなし）。登録の module は値の入れ物のままにした。
- 導出は `derive_sub`。MAC は `SubMacPort`（HMAC-SHA-256 を口で受ける。既定の実装なし）。入力は、長さ（u32 BE）を前に付けた 4 部分で、用途の語・区分の 1 バイト・本人のバイト列・sector の文字列の順。
- 用途の語 `fandhe-auth/sub/v1` と区分のバイト（登録=`0x01`、みなし=`0x02`）は〔提案〕で、値は未決。
- みなしの名前空間（〔提案〕）: みなしの `client_id` と別のクライアントの登録の sector が同じ文字列でも区別する。同じにすると別の単位のクライアントの間で本人を結び付けられ、`CLM-7` の期待に反する向きに倒れるため。`CLM-9`・`AUDB-72` の「`client_id` を sector の識別子とみなす」をどちらの名前空間と読むか（`OCL-39`・#2137 との関係を含む）は人が決める。
- TASK-707 に渡す事項: 保存の組の鍵にも同じ区別が要る。文字列だけで引くと、保存の段で同じ行に畳まれる。
- 空の sector は `InvalidInput` で拒否し、口を呼ばない（安全側の追加）。口の失敗は `Unavailable` で、代わりの鍵では導かない（`CLM-11`）。
- `sid` の口（#7078 の `SidMacPort`）と口が 2 つになる。同じ鍵（TASK-334）なので、1 つにまとめるかは後続で人が決める。

| 確かめたこと | 試験 | 結果 |
| --- | --- | --- |
| 空でない・ASCII・43 文字・base64url | `clm4_sub_is_present_nonempty_ascii_43_char_base64url` | 〔モック〕合格 |
| 同じ組は同じ値 | `clm6_same_principal_same_sector_is_deterministic` | 〔モック〕合格 |
| みなし 3 クライアントで値が異なる | `clm7_three_deemed_clients_get_distinct_subs` | 〔モック〕合格 |
| 名前空間の区別（〔提案〕） | `deemed_client_id_and_registered_sector_with_same_string_differ` | 〔モック〕合格 |
| 口の失敗・空の sector・`Debug` | `port_failure_is_unavailable_and_yields_no_value` ほか | 〔モック〕合格 |
| 登録からの解決 | `client_registry::tests::clm7_*` | 〔モック〕合格 |

判定: （人が記入する）

## 3/8 の記録（#473）

- 基準: `origin/main` の `4b60442a`、`docs/spec` の pin は `fbc28b71`。
- 置き場は `crates/core/src/access_claims/sub/format.rs`（仮称。`LIB-15` の確認待ち。crate 内のみ）。型は `SubLengthLimit`・`SubFormatViolation`、関数は `check_sub_format`。
- 検査の順は 存在 → 空 → ASCII → 長さ。最初の違反を返す。上限と同じ長さは受理する。ASCII を確かめた後に比べるので、文字数とバイト数は一致する。
- 上限は呼び出し側から受け、本体に値・定数・`Default` を置かない（`A-2026-10-15-7`）。0 は作れない（安全側の追加）。違反の種別は値・長さ・上限を運ばない（`SECR-23`・`AGCR-27`）。
- 任意の `sub` 文字列に当てられる形にした（保存した値にも使う。`D-2026-10-23-5`）。#474 はこれを発行した `sub` に当てて違反を数える。
- 未決（人に伺う）: 発行の経路への結線と、上限を誰がどの設定で渡すか。ASCII の制御文字・空白を追加で拒否するか。上限 0 の拒否の可否。base64url の文字種は `CLM-9`・TASK-331。

| 確かめたこと | 試験 | 結果 |
| --- | --- | --- |
| 自分の長さで受理・長さ-1 で拒否 | `clm4_derived_sub_passes_at_its_own_length_and_fails_below` | 〔モック〕合格 |
| 存在・空・ASCII | `clm4_absent_empty_and_non_ascii_are_rejected` | 〔モック〕合格 |
| 違反の優先順 | `clm4_violations_are_reported_in_fixed_order` | 〔モック〕合格 |
| 上限 0・文字種・`Debug` | `zero_limit_is_not_constructible` ほか | 〔モック〕合格 |
| 3 クライアントの導出値 | `clm4_three_deemed_clients_all_pass_at_derived_length` | 〔モック〕合格 |

判定: （人が記入する）

## 4/8 の記録（#474）

- 基準: `origin/main` の `a11e9438`、`docs/spec` の pin は `fbc28b71`。
- 置き場は `crates/core/src/access_claims/sub/issuance_tests.rs`（試験のみ。仮称。`LIB-15` の確認待ち）。3 クライアント × 1,000 件を `derive_sub` → `AccessTokenClaims::from_draft` で発行し、`check_sub_format` を当てる。
- 数えたもの: 形式条件の違反、クライアントごとの `sub` の異なる値、クライアント間で一致する `sub`。`iat`・`exp`・`jti` は回ごとに変える。本人は毎回同じバイト列から作り直す。
- 試験の口 `RingSubMac` は `ring` の HMAC-SHA-256（dev 依存のみ。本番の依存の木に入れない）。鍵は実行時の乱数で、source に置かない。`Debug` は固定の文字列。
- 上限（255）は試験の中だけの仮の値で、自社 RP の値ではない（`A-2026-10-15-7`）。発行の経路への結線と、上限の渡し方は未決のまま（人に伺う）。
- 範囲外: 20 回のログイン・復旧の前後（#475）、ブラウザ E2E（#476）、保存つきの取得（#477。`D-2026-10-23-5`）、`CLM-9`（TASK-331）、鍵の共有（TASK-334）。

| 確かめたこと | 試験 | 結果 |
| --- | --- | --- |
| 違反 0・各クライアントで異なる値 1・クライアント間の一致 0 | `clm4_6_7_three_clients_by_1000_issuances` | 〔モック〕合格 |
| 一致を数えられる（陰性対照） | `clm7_counter_detects_shared_sub_with_constant_port` | 〔モック〕合格 |
| 異なる値を数えられる（陰性対照） | `clm6_counter_detects_varying_sub_with_per_call_port` | 〔モック〕合格 |
| 違反を数えられる（陰性対照） | `clm4_counter_detects_violations_below_derived_length` | 〔モック〕合格 |
| 口の `Debug` が鍵を出さない | `ring_sub_mac_debug_does_not_show_key` | 〔モック〕合格 |

判定: （人が記入する）

## 5/8 の記録（#475）

- 基準（記録時点）: `origin/main` の `f5627712`、`docs/spec` の pin は `fbc28b71`。
- 置き場は `crates/core/src/access_claims/sub/stability_tests.rs`（試験のみ。仮称。`LIB-15` の確認待ち）。
- ログインごとに認証セッション ID（乱数）・`sid`・`auth_time`・認証イベント ID を変え、`iat`・`exp`・`jti` は発行ごとに変える。本人は毎回同じバイト列から作り直す。1 つの口（1 鍵）を全ログインと復旧の前後で共有する。
- 20 ログイン × 50 件（1 クライアント 1,000 件）の割り方は試験の選択で、要件の値ではない。上限 255 も試験だけの仮の値（`A-2026-10-15-7`）。
- 復旧は `db_contract` の型（`RecoveryStart`・`RecoveryCompletion`）の上の模擬で、復旧の流れを実行していない。本人 ID の不変は `LIFE-57`、保存つきの流し直しは TASK-708、再起動・複数インスタンスは TASK-334 が持つ。
- 範囲外: ブラウザ E2E（#476）、保存つきの取得（#477）、`CLM-9`（TASK-331）。発行の経路への結線と上限の渡し方は未決のまま（人に伺う）。
- 未決（人に伺う）: 型の上の模擬で「コードによる復旧の前後」の試験として足りるか。

| 確かめたこと | 試験 | 結果 |
| --- | --- | --- |
| 20 ログインで各クライアントの異なる値 1・クライアント間の一致 0 | `clm6_twenty_logins_yield_one_distinct_sub_per_client` | 〔モック〕合格 |
| 復旧の前後で不一致 0・クライアント間の一致 0 | `clm6_sub_unchanged_across_code_recovery` | 〔モック〕合格 |
| 異なる値を数えられる（陰性対照） | `clm6_counter_detects_per_call_variation` | 〔モック〕合格 |
| 復旧での本人の取り違えを数えられる（陰性対照） | `clm6_counter_detects_principal_change_on_recovery` | 〔モック〕合格 |
| 一致を数えられる（陰性対照） | `clm7_counter_detects_shared_sub_with_constant_port` | 〔モック〕合格 |

判定: （人が記入する）

## 6/8 の記録（#476）

- 基準（記録時点）: `origin/main` の `fe55498e`、`docs/spec` の pin は `fbc28b71`。
- 段階 A（経路の確認）。置き場は `crates/e2e-harness/tests/support/sso_host.rs`（試験コードの中だけ。公開 API にしない。仮称）と、`chrome_sso_sub_sid`・`firefox_sso_sub_sid`（`#[ignore]`。`make e2e-chrome`・`make e2e-firefox`）、ブラウザなしの `sso_host`（`make test`）。
- 受付は OP・Service-A・Service-B の 3 役を loopback に立てる。ログインは passkey を使わないボタン 1 つの form（passkey は TASK-11）。A・B は sector を持たない別々の `client_id`（仮の試験値）。
- **`sub`・`sid` は本体の導出（`derive_sub`・`sid`）ではなく、試験側の供給関数が（OP のセッション, `client_id`）の組ごとに作る乱数**。受け入れ条件 1 の「`sub`・`sid` が異なる」と `CLM-7` の合格には数えない。
- 数えたもの（1 回ごと。値は出さない）: ログイン画面の表示 1・ログインの送信 1（A のみ）、B の発行が A と同じ OP のセッションから出た、`sub`・`sid` の A・B 間の一致 0、`state` の不一致 0、コード再使用の拒否は別の試験（`sso_host` の引き換えの試験）で確かめる（1 回ごとの数えには入れない）。各回は新しい受付と新しいブラウザのセッションで、3 回流してから 3/3 で判定する。
- 陰性対照（ブラウザなし）: クライアントを無視する供給で一致を 1 と数えられる／Cookie なしの B で追加のログインを数えられる。ほかに `redirect_uri` の完全一致・`state`・コードの 1 回限りと発行先の拘束・Host・Origin を確かめる。
- セッション値・コード・state・供給の入出力は `SecretString` で持ち、`expose()` は比較と URL・Cookie の組み立ての直前だけ。OP の Cookie は `__Host-op_sid`（`Secure`・`HttpOnly`・`Path=/`、Domain なし）。セッション依存の応答に `Vary: Cookie` を付ける。ログイン画面の `form-action` は `'self'` のまま、送信の応答は 200 の meta refresh でサービスへ渡す（form 送信の応答の 302 を使わない）。
- `Referrer-Policy` は全応答で `no-referrer` のまま（`CSRF-32`。例外なし）。ログインの送信は同一 origin の script（`/login.js`）が fetch の要求単位の `referrerPolicy: same-origin` で行い、`Origin` を付ける（`CSRF-1` の完全一致）。CSP は `connect-src 'self'` だけを足す。form 送信（no-referrer だと `Origin: null`）は使わない。
- Cookie は loopback でポートをまたいで共有されるため、サービス役は Cookie を読まず、出さない（B の追加のログイン 0 回は OP の Cookie だけで成り立つ）。OP とサービス役の host を分ける形は未実施。
- 実行: Chrome（chromedriver と Chromium）で `1 passed`（3/3）を 3 回確認。Firefox は geckodriver と Firefox が無い環境のため **未検証**（`make e2e-firefox` を人が流す）。結果は〔仮想〕で、実機・Safari に数えない。
- 未決（人に伺う）: 段階 B（本物の導出値での SSO の E2E）。導出の部品の公開の形（`LIB-15`）、`e2e-harness` から core への辺の許可表への追加、発行の経路への結線と上限の渡し方。
- 範囲外: 保存つきの取得（#477）、`CLM-9`（TASK-331）、鍵の共有（TASK-334）、本番の自社 RP での受理（TASK-106）。

判定: （人が記入する）

## 7/8 の記録（#477）

- 基準（記録時点）: `origin/main` の `9dbdb64a`、`docs/spec` の pin は `6a17f406`。
- 書いた接続点: `crates/core/src/access_claims/sub.rs` のモジュールの doc と `derive_sub` の doc。組の初回の導出にだけ使い、以後の発行は保存した値を使う（`D-2026-10-23-5`・`CLM-41`・`AUDB-72`）。初回だけ呼ぶことはこの部品では強制しない。
- 引き継ぐ事項（コードは足していない）:
  - TASK-707（#1080）へ: 保存の組の鍵は（本人, sector）にする。登録の sector と `client_id` のみなしを区別する区分（2/8 の〔提案〕）を鍵にも残さないと、同じ文字列が同じ行に畳まれる。区別の最終の決定は人が行う。
  - TASK-707・TASK-708 へ: 発行する `sub` は導いた候補ではなく、保存された値（先に書かれた値）にする。`derive_sub` の出力は保存の操作に渡す候補として扱う。
  - TASK-708（#4478）へ: 保存から読んだ値をどの型で持つかは未決（人に伺う。`DerivedSub` を作れるのは `derive_sub` だけ）。`check_sub_format` は保存した値にも当てられる（3/8）。発行の経路への結線と上限の渡し方は未決のまま。4/8・5/8 の試験を保存つきの取得で流し直すのも TASK-708 の範囲。
  - TASK-709（#4783）へ: 鍵を替えても既存の組は保存した値を使い、新しい組だけを導く。この部品の側の前提は、鍵の口（`SubMacPort`）を替えれば新しい組の値が変わることまで。試験は TASK-709。
- 注記: `CLM-4`・`CLM-6`・`CLM-7` の確定の範囲は保存した値を使う形を含まない。保存の形は検討中の `CLM-9`・`CLM-41`・`AUDB-72` の側にあり、これらの行を満たしたとは書かない（ACPT-7）。置き場・名前は仮称（`LIB-15`）。

| 確かめたこと | 見た場所 | 結果 |
| --- | --- | --- |
| 導出部品を初回の導出にだけ使う旨がコメントにある | `sub.rs` のモジュールの doc（4〜5 行目）・`derive_sub` の doc | 〔資料〕コメントあり |
| TASK-707・TASK-708・TASK-709 への参照がある | `sub.rs` のモジュールの doc（5 行目） | 〔資料〕コメントあり |

判定: （人が記入する）

## 8/8 の記録（#478）

- 基準（記録時点）: `origin/main` の `93bccded`、`docs/spec` の pin は `6a17f406`。2026-12-19 に新しく流した結果で、前の段の値は流用していない。
- この節は Claude の再実行の記録で、判定ではない（ACPT-7・CG-2）。`CLM-4`・`CLM-6`・`CLM-7` を満たした・確定したとは書かない。値（鍵・`sub`・`sid`・セッション）は出さず、数だけを書く。

| 段 | 試験（コマンド） | 結果（出力の値。終了コード） | 印 |
| --- | --- | --- | --- |
| 2/8〜5/8 | `cargo test -p fandhe-auth-core --locked access_claims::sub` | 27 passed; 0 failed（`#[test]` の数 10＋7＋5＋5 と一致。0） | 〔モック〕 |
| 2/8 | `cargo test -p fandhe-auth-core --locked client_registry::tests::clm7_` | 2 passed; 0 failed（0） | 〔モック〕 |
| 6/8 | `cargo test -p fandhe-auth-e2e-harness --locked --test sso_host`（ブラウザなし） | 7 passed; 0 failed（0） | 〔モック〕 |
| 6/8 | `make e2e-chrome` の `chrome_sso_sub_sid`（3 回） | 各回 `1 passed; 0 failed`（0・0・0）。他の Chrome の E2E も各回 failed 0 | 〔仮想〕 |
| 6/8 | `make e2e-firefox` | 実行できず（geckodriver・Firefox が PATH に無い。make は非 0 で終了） | **未検証** |
| — | `make check` | 終了コード 0（新規に実行。指摘 0 件） | — |

- 4/8・5/8 の上限 255 は試験の中だけの仮の値で、自社 RP の値ではない（`A-2026-10-15-7`）。
- 限界: 〔仮想〕の E2E の `sub`・`sid` は本体の導出（`derive_sub`・`sid`）ではなく試験側の乱数で、`CLM-7` の合格には数えない。Firefox は未検証（`make e2e-firefox` を人が流す）。Safari・実機に数えない。
- 未決のまま: 発行の経路への結線・上限の渡し方、段階 B（本物の導出値での SSO の E2E）、`LIB-15` の置き場。保存つきの形（`D-2026-10-23-5`・`TASK-707`〜`TASK-709`）、`TASK-331`・`TASK-332`・`TASK-334`・`TASK-335`、`TASK-106` は範囲外。
- 人に伺う: 受け入れ条件の「仮想の印」と、2/8〜5/8 の試験の元の印（〔モック〕）が合わない点。ここでは試験ごとに元の印のままにした。
- 利用者が行うこと（材料）: 合否の判定、#478・#470 の閉じ方、`CLM-4`・`CLM-6`・`CLM-7` の根拠欄への記録の要否、Firefox の実行。

判定: （人が記入する）

2026-12-31 追記（#1300）: 「用途を限った鍵の口の先例」の `dpop/nonce_key.rs` は無くなり、`dpop/nonce_mac.rs`（計算を頼む口）になった（`docs/records/task-429-dpop-nonce.md`）。上の表は記録した時点のもので、書き換えない。
