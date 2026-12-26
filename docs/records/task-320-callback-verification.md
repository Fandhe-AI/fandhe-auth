# TASK-320 認可コードフローの開始とコールバックの照合の記録

RP 向け crate（`fandhe-auth-client`）の `TASK-320` の段ごとの記録。段ごとの節を各 issue が追記する。
判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。文書と試験があることを、満たしたことと読まない（`CG-2`）。
規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）にも、`LIB-15` の判定の記録にも当たらない。
spec の本文は写さず ID で引く。型・module・関数の名前は仮称で、公開 API ではない。

## 1/8 開始の処理（#1166）

本文は `t320-authz-start.md` の同名の節へ原文のまま移した。

## 2/8 コールバックの state・nonce・code_verifier の照合（#1167）

根拠の ID: `OCL-47`（模擬の範囲で確定）、`OCL-59` の (a)・`OCL-55`（検討中）、`LIB-16`、`DPOL-4`・`DPOL-47`、`SECR-10`・`SECR-11`・`SECR-30`。
どの行も満たしたとは言わない（`ACPT-7`）。

### 読み（Claude の読み・案。決定ではない）

- `state`: コールバックの値と開始時の値を RP が比べる。不一致・欠落は、交換も ID トークンの検証も呼ばずに拒む。
- `code_verifier`: RP は比較できない。開始時の値だけを交換の要求に載せ、利用側から受ける引数は置かない。Provider の拒否はコールバックの拒否にする。
- `nonce`: 段の鎖を通った `AcceptedClaims` の `nonce` と比べる。無い・文字列でない・違う、は不一致。
- 比較は、長さ、`Sha256Port` のダイジェスト、値の順に行う。値の直接の比較はダイジェストが一致した後だけで、結果は SHA-256 の実装に頼らない。
  定数時間比較は自作せず、時間差は測っていない。定数時間とは主張しない。
- 着手時の案はダイジェストの一致だけで判定し値を直接比べない形だったが、呼び出し側が渡す SHA-256 に結果を委ねないために値の比較を足した。
- `authz-request-url-state-nonce-exception.md` の停止条件の Claude の案「`state`・`nonce` を呼び出し側から受ける口を置く変更は止める」は、
  開始で使う値の注入を指すと読んだ。コールバックの `state` は比較の相手として受けるだけで当たらないと読んだ。この段は URL を作らず、例外は広げない。
- 交換の送り先は、検査済みのメタデータの `token_endpoint`（`https`・userinfo と query と fragment なし）に固定した。
- 戻り値の `PartiallyMatched` は `iss` パラメータと `at_hash` が未照合で、セッションの発行の根拠にしない。
- 走査 `HAPR-9`（`crates/core/tests/free_text_judgement_scan.rs`）の外部の型の表に、口の trait `IdTokenVerifyPort`
  （文字列を運ばない port）を 1 行足した。他の口と同じ分類で、判定の規則は変えていない。

### 足した試験（全て偽の口〔モック〕）

- `authorization_start/callback/tests.rs`: 全て一致、`state` の不一致 5 通り、`code` の欠落、別の要求の `code_verifier`、交換の不通、
  ID トークンの拒否の理由、`nonce` の不一致 5 通り、2 つの要求の入れ替え、壊れた SHA-256、`Debug`。
- `authorization_start/tests.rs`: 安全でない `token_endpoint` の拒否。
- 走査 D7（照合の型・口が公開の口に出ない）・D8（比較と口の呼び出しが `callback.rs` の各 1 件）と陽性対照。D6 の対象は 4 ファイル。

### 変異の確認（作業ツリーで一時的に入れて戻した）

- `state` の比較を外すと `state_mismatch_stops_before_any_port`・`values_cannot_be_swapped_between_requests` が落ちた。
- `nonce` の比較を外すと `nonce_mismatch_is_rejected` が落ちた。
- `code_verifier` を固定値にすると `code_verifier_of_another_request_is_rejected_by_the_provider` と開始の試験 3 件が落ちた。
- 値の直接の比較を外すと `a_broken_sha256_port_does_not_make_values_match` が落ちた。
- 検証の口に渡す `client_id` を `redirect_uri` に取り違えると、`matching_callback_passes_and_calls_each_port_once` ほか 4 件が落ちた
  （偽の検証部は、クレームを固定の設定値、期待値を渡された引数にする）。
- `CallbackParams` を `pub` にすると D7 が落ちた。口の trait を `pub` にする変異は、非公開の型を含むためコンパイルできなかった（試験は実行されていない）。

### 限界

- 本物の SHA-256・署名・Provider との相互運用は確かめていない。口の義務（POST の本文・TLS・期待値の使い方・種別）は型では保証できない。
- D7・D8 は語と呼び出しの形の走査で、別の書き方は見つけない。人のレビュー（`TASK-83`）の代わりにならない。
- この段の専用の監査エージェント（`security-auditor`）による監査は、2026-12-22 の時点で実行していない（PR 作成後も未実行で、
  行ったのは自己点検だけ）。人のセキュリティレビュー（`TASK-83`）の代わりにならない。実行したら、日付と結果をこの節に追記する。

### 範囲外

- `iss` パラメータと `at_hash`（#1168）、ID トークンの検証の本体と方針の組み立て（#1169）、件数の試験（#1170・#1171）、拒否の記録（#1172）、結果の整理（#1173）。
- `state` の一度だけの使用（`TASK-321`）、保存と Cookie（`TASK-538`）、クライアント認証（`TASK-323`）、口の本番の実装とメタデータの解析（`TASK-685`・`TASK-672`）、公開 API 化。

### 人が確かめる点

- `code_verifier` の「照合」の読み。
- 比較の方法と、client にも `subtle` を足すか（足すには承認が要る）。
- Provider の拒否は `code_verifier` の不一致以外でも起きうる。RP 側では原因を区別しない（`OCL-55` の区別は 7/8）。
- 重複したパラメータと `error` 応答を、crate と利用側のどちらで扱うか。
- `complete` は成否によらず `PendingAuthorization` を消費する。偽のコールバックで保存した値が使えなくならない扱いは、保存の設計（`TASK-538`・`TASK-321`）で確かめる。
- `token_endpoint` の host は発行者と違ってもよい（行に明記は無い）。
- 型・モジュール・区分の名前と置き場。
- `HAPR-9` の走査の外部の型の表に足した `IdTokenVerifyPort` の分類（文字列を運ばない）。分類の判定は人が行う。

判定者:
判定日:
結果:

## 3/8 コールバックの iss パラメータと at_hash の照合（#1168）

根拠の ID: `OCL-47`・`OCL-48`（確定。範囲は PoC の模擬）、`OCL-55`・`OCL-59` の (a)（検討中）、`OPRV-6`・`OPRV-38`、`LIB-16`、
`DPOL-4`・`DPOL-47`、`SECR-10`・`SECR-11`・`SECR-30`。どの行も満たしたとは言わない（`ACPT-7`）。2/8 の節の「`iss` と `at_hash` は未照合」は、記録した時点の状態。

### 読み（Claude の読み・案。決定ではない）

- `iss` パラメータ（RFC 9207）は `state` の照合の直後、`code` を読む前に、開始時の発行者とバイト列の完全一致で比べる。正規化しない。
  合わなければ交換も ID トークンの検証も呼ばない。
- 欠落はメタデータの広告を見ずに拒否し、照合を外す設定は置かない。空文字は不一致に数える。欠落と不一致は別の区分にする。
- `at_hash` は検証を通ったクレームだけから読み、アクセストークンの SHA-256 の左 16 バイトのパディングなし base64url と比べる。
  欠落も拒否する（認可コードフローの OIDC Core では任意だが、この段では必須）。`TokenKind::Id` の必須クレームの集合は変えていない。
- 許可する署名方式（ES256・RS256）はどちらも SHA-256 なので、方式で分岐しない。方式を足すときは見直しが要る。
- `PartiallyMatched` は ID トークンの検証の本体が未結線のため、引き続きセッションの発行の根拠にしない。

### 足した試験（`authorization_start/callback/tests.rs`。全て偽の口〔モック〕）

- `iss` の欠落と不一致 5 通り（別の発行者、末尾の `/`、大文字、末尾の 1 文字の追加、空文字）。`code` の有無の両方で、交換と検証は 0 回。
- `state` と `iss` がともに不正なら `state` の拒否が先。
- `at_hash` の欠落と不一致 7 通り（別のトークンの値、ダイジェスト全体、右半分、末尾の `==`、末尾の 1 文字違い、空文字、整数）。
- `at_hash` の長さと左半分の一致。正常系と `Debug` の試験に `iss`・`at_hash` を足した。
- 走査 D8 の表に `iss` と `at_hash` の呼び出し（`callback.rs` の各 1 件）と陽性・陰性対照を足した。

### 変異の確認（作業ツリーで一時的に入れて戻した）

- `iss` の比較を外す・欠落を許すと、`iss_parameter_missing_or_mismatch_stops_before_any_port` と D8 が落ちた。
- `iss` の照合を交換の後へ移すと、同じ試験が落ちた。
- `at_hash` の比較を外す・欠落を許すと、`at_hash_missing_or_mismatch_is_rejected` が落ちた。
- 右半分・ダイジェスト全体に変えると、`at_hash` の試験 2 件、正常系、`Debug` の試験が落ちた。

### 限界

- 本物の SHA-256・署名・Provider では確かめていない。`OCL-48` の 100 回の試験は #1170、6 種の不一致の各 10 件は #1171、拒否の記録は #1172。
- `at_hash` の判定は `Sha256Port` の実装の正しさに頼る。`state`・`nonce` と違い値を直接比べられないので、壊れた口では不一致が通りうる。
- `iss` と `at_hash` の比較は定数時間ではない。`iss` は公開の値、`at_hash` は検証を通った ID トークンの値で、推測して試す相手ではないと読んだ。
- 専用の監査エージェント（`security-auditor`）による監査は実行していない。行ったのは実装者の自己点検だけで、
  人のセキュリティレビュー（`TASK-83`）の代わりにならない。実行したら、日付と結果をこの節に追記する。

### 範囲外

- ID トークンの検証の本体の結線（#1169）、件数の試験（#1170・#1171）、拒否の記録（#1172）、結果の整理（#1173）。
- 重複した `iss` パラメータと、`error` 応答（その `iss` の照合を含む。`OPRV-71`）の扱い。

### 人が確かめる点

- `iss` の欠落をメタデータによらず拒否すること、空の `iss` を不一致に数えること、欠落と不一致を分けること。
- `at_hash` を必須にすること。
- `at_hash` が `Sha256Port` の正しさに頼ることと、`OCL-59` の (a) の関係（本番の口は `TASK-685` など）。
- 区分と関数の名前（仮称）。

判定者:
判定日:
結果:

## 4/8 ID トークンの検証の組み込み（#1169）

根拠の ID: `OCL-47`（模擬の範囲で確定）、`OCL-54`・`OCL-55`・`OCL-59`（検討中）、`SIGN-5`・`SIGN-16`・`SIGN-17`・`SIGN-45`・`SIGN-47`・`SIGN-50`、
`LIB-16`、`DPOL-4`・`DPOL-28`・`DPOL-47`、`HOST-23`、`SECR-10`・`SECR-11`・`SECR-30`。どの行も満たしたとは言わない（`ACPT-7`）。

検証部（`thin_verifier/id_token.rs` の `IdTokenVerifier`）が、薄い検証部の段と JWKS の取り直しをつなぎ、口 `IdTokenVerifyPort` を実装する。

### 読み（Claude の読み・案。決定ではない）

- `TASK-322` の設定を前提にする（#1169 の受け入れ条件。Claude の読み）: 方針は `VerifierPolicy::new` だけで作り、空の許可リストは拒否、
  `typ` は `TokenKind::Id` に固定する。`issuer`・`client_id`・登録の署名方式は呼び出し側から受け、discovery から導かない。
  文字列の設定から方式を作る経路は `TASK-324`。
- 許可する署名方式は登録の 1 つだけを受ける（`SIGN-5` の読み）。署名の口の方式が違えば作らない。長さの上限は呼び出し側の必須の引数で、値は置かない。
- 作成時と違う `issuer`・`client_id` は、どの口も呼ばずに `IssMismatch`・`AudMismatch` にする（別の発行者の鍵で検証しないため）。
- 時刻が得られないときは `Expired` にする。
- 署名の対象と署名は crate が提示されたトークンから切り出し、解析の口には作らせない。
- `nonce` の照合は 2/8 のまま `complete` が行う。
- `nbf` は任意のクレームで、あるなら整数の秒に限り `now < nbf` を `not_yet_valid` で拒む（許容 0。core の `jws_verify` に揃える。
  `SIGN-16` は検討中で、満たしたとは言わない）。薄い検証部の `check_claims` に置くので、アクセストークンと `logout_token` にも当たる。
- ID トークンの `aud` は `client_id` 以外の要素を拒む。信頼する追加の `aud` の設定は無いため（OIDC Core 3.1.3.7 の安全側の読み）。
  `azp` はあれば `client_id` との一致を求め、`aud` が複数要素なら必須にする。拒否は `AudMismatch`。この `aud`・`azp` の扱いでは、アクセストークンと `logout_token` の判定は変えていない。

### 足した試験（全て偽の口〔モック〕）

- `thin_verifier/tests/id_token.rs`: 作れない設定、ES256・RS256 の受理、署名の口に渡る文字列、拒否の理由の表と署名の口の回数、
  `max_stale`、時刻の不明、知らない `kid` だけが取り直しを促すこと、期待値の取り違え、`Debug`。
- 同じファイルの `untrusted_audiences_and_authorized_parties_are_rejected`: `aud` と `azp` の組の受理と拒否。
- `nbf`: 同じファイルの拒否の表（未来・整数でない値・`exp` が先）と `a_not_before_up_to_now_is_accepted`、
  `thin_verifier/tests.rs` の `nbf_is_checked_for_every_kind`（3 種別）。
- `authorization_start/callback/tests/id_token_wiring.rs`: 本物の `IdTokenVerifier` を `complete` に渡し、受理、拒否の理由、`nonce`、署名と `nonce` の順。
- 偽の口は `thin_verifier/tests/id_token_fakes.rs`（2 つの試験で共有するため、`mod tests` を `cfg(test)` のまま crate 内に見せた）。

### 変異の確認（作業ツリーで一時的に入れて戻した。括弧は落ちた試験の例）

- `aud` に `redirect_uri` を渡す（結線の試験を含む 10 件）。
- `TokenKind::Id` を `Access` にする（`a_correct_token_is_accepted_for_both_algorithms` など 10 件）。
- 署名の口の拒否を捨てる（`each_defect_is_rejected_with_its_reason` など 11 件）。
- 作成時の方式の一致の検査を外す（`unusable_settings_do_not_make_a_verifier`）。
- `issuer`・`client_id` の一致の検査を外す（`different_expectations_are_rejected_before_any_port`）。
- `keys.select` を `select_key` にする（`only_an_unknown_kid_prompts_a_refetch`）。
- 時刻が得られないときに 0 を使う（`an_unknown_time_is_treated_as_expired`）。
- `aud`・`azp` の追加の検査の結果を捨てる（`untrusted_audiences_and_authorized_parties_are_rejected`）。

### 限界

- 解析・署名・時計・JWKS の取得の本番の実装は無く、実物の ID トークンは検証できない。
- 解析の口の義務（厳格な base64url・重複キー・`crit` などの拒否）は型では保証できない。
- JWKS がその発行者のものかは型で確かめられず、呼び出し側の前提になる。
- `PartiallyMatched` は、本番の口と `state` の一度だけの使用が無いため、セッションの発行の根拠にしない。
- 専用の監査エージェント（`security-auditor`）による監査は実行していない。行ったのは実装者の自己点検だけで、
  人のセキュリティレビュー（`TASK-83`）の代わりにならない。実行したら、日付と結果をこの節に追記する。
  2026-12-23 の追記: 中断した作業の引き継ぎで、実装エージェントが OWASP Top 10 の観点の自己点検を行い、直す点は見つけなかった
  （監査エージェントによる監査ではなく、上の「実行していない」は変わらない）。

### 範囲外

- 件数の試験（#1170・#1171）、拒否の記録（#1172）、結果の整理（#1173）、`state` の一度だけの使用（`TASK-321`）。
- 解析の本番の実装（`TASK-685`）、署名の本番の実装（暗号 crate の採否は人の記録待ち）、文字列の設定から方式を作る経路（`TASK-324`）、公開 API 化。
- 未来の `iat` の拒否（許容幅の扱いが未決）。今は未来の `iat` でも通る。`check_claims` の TODO は `TASK-320`（#1165）で追う。
  専用の issue は起票していない（利用者の承認が要る）。（→ 2026-12-26: #7878 で実装。`t320-results.md`）
- 信頼する追加の `aud` を受ける設定。

### 人が確かめる点

- 登録の署名方式を 1 つに限ること。
- `issuer`・`client_id` の取り違えを `IssMismatch`・`AudMismatch` に含めること（#1172 で区別が要るか）。
- `IdTokenVerifyPort` は crate 内の差し替え口として残る。公開 API にするときは外から差し替えられない形にする（`OCL-59` の (a)）。
- `TokenKind::Id` の必須・禁止のクレームは〔提案〕のまま。
- `nbf` の許容 0、区分の綴り `not_yet_valid`、アクセストークンと `logout_token` にも当てること。
- `aud` の追加の要素を全て拒むことと、`azp` の扱い。`scripts/secret-expose-list.txt` に足した 2 行（`check_sole_audience` と `ShapeChecked::decode`。`SECR-16`）。
- 型・module・区分の名前と置き場。

判定者:
判定日:
結果:

## 開始の処理の試験と走査の強化（#7501）

本文は `t320-authz-start.md` の同名の節へ原文のまま移した。

## 5/8 正常なコールバックの件数（#1170）

根拠の ID: `OCL-47`・`OCL-48`、`SECR-10`・`SECR-30`。どの行も満たしたとは言わない（`ACPT-7`）。

読み（Claude の読み・案）: 本物の `IdTokenVerifier` を通し、回ごとに開始し直して `state`・`nonce`・`code_verifier`・認可コード・アクセストークンを変える。署名方式 ES256・RS256・ES256 とクライアント名は試験の選択。

試験（`callback/tests/normal_callbacks.rs`。全て偽の口〔モック〕）。`cargo test -p fandhe-auth-client --locked` は終了コード 0（2026-12-24。230 件と 45 件が成功）:

- 3 クライアント各 100 回: `client-a`・`client-b`・`client-c` とも成功 100・拒否 0。
- `at_hash` が合う 100 回（`client-a`）: 成功 100・拒否 0。

変異の確認（一時的に入れて戻した）:

- `at_hash` を右半分にする、検証部に `client_id` の代わりに `redirect_uri` を渡す: 上の 2 件とも落ちる。
- `nonce` を固定する: 3 クライアントの試験が落ちる。交換が返す ID トークンを差し替えない: 上の 2 件とも落ちる。

限界:

- 本物の SHA-256・署名・JWKS の取得・Provider・ブラウザでは確かめていない。`OCL-47`・`OCL-48` の確定の範囲（PoC の模擬）を広げない。
- クライアントごとに 100 回とも同じ偽の ID トークン文字列で、回ごとに変わるのは解析の口が返すクレームだけ。
- 正常系だけで、不一致の拒否の証拠ではない（#1171）。`PartiallyMatched` はセッションの発行の根拠にしない。
- 2026-12-24 に AI の監査（`security-auditor`）を実行し、高 0・中 0・低 2 で、2 件とも直した。安全の確定ではない（`CG-2`）。`TASK-83` の代わりにならない。

範囲外: 不一致の件数（#1171）、拒否の記録（#1172）、結果の整理（#1173）。
人が確かめる点: 件数の数え方と、署名方式の選び。

判定者:
判定日:
結果:

## 6/8 6 種の不一致の件数（#1171）

根拠の ID: `OCL-55`（検討中。関連は `OCL-47`・`OCL-48`・`OCL-59` の (a)）、`SECR-10`・`SECR-23`・`SECR-30`。どの行も満たしたとは言わない（`ACPT-7`）。

### 読み（Claude の読み・案。決定ではない）

- 「各 10 件」は 3 クライアントのそれぞれで満たす形にした（6 種 × 10 件 × 3 = 180 件）。
- 数えるのは値はあるが合わない形で、欠落は認可応答の `iss` パラメータだけ。他の欠落・空文字の形は既存の試験が受け持つ。
- 1 件ごとに要求を 2 件開始し、1 点だけを変える。`state`・`nonce` は別の要求の値にし、`code_verifier` はコードが別の要求の `code_challenge` に結び付いた形にする。
- セッションの発行は組込み先なので、「発行されない」は照合の成立（`Ok`）が 0 件であることで数える。拒否の区分はクレームもトークンも運ばない。

### 試験（`callback/tests/mismatched_callbacks.rs`。全て偽の口〔モック〕）

2026-12-25 の `cargo test --locked -p fandhe-auth-client` は終了コード 0（232 件と 45 件が成功）。各欄は 1 クライアントあたりで、3 クライアントとも同じ。

| 不一致 | 期待する区分 | 拒否／件数 | 交換の回数（1 件） | 解析・署名の口（1 件） |
|---|---|---|---|---|
| `state` | `StateMismatch` | 10／10 | 0 | 0 |
| `iss` パラメータ | `IssParamMismatch` | 10／10 | 0 | 0 |
| `iss` パラメータの欠落 | `IssParamMissing` | 10／10 | 0 | 0 |
| `code_verifier` | `CodeExchangeRejected` | 10／10 | 1 | 0 |
| `nonce` | `NonceMismatch` | 10／10 | 1 | 各 1 |
| `at_hash` | `AtHashMismatch` | 10／10 | 1 | 各 1 |

- 陽性対照: 同じ組み立てで不一致を入れない 10 件は、3 クライアントとも全件成立。
- 不一致の側で流した要求の `state`・`nonce`・`code_challenge` は全て異なる。

### 変異の確認（作業ツリーで一時的に入れて戻した）

- `state`・`iss`・`nonce` の比較を外す、`iss` の欠落を許す、`at_hash` の不一致を通すと、それぞれ該当の種類で件数の試験が落ちた。
- 偽の `Exchange` の `code_challenge` の比較を外すと、`code_verifier` の種類で落ちた（crate に比較が無いため、試験の側の変異）。

### 限界

- 本物の SHA-256・署名・Provider・ブラウザでは確かめていない。
- `code_verifier` の不一致を見つけるのは Provider で、ここでは偽の Provider。crate について見たのは拒否を成功にしないことまで。
  `CodeExchangeRejected` は他の原因でも返る（区別は #1172）。
- 見たのは照合の成立 0 件だけで、組込み先が拒否を受けてセッションを作らないことは確かめていない。
- 専用の監査エージェント（`security-auditor`）による監査は実行していない。行ったのは実装者の OWASP Top 10 の観点の自己点検だけで、
  直す点は見つけなかった。人のセキュリティレビュー（`TASK-83`）の代わりにならない。

### 範囲外

- 拒否の理由の記録（#1172）、結果の整理と `OCL-59` との対応（#1173）、`state` の一度だけの使用（`TASK-321`）。

### 人が確かめる点

- 件数をクライアントごとに数えること、値があって合わない形だけを数えること。
- 「セッションが発行されない」を照合の成立 0 件で数える読み。

判定者:
判定日:
結果:

## 7/8 拒否の理由の記録用の綴り（#1172）

根拠の ID: `OCL-55`（検討中。関連は `OCL-47`・`OCL-48`・`OCL-59` の (a)）、`SECR-10`・`SECR-11`・`SECR-23`・`SECR-30`、`LIB-1`。どの行も満たしたとは言わない（`ACPT-7`）。

### 読み（Claude の読み・案。決定ではない）

- 「記録」は、crate が拒否ごとに値を含まない綴り（`CallbackRejected::record_label`。crate 内）を返すところまでとした。書き込み・保管は組込み先（`LIB-1`）。
- **crate は記録を自分では書かない。呼び出し元もまだ無い。**「理由が記録される」は満たしたと言わず、残りとする。
- 採らなかった案: crate が必ず呼ぶ記録の口（trait）を `complete` に渡す。組込み先との新しい契約と `HAPR-9` の型の表の追加が要る。
- 綴りは〔提案〕。戻り値は `&'static str` で、値は足せない。`IdToken` の 14 種は検証部の理由の綴りに `id_token` の接頭辞を付けた固定の綴り（`Rejection::id_token_label`）で、認可応答の `iss` パラメータの不一致と読み分ける。
- `CallbackRejected` に `Display` は足さない。応答や画面へ暗黙に出る道を作らない。

### 試験（全て偽の口〔モック〕。検証部の扱いは 6/8 と同じ）

2026-12-25 の `cargo test --locked -p fandhe-auth-client` は終了コード 0（237 件と 45 件が成功）。

- 全 23 の拒否の綴りが互いに違い、文字は `a-z`・`_`・`:` だけ（`callback/tests/rejection_labels.rs`）。
- `IdToken` の 14 種は、接頭辞の後ろが `Rejection::as_str` と同じことを照合した。列挙子を足すと対応の `match` がコンパイルで落ちる。
- 6 種の綴りは `state_mismatch`・`iss_param_mismatch`・`iss_param_missing`・`code_exchange_rejected`・`nonce_mismatch`・`at_hash_mismatch` に固定した。
- 6 種 × 10 件 × 3 クライアントで、1 件ごとの綴りが期待と合い、クライアントごとに 6 種・各 10 件。不一致なしでは綴りは 0 件。
- 同じ件で、綴りと区分の `Debug` 出力に、その回の `state`・`nonce`・`code_challenge`・`code_verifier`・認可コード・アクセストークン・`at_hash`・ID トークン・渡した `iss` が含まれない。
  区分は値を運ばない型なので、これは後の変更への回帰の備えで、組込み先の記録に秘密値が無い証拠ではない。検出側は、値を混ぜた文字列が検出されることで確かめた。
- 件数の試験は、流した `state`・`nonce`・`code_challenge`・`code_verifier`・認可コード・アクセストークン（と左半分）・`at_hash`・ID トークン・渡した `iss` がそれぞれ検出の対象に入っていることを、1 件ごとに先に確かめる。
- 共用のため、`Rejection` の全列挙を `thin_verifier/tests.rs` の定数へ移した。

### 変異の確認（作業ツリーで一時的に入れて戻した）

- `nonce` の綴りを `state` と同じにする: 23 の相違・6 種の固定・件数の試験が落ちた。
- `id_token` の接頭辞を外す: `iss` の読み分けの試験と、14 種の照合の試験が落ちた。
- `expired` と `not_yet_valid` の綴りを入れ替える: 14 種の照合の試験だけが落ちた。
- 検出の対象から認可コードを外す: 件数の試験と、不一致なしの陽性対照が落ちた。
- `nonce` と `at_hash` の綴りを入れ替える: 最初は 6 種の固定の試験だけが落ちた（件数は同じになる）。1 件ごとの照合を足した後は件数の試験も落ちた。

### 限界

- `code_exchange_rejected` は期限切れのコードなど他の原因でも返り、RP からは原因を見分けられない。
- `state`・`nonce` の欠落は不一致と同じ綴り。`issuer`・`client_id` の取り違えは `id_token:iss_mismatch`・`id_token:aud_mismatch` に含まれる。
- 組込み先が綴りを書き込むこと、書き込み先に秘密値が無いことは確かめていない。
- 2026-12-25 に `security-auditor`（AI）の一次監査を行い、高 0・中 0・低 4 で、4 件を直した。安全の確定ではなく（`CG-2`）、`TASK-83` の代わりにならない。

### 範囲外

- 結果の整理と `OCL-59` との対応（#1173）、`state` の一度だけの使用（`TASK-321`）、口の本番の実装（`TASK-685`・`TASK-672`）。
- 「理由が記録される」（`OCL-55`）の残りは #1173（8/8）で追う。整理のときに、公開 API への結線か記録の口を追う issue を決める。

### 人が確かめる点

- 「記録」の読みと、記録の口を置くか。公開するときに理由を渡す先（監査だけか、ログも含むか）。
- 綴りと接頭辞、`code_exchange_rejected` を `code_verifier` の不一致の区分とみなすこと。

判定者:
判定日:
結果:

## 8/8 試験の結果の整理（#1173）

本文はファイルの予算のため `t320-results.md` の同名の節に置いた。
