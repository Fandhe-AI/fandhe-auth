# TASK-320 認可コードフローの開始とコールバックの照合の記録

RP 向け crate（`fandhe-auth-client`）の `TASK-320` の段ごとの記録。段ごとの節を各 issue が追記する。
判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。文書と試験があることを、満たしたことと読まない（`CG-2`）。
規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）にも、`LIB-15` の判定の記録にも当たらない。
spec の本文は写さず ID で引く。型・module・関数の名前は仮称で、公開 API ではない。

## 1/8 開始の処理（#1166）

### 読み

- `OCL-47` の前提の開始側: Provider のメタデータから始め、認可要求ごとに `state`・`nonce`・`code_verifier` を新しく作る。
- `OCL-59` の (a) の土台: 3 つの値は crate が作り、呼び出し側から受ける引数は置かない。照合は 2/8 以降。
- `OCL-54`・`SIGN-6`: メタデータの型に署名方式の欄を置かない。
- HTTP・乱数・SHA-256 は crate 内の口（trait）で受け、依存は足さない。本番の実装は無い。
- 開始の URL の検査のため、`thin_verifier` の `port_ok` だけを本番の経路でも使う形に移した（開始の処理自体は呼び出し元が未結線）。
  localhost の判定と開発の入口は `cfg(test)` のままで、`DPOL-32` の例外 (iii) の範囲は変わらない。

### 足した試験（`authorization_start/tests.rs`。全て偽の口〔モック〕）

- 設定した発行者のメタデータを取る。取得の失敗、`issuer` の不一致、安全でない endpoint、`S256` なしは開始の口ができない。
- 1 つの開始の口から 100 回（試験のパラメータで要件の値ではない）作り、300 個の値が全て異なる。
- 乱数の 1〜3 回目のどの失敗でも何も返さない。
- URL の引数が各 1 回で、`code_verifier` が載らず、値に区切り文字があっても引数が増えない。
- 発行者・`redirect_uri`・authorization endpoint の host と port の形の拒否と、port の付いた値の陽性対照。
- 開発の入口で作った `http://localhost` の発行者は、開始の設定が受けない。
- 同じ 3 つの path と `redirect_uri` の query の、URL で使えない文字と壊れた `%XX` の拒否と、正しい `%XX`・使える記号の陽性対照。
- base64url の符号化（手で導ける値）、設定の拒否と陽性対照、`Debug` に値が出ないこと。
- 走査 D6（`thin_verifier/tests/derivation_scan.rs`）: 開始の本番ファイルが許可リスト・鍵の型・署名方式の欄に触れない。D1〜D5 の期待は変えていない。

### 限界

- 本物の SHA-256・乱数・Provider との相互運用は確かめていない。RFC 7636 付録 B の既知解の試験は置いていない
  （RFC の固定値を試験に置く例外は `.claude/rules/secret-values.md` の範囲に限られる）。
- 取得の口の義務（発行者の well-known だけ・TLS・リダイレクトを追わない・時間の上限・重複キー）は型では保証できない。
- D6 は語の走査で、別の名前を使う導出は見つけない。人のレビュー（`TASK-83`）の代わりにならない。
- 2026-12-22 に AI の一次監査（`security-auditor`）を 2 回流した。1 回目は高 0・中 0・低 4 で、低 3 件を直し、1 件は #7492 に切り出した。
  2 回目（`e05b9c2b` の差分全体）は、受容の記録の範囲内が高 1・低 4、範囲の外が低 3 と要確認 1。高 1 は query に載る `state`・`nonce` で、
  `authz-request-url-state-nonce-exception.md` の条件を満たすことを照合した。安全の確定ではない（`CG-2`）。

### 範囲外

- コールバックの照合・`iss`・`at_hash`・ID トークンの検証の組み込み・件数の試験（2/8 以降）。
- `state` の一度だけの使用（`TASK-321`）、保存とブラウザへの結び付け（`TASK-538`）。
- 口の本番の実装（`TASK-685`・`TASK-672`）と公開 API 化。開発の構成の localhost の結線（`DPOL-32` の人の記録の後）。

### 人が確かめる点

- 名前と置き場。
- 値の量（`state` 16・`nonce` 16・`code_verifier` 32 バイト。仮の値）。
- authorization endpoint の query を拒むことと、`S256` の広告を必須にすること（どちらも安全側の読みで、行に明記は無い）。
- URL の host は英数字とハイフンのラベルだけ、port は 1〜65535 だけを受けること（IP リテラルの角括弧・`_`・末尾のドット・空の port を拒む。RFC より狭い読み）。
- path と query の文字と `%XX` の構文は core の `url_syntax` と同じ基準にしたこと（行に明記は無い。写しのため、片方を変えるときは両方をそろえる）。
  → 2026-12-22 の注（#7492。上の文は記録した時点のもので、書き換えない）: client の写しは `crates/client/src/url_syntax.rs` の 1 か所にし、core と同一の対照表の試験で判定の一致を確かめる。判定の中身は変えていない。
- 受け入れる側の読み（拒んでいない形。行に明記は無い）: ドット区切りの IPv4 の host、`https` の `localhost`、
  path の `.`・`..` の区切り、発行者の末尾の `/`、発行者と違う host の authorization endpoint。
- D1 の期待を変えずに D6 を足した扱い。well-known の URL を crate 側で組み立てる形にする場合は D1 の表の見直しが要る。
- `state`・`nonce` が認可要求の URL の query に載ることは、利用者が 2026-12-22 に範囲を限った例外として承認した
  （`D-2026-12-22-3`・`D-2026-12-22-4` の (3)(a)。記録は `authz-request-url-state-nonce-exception.md`）。受け側の前段のログとの関係（`SECR-25`）は未決
  （`D-2026-12-22-3` の (5)(c)）。
- `code_challenge` も query に載る。RFC 7636 が認可要求の項目と定める値で、`code_verifier` の SHA-256 なので秘密値に当たらないと読んだ（Claude の読み）。
- RFC 7636 付録 B の固定値の試験を足してよいか。

判定者:
判定日:
結果:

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
  専用の issue は起票していない（利用者の承認が要る）。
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

`TASK-320` 1/8 の AI の一次監査で出た低の指摘のうち、コードと試験に触れる 4 件。本番の振る舞いは変えていない。
通っても `OCL-47`・`OCL-59`・`SECR-11` を満たしたことにならない（`ACPT-7`・`CG-2`）。

### 足した試験と走査

- `authorization_start/tests.rs`: 偽の SHA-256 を入力を復元できない値に変え、偽の乱数の埋め草を 0 から変えた。
  `code_verifier_is_not_in_the_url_in_listed_encodings` と、その陽性対照。見るのは次の形の部分一致だけで、切り詰め・逆順・他の符号化は検出しない。
  16 進の大小、元のバイト列の base64・base64url、16 進の文字列の base64url（16 進の文字列は base64 でも同じになる）。
- 走査 D9: `RequestState`・`Nonce` の `expose` の呼び出しは URL の引数の 2 箇所だけ。比較用の `digest_eq` の取り出しは D9 の対象外
  （例外は `authz-request-url-state-nonce-exception.md`、`D-2026-12-22-3`・`D-2026-12-22-4`）。
- 走査 D10: 開始の処理の 4 ファイルに、ログと標準出力への書き出しが無い。
- `RandomSource`・`Sha256Port` の doc コメントに、値を保持も記録もしない義務を足した（型では保証できない）。

### 変異の確認（作業ツリーで一時的に入れて戻した）

- `code_challenge` で SHA の結果を捨てて元のバイト列、または 16 進の文字列を base64url にすると、漏れの試験と完全一致の試験が落ちた
  （`callback.rs` 側の試験も落ちた）。元のバイト列の変異は、変更前の `authorization_start/tests.rs` では通った。
- URL の引数に `code_verifier` を足すと、漏れの試験・完全一致の試験・`configured_values_cannot_add_parameters` が落ちた。
- `start` に 3 箇所目の `state.expose()` を足すと D9 が落ちた。`state` と `nonce` の引数を入れ替えると D9 と振る舞いの試験が落ちた。
- `start` に `println!` を足すと D10 が落ちた。

### 限界

- D9 は別名の変数からの取り出しを見ない。件数の増加は `make secret-expose` が受け持つ。
- D10 は語の一致で、別名の出力の口は見えない。口（`RandomSource`・`Sha256Port` など）の実装の中の記録も見ない。
- 走査も漏れの試験も、人のセキュリティレビュー（`TASK-83`）の代わりにならない。
- 専用の監査エージェント（`security-auditor`）による監査は実行していない。行ったのは実装者の自己点検だけ。

### 範囲外

- 口の本番の実装、応答の大きさの上限の値、メタデータの取り直しの実装。

### 人が確かめる点

- 応答の大きさの上限の値と、取得したメタデータの取り直しの扱い。
- 追跡先は issue の指定で `TASK-685` としたが、計画の調査では spec の `TASK-685` の内容は共有型の crate と `web-sys` の分離で、
  メタデータの取得は挙げられていない。追跡先をこのままにするか。

判定者:
判定日:
結果:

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
