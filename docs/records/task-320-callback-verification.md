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
