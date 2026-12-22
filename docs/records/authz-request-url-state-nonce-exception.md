# 認可要求の URL の `state`・`nonce` の例外: query に載せることの受け入れの記録

認可要求の URL の query に `state` と `nonce` を載せることを、利用者が 2026-12-22 に範囲を限った例外として認めた記録である。人が安全を確認した記録ではない（`CG-2`・`ACPT-7`）。spec の行の要求値は変えない。実装 repo の規約には範囲を限った例外を足す。

## 根拠

- 利用者の決定の記録: #1166 のコメント issuecomment-7945530926（最初の伺い）と issuecomment-7946553988（範囲と期限の承認）。
- spec の決定 ID: `D-2026-12-22-3` の (3)(a)（例外を認める）・(3)(b)（範囲）・(3)(c)（期限を置かないこと、PAR を採るときの見直し）。
- 当たる規則: `AGENTS.md` の観点 1 の P0「URL のクエリに秘密値を載せる設計を作る」と、`.claude/rules/secret-values.md` の「出してはいけない場所」の URL のクエリの項。どの規則への例外かは `D-2026-12-22-3` の (4)(d) の記録者の読みである。
- `AGENTS.md` の観点 1 の P1「例外に理由・期限・対象の範囲が無い」の根拠の `DPOL-20`・`DPOL-34`・`DPOL-35` は依存の監査の行で、この例外には当たらないと読む（記録者の読みで、利用者の決定ではない）。期限を置かないことは、下の承認による。
- 標準の根拠（伺いの文で示したもの）: RFC 6749 の 4.1.1 は認可要求の項目を query に載せると定める。OpenID Connect Core 1.0 の 3.1.2.1 は GET と POST の両方を認める。
- 記録者の補足（伺いの文には無い）: `nonce` は RFC 6749 の 4.1.1 の項目に無く、OpenID Connect Core 1.0 の 3.1.2.1 が定める。

## 範囲（利用者の決定）

利用者が承認した問いの文のとおりである。

- 対象は `crates/client` の開始の処理が作る認可要求の URL の `state` と `nonce` だけ。どちらも要求ごとに新しく作り、URL は秘密値の型で持ち、ログや `Debug` に出さない。
- `code_verifier`・認可コード・トークンは対象外。

次の特定は main（Claude）の具体化で、利用者の決定にあるのは crate 名と「開始の処理」までである。

- `crates/client/src/authorization_start.rs` と `crates/client/src/authorization_start/`（PR #7493。この記録の時点で main に無い）

## 期限と見直し（利用者の決定）

期限は置かず、query に載せずに済む方式（PAR、RFC 9126）を採るときに見直す。見直しを追う issue は #7499（承認された見直しの時は PAR を採るときだけで、issue の本文のほかのきっかけは Claude の案）。

## main（Claude）がコードを読んで確かめた事実（2026-12-22。人の確認ではない）

PR #7493 の `47b08905` を読んだ。パスは `crates/client/src/` から。試験はこの記録のために実行していない。

| 項目 | 事実 | 箇所 |
| --- | --- | --- |
| `state`・`nonce` の作り方 | `start` を呼ぶたびに、乱数の口（`RandomSource`）から作る。各 16 バイトを小文字の 16 進にして `SecretString` に包む。バイト数はコード上「仮の値」。乱数の口の本番の実装は `authorization_start.rs`・`provider_metadata.rs`・`request_values.rs` に無い | `authorization_start.rs` 155〜164 行、`authorization_start/request_values.rs` 3 行・9〜10 行・31〜40 行 |
| URL の型 | `AuthorizationRedirect(SecretString)`。URL は `String` で組んでから `SecretString` に包む | `authorization_start.rs` 95〜96 行・194〜207 行 |
| `Debug` | `AuthorizationRedirect`・`PendingAuthorization`・`RequestState`・`Nonce`・`CodeVerifier` は固定の文字列だけを出す。`StartedAuthorization` は `#[derive(Debug)]` で、中の型が固定の文字列を出す | `authorization_start.rs` 105〜109 行・121〜125 行・127〜132 行、`authorization_start/request_values.rs` 54〜58 行・72〜76 行・90〜94 行 |
| `state`・`nonce` の `expose` の呼び出し（試験を除く） | URL の引数に渡す 2 箇所 | `authorization_start.rs` 174〜175 行 |
| URL の `expose` の呼び出し（試験を除く） | `AuthorizationRedirect::expose` を呼ぶ箇所は無い。`expose` が返す `&str` のその先の扱いは型で止められず、doc コメントで呼び出し側に求めている | `authorization_start.rs` 99〜102 行 |
| ログの出力 | `authorization_start.rs`・`provider_metadata.rs`・`request_values.rs` を `tracing`・`log::`・`println`・`eprintln`・`dbg!` で検索して 0 件 | 検索 |
| 公開の範囲 | モジュールは非公開で、型は `pub(crate)`。開始の処理を呼ぶ本番の経路はまだ無い | `lib.rs` 42 行 |
| query のほかの値 | `response_type`・`client_id`・`redirect_uri`・`scope`・`code_challenge`・`code_challenge_method` も載る。`code_verifier` は載せず、`code_challenge`（SHA-256 の値）を載せる。`code_challenge` は利用者の決定の範囲に書かれておらず、この記録は扱いを判定しない | `authorization_start.rs` 165〜178 行 |

## 停止条件

利用者の決定に由来する項（止めて伺う扱いは Claude の案）:

- `state`・`nonce` 以外の値、ほかの URL、`crates/client` の開始の処理以外に、この例外を広げる変更。
- `state`・`nonce` を要求ごとに新しく作らない形にする変更。
- URL を秘密値の型で持たない変更、URL・`state`・`nonce` をログや `Debug` に出す変更。

Claude が足した案（利用者には示していない）:

- `state`・`nonce` を呼び出し側から受ける口を置く変更は止める。
- URL・`state`・`nonce` を誤りや記録に出す変更は止める。

## 承認欄（利用者の答えを main が転記した）

- 承認者: 利用者
- 日付: 2026-12-22
- 判定: 承認（例外を認めること: 「認める」。範囲と、期限を置かないこと: 「この文のまま承認 (推奨)」）

## 利用者の判断

伺ったのは main（Claude）である。最初の伺いは会話の文で行い、答えは「認める」の一語だった。同じ日に範囲と期限を文で示した選択肢の問いで改めて伺い、利用者は「この文のまま承認 (推奨)」と答えた。問いと説明文は main が書いたもので、利用者の発言の逐語ではない。`D-2026-12-22-3` の (4)(a) は 2 回目の答えより前の読みで、この記録の時点（2026-12-22）で、spec の main はこの承認をまだ反映していない。（→ 2026-12-22: `D-2026-12-22-4` の (3)(a) に記録された。上の文は記録した時点のもので、書き換えない）

## 残る危険

- RFC 9126 の 1 章は、query の値が web サーバーのログや Referer から漏れうるとする。
- `state` の一度だけの使用（`TASK-321`）とブラウザへの結び付け（`TASK-538`）で補う設計で、どちらも未実装である（この対応は伺いの文の対応による）。この 2 つは `state` についての補いで、`nonce` の漏れを補うとは読まない（`D-2026-12-22-3` の (4)(c)）。コールバックの照合（`TASK-320` の残り）も未実装である。一度だけの使用とブラウザへの結び付けは、漏れそのものを防ぐものではない（記録者の読み）。

## この記録がしないこと

- spec の行の要求値とステータスを変えない。実装 repo の規約には範囲を限った例外を足す。
- 組込み先の URL・ログの扱いに例外を及ぼさない。
- 人のセキュリティレビュー（`TASK-83`）の代わりにならない。
- 受け側の前段のログに query の値が載りうることとの関係は決めない（`D-2026-12-22-3` の (5)(c) で未決。伺う時期は、認可の開始の処理を本番の経路に結線する前〔記録者の案〕）。
