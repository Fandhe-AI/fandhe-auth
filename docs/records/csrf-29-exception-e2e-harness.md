# `CSRF-29` の例外: 試験用のページの `connect-src 'self'` の受け入れの記録

`crates/e2e-harness` の試験用のページの応答に `connect-src 'self'` を足すことを、利用者が 2026-12-22 に例外として認めた記録である。人が安全を確認した記録でも（`CG-2`）、要求値を緩めるものでもない（`ACPT-7`）。`CSRF-29` の行（確定）の文とステータスは変えない。

## 根拠

- `CSRF-29`: `'wasm-unsafe-eval'` と `connect-src 'self'` は WebAuthn の wasm を読む画面にだけ足し、他の画面に足さない（本文は写さない）。
- 利用者の決定の記録: #631 のコメント（issuecomment-7944129422）。spec の決定 ID は引いていない。

## 範囲（利用者の決定）

`e2e-harness` の crate の試験用のページの応答に足す `connect-src 'self'` だけで、`csrf_attack_env`・`nojs_host`・`sso_host`・`invite_host` の 4 ファイルに限る。`'wasm-unsafe-eval'` は足さない。本番の要求値と、core の CSP の判定は変えない。

次のパスの特定は main（Claude）の具体化で、利用者の決定にあるのは crate 名と 4 つのファイル名までである。

- `crates/e2e-harness/tests/support/csrf_attack_env.rs`（PR #7480。この記録の時点で、該当の部分は main に無い）
- `crates/e2e-harness/tests/support/nojs_host.rs`
- `crates/e2e-harness/tests/support/sso_host.rs`
- `crates/e2e-harness/tests/support/invite_host.rs`
- core の CSP の判定: `crates/core/src/security_headers.rs`

同じ指令の値を確かめる試験の assert の変更は、この例外の範囲に含めない。従来の区分で扱う（範囲を狭く読む側の Claude の案で、利用者の決定ではない）。

## 期限（利用者の決定）

WebAuthn の wasm が repo に入る時か、2027-06-20 の早い方。

## main（Claude）がコードを読んで確かめた事実（2026-12-22。人の確認ではない）

| ファイル | `connect-src 'self'` が付く応答 | 画面の作り |
| --- | --- | --- |
| `csrf_attack_env.rs`（PR #7480 の `6177afcf`） | 攻撃対象の `GET /profile` だけ | 外部スクリプトが JSON を `fetch` で送る。wasm を読むコードは無い |
| `nojs_host.rs` | この受付の全ての応答 | `/static/page.js` が `/probe`・`/op/begin`・`/op/finish` へ `fetch` する。3 画面の操作は `navigator.credentials.create` を直接呼ぶ。wasm を読むコードは無い |
| `sso_host.rs` | この受付の全ての応答 | ログインの form を `fetch` で送る。wasm を読むコードは無い |
| `invite_host.rs` | この受付の全ての応答 | 冒頭のコメントに「招待の登録の画面は passkey の wasm を読む画面（`CSRF-29`）に当たるという読み」がある。`crates/e2e-harness/src/invite_start.rs` の WebDriver 用のスクリプトが `/invite/start` へ `fetch` する。wasm は読まない |

この記録は、各画面が `CSRF-29` の「wasm を読む画面」に当たるかを判定しない。

## 停止条件（Claude の案。利用者には示していない）

- 4 ファイルの外、本番の crate、core の判定に広げる変更は止め、利用者に伺う。
- これらの受付を、試験コードの外（公開 API・本番の経路）へ移す変更や、loopback 以外に bind する変更は止める。

## 承認欄（利用者の答えを main が転記した）

- 承認者: 利用者
- 日付: 2026-12-22
- 判定: 承認（「試験に限り認める」）

## 利用者の判断

伺ったのは main（Claude）で、利用者は AskUserQuestion の選択肢で答えた。「試験に限り認める」は選択肢の題で、範囲と期限は選ばれた説明文の要点である。説明文は main が書いたもので、利用者の主張でも発言の逐語でもない。

理由（main の説明）: `csrf_attack_env.rs` では、画面から JSON を `fetch` で送る陽性対照に `connect-src 'self'` が要るが、wasm がまだ repo に無い。ほかの 3 ファイルの `fetch` の送信元は上の表のとおりである。送信先は同じ origin に限られ、試験の外に影響しない。

## 記録者の読み（利用者の決定ではない）

- 期限が来たらこの受け入れは効かず、続けるには人が改めて判断する。
- 何をもって「wasm が repo に入る」とするかは定めていない。当たるか迷う変更が出たら利用者に伺う。
- main の 3 ファイル（`nojs_host.rs`・`sso_host.rs`・`invite_host.rs`）は今、受付の全ての応答に付けていて、範囲はその形を含む。

## 期限の追跡（Claude の案）

期限の見直しは、WebAuthn の画面以外に指令を足していないことを試験する #3775（TASK-531 6/8）と、wasm の crate を作る #384（TASK-685 5/8）・#3689（TASK-137 2/8）で気づけるようにする。2027-06-20 の期限そのものを追う issue は未定で、決める人は利用者。

## この記録がしないこと

- `CSRF-29` の行、spec、core の判定を変えない。
- 組込み先の本番の画面に例外を及ぼさない。
- 人のセキュリティレビュー（`TASK-83`）の代わりにならない。
