# TASK-231: 認証セッションの経路の一覧（TASK-35 への入力）

- 対象: `TASK-231` 8/8（#1501）。渡し先: `TASK-35`（#3664。取り込みの段は #3665・#3666）。
- 基準: `main` の `a6b4083c`、`docs/spec` の pin `70fde47`。出典の中心は `api-session.md` の「エンドポイント一覧」。
- **経路名は全て最終でない。** 名前を決めるのは `TASK-35` の利用者で（`D-2026-10-17-54`・`D-2026-10-17-84`）、この文書は材料である。
- この一覧で `SESS-29`・`SESS-36`・`SESS-37`・`CSRF-21` を満たした・確定したとは読まない。判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
  経路名が変わっても振る舞いの要求値は変わらない。

## 1. 経路の一覧

表 A と表 B は行番号で対応する。表 A の欄は、突き合わせ先の `TASK-522`（#3130）の一覧の欄に揃えた。

### 表 A: 経路の属性

| # | 操作 | メソッド | 経路名 | 名前の出自・状態 | 認証 | Gate | discovery | 出典 |
|---|---|---|---|---|---|---|---|---|
| 1 | ログアウト | POST | `/logout` | PoC-12。最終でない | Cookie のセッション | 対象 | 載せない | `SESS-27`・`SESS-5`・`CSRF-2`・`CSRF-5` |
| 2 | 他の全セッションの失効 | POST | `/sessions/revoke-others` | PoC-12。最終でない | Cookie のセッション | 対象 | 載せない | `SESS-28`・`SESS-31`・`CSRF-2`・`CSRF-21` |
| 3 | 一覧 | GET | `/sessions` | PoC-12。最終でない | Cookie のセッション | 検査しない（安全なメソッド） | 載せない | `SESS-36`・`SESS-37`・`SESS-4` |
| 4 | 個別失効 | POST | **未定（組込み先の設定で受ける）** | PoC に無い。`D-2026-10-17-54` の持ち越し | Cookie のセッション | 対象 | 載せない | `SESS-29`・`LGUI-22` |
| 5 | 認証の確認 | GET | `/api/me` 相当 | PoC-3。最終でない | Cookie のセッション | 検査しない（安全なメソッド） | 載せない | `SESS-44`・`SESS-6` |

### 表 B: 本体の入口と組込み先に残るもの

入口は `crates/core` の crate 内の関数で、名前は仮称（公開と置き場は `LIB-15` の判定の後）。行 1〜4 の入口は、認証済みの結果
（`session_value::authenticate_presented_session` の戻り値）を受け取る。

| # | 本体の入口 | 認証なしの要求 | 組込み先に残るもの・状態 |
|---|---|---|---|
| 1 | `session_logout::revoke_current_session` | ページの種類なら 303（注 1） | 経路・Gate の登録・form・Cookie の消去の送出・遷移 |
| 2 | `session_logout::revoke_other_sessions` | ページの種類なら 303（注 1） | 経路・Gate の登録・form・遷移 |
| 3 | `session_list_display::session_list_display` | ページ 303（`SESS-4`・`SESS-44`） | 経路・描画・ヘッダ。行の識別子は #7952 で未了（→ 2026-12-26: 型と一覧の行の欄は入った。保存先が一覧で返す部分は未了。[`task-231-list-handle.md`](task-231-list-handle.md)） |
| 4 | `session_logout::revoke_own_session`（経路名の型は `OwnRevokeRoute`） | 拒否（`SESS-29`）。状態コードは未定 | 設定の値の読み込み・経路と Gate の登録・form |
| 5 | `session_value::authenticate_presented_session`・`SessionAuthError::unauthenticated_status` | API 401（`SESS-44`） | 経路と応答は `TASK-217`（#2057） |

注 1: 経路の種類（API かページか）は組込み先が経路の定義で固定し、本体の指示は API 401・ページ 303。行 1・2 の送信先は素の form のため
ページの種類と読むのは Claude の読みで、`SESS-44` が挙げるページの経路にこの 2 つは無い。

2027-01-02 の追記（#8449）: 行 2〜4 の入口は、有効な復旧セッションを「無効」と分けた 403 の種類で返す（`LIFE-29`。[`task-257-recovery-start.md`](task-257-recovery-start.md)）。

## 2. 欄の読み方

- **GET の「検査しない」は Gate の除外のパスではない。** `csrf_gate` の `decide` は安全なメソッドに `NotChecked` を返すだけで、
  通過や認証済みを意味しない。安全なメソッドで状態を変えない（`CSRF-4`）。
- 5 行とも Gate の除外の一覧に入れない（`CSRF-5`・`CSRF-20`）。行 1・2・4 は GET で受けず、入口の前で `decide` が `Allow` の要求だけを通す。
- 「discovery に載せない」は、OIDC の endpoint でないことからの Claude の読み。`TASK-35` で人が確かめる。
- 認証は Cookie だけで、`Authorization` では受けない（`SESS-6`。検討中）。
- 行 4 は候補名を書かない。試験の経路の文字列は代わりの名前で、候補でも決定でもない。
- 保存先に届かない間（fail-closed）の応答は、行 3・5 が `D-2026-10-17-77` の (4) の対象で `503`。行 1・2・4 を対象にするかは同決定に含まれず、
  `D-2026-10-17-26` の (3) の一覧のままである。ここでは決めない。
- `crates/core` の本番のコードは、この一覧の 5 行の経路の文字列を持たない（一覧の外では、デバイス認可の `verification_uri` の経路 `/device` を持つ）。`/logout` などが現れる `csrf_gate/test_receiver.rs`・
  `session_cookie/cookie_receiver.rs`・`session_cookie/response_tests.rs` は `#[cfg(test)]` の module で、試験の代わりの名前である。

## 3. この一覧に入れない経路

| 経路 | 理由・持ち主 |
|---|---|
| `GET /authorize`（再認証の起点） | `api-session.md` の一覧で「他ファイル」の行。Provider の経路は `TASK-292`（#3653）が挙げる |
| passkey の認証 API（再認証の起点） | 同上。passkey の API は `TASK-211`（#1845）が挙げる |
| `/`・`/home`・`/passkeys`・`/login` | 遷移先や `SESS-44` の対象として出るだけ。画面の一覧は `TASK-522`（#3130） |
| `/device` | デバイス認可の画面の経路で、認証セッションの操作ではない |

`SESS-46` は欠番で、対応する経路は無い。

## 4. TASK-35 への引き継ぎ

- 行 1〜4 は `screen-login.md` の画面の一覧にもあり、`TASK-522` の一覧と重なる。別の経路として二重に数えず、同じ経路として突き合わせる。
- 行 1・2・4 は Gate の対象の一覧（`CSRF-5`・`CSRF-21`）と経路名を突き合わせる。
- 利用者が決めること: 5 行の最終の経路名、行 4 の経路名、discovery と注 1 の読みの確認。
- 経路名が決まった後に直す先: 組込み先の経路・Gate の登録・form と、この文書への追記。本体の判定は変わらない。

## 5. 受け入れ条件（#1501）との対応

| 操作 | 表の行 |
|---|---|
| ログアウト | 1 |
| 他の全セッションの失効 | 2 |
| 一覧 | 3 |
| 個別失効 | 4 |
| 認証の確認 | 5 |
