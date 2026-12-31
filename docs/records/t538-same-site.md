# TASK-538 `state` の Cookie の `SameSite` の 2 構成の記録（#1984）

RP 向け crate（`fandhe-auth-client`）の `state` の Cookie の `SameSite` を、Lax と Strict で切り替えられるようにした記録。
根拠の ID は `CSRF-49`・`OCL-49`（どちらも検討中）と `D-2026-12-31-1` の (3)(a)。判定と「確定」への変更は人が行う（`ACPT-7`）。
試験があることを、満たしたことと読まない（`CG-2`）。型・関数の名前は仮称。

## `D-2026-12-31-1` の内容（実装の計画の引用。本文は未確認）

同決定の本文は、この時点の `docs/spec` の pin には無く、ここでは確かめていない。次の 3 点は計画の引用による。

- 既定は Lax のまま。Strict を選べるのは crate の中と比較の試験だけで、公開の口・型・設定には足さない。
- 公開の設定に出すかは、比較（#1986）の結果を見せてから利用者が決める。値の確定ではない。
- Strict で効かなくなる上限は説明に書く。

## 形（Claude の案で、決定ではない）

- `SameSite`（`Lax`・`Strict`。`None` は置かない）を `authorization_start/state_cookie.rs` に置き、
  `AuthorizationSettings::with_state_cookie_same_site`（`pub(crate)`）で切り替える。feature・`cfg`・環境変数は使わない。
- 属性の文字列は 1 つのまま、`{same_site}` の目印を置き換える。Lax の出力は前と同じ。
- 発行 1 か所と消去 3 か所（`begin`・`complete_callback`・`complete`）の全部に、同じ設定の値を通す。
- 暗号文には入れない。読み戻した値の消去値は、コールバックを受けた側の設定の値になる（途中のログインの間に
  設定が変わった場合も同じ。消去が届くかはブラウザで確かめていない）。

## 限界

- Strict では、別サイトから始まる開始で Cookie が送られない見込みで、数が 0 に見える。1 回の開始で消す上限
  （20 個）と 7 個までの上限の両方が効かない。
- Strict では、サイトをまたぐ戻りに Cookie が付かない見込みで、正しい戻りも `browser_binding_missing` で拒まれる。
- どちらもブラウザでは確かめていない（#1985・#1986）。
- `make set-cookie` の N1（`SameSite` の None を 0 件にする走査）は、置き換える値（`as_str` の返す文字列）を
  見ない。値の種類は型と試験で固定する。

## 試験〔モック〕

`state_cookie/tests.rs`・`authorization_start/tests.rs`・`callback/tests/same_site.rs`。次の壊し方を 1 つずつ当て、
どれも試験が落ちることを確かめた（確かめた後は元に戻した）: 発行が設定を見ない、消去が設定を見ない、
既定を Strict にする、`begin`・`complete_callback`・`complete` の消去をそれぞれ既定の値に固定する、
開始の時の照合の値と読み戻しの値を既定に固定する。

走査の表と件数（`make set-cookie`・`make secret-expose`・公開の口の固定）は変えていない。
認証専用ドメイン側の Gate（core・backend）には含めていない（差分は `crates/client` と文書だけ）。

## 残り

- ブラウザでの比較（#1985・#1986）、公開の設定に出すか、値の確定（人）。
- #1985 への引き継ぎ（Claude の案で、決定ではない）: `e2e-harness` の依存の許可表に `client` への辺は無く、
  切り替えの口は crate の中だけなので、ブラウザの試験からは直接呼べない。公開の口を足さない案は、属性の
  文字列を試験用の表のファイルに置き、`client` の試験と `e2e-harness` の両方で照らす形
  （先例: `base64url_cases.txt` と `core/tests/url_syntax_table_sync.rs`）。ここでは作っていない。
- 人の判定の欄（空欄）:
