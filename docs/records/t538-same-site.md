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

## ブラウザで 2 構成を比べる試験と記録の道具（#1985）

上の文は記録した時点のもので、書き換えない。ここに書くのは試験の形と限界だけで、各 10 回の正式な結果の記録と
値の案は #1986、値の確定は人が行う（`ACPT-7`）。`CSRF-49`・`OCL-49` はどちらも検討中。
開始の入口の条件は `D-2026-12-31-1` の (3)(b)（本文は `docs/spec` で確かめておらず、実装の計画の引用による）。

### 形（Claude の案で、決定ではない。形式の名前・キー・試験名は仮）

- 属性は `state_cookie/set_cookie_cases.txt` に置き、`client` の試験と `e2e-harness` の受付の両方が読む。
- 受付は `crates/e2e-harness/tests/support/same_site_host.rs`（`Rp` は `localhost`、認証側と別サイトは
  `127.0.0.1` の別ポート）。ブラウザなしの試験は `tests/same_site_host.rs`（`make test`）。
- ブラウザの試験は `chrome_state_cookie_same_site`・`firefox_state_cookie_same_site`。構成ごとに、戻り 4 場面
  （認証側の画面あり／なし × 成功／後の段での拒否）と開始 4 場面（同一 origin／別サイト × `GET`／`POST`）を
  10 回ずつ流し、`fandhe-auth-e2e-state-cookie-same-site-record/1` の件数を標準出力に出す。
- 失敗にするのは測り方が壊れたときだけ（未到達、`Sec-Fetch-Site` が想定と違う、値の不一致、保存されていない、
  Gate の通過・拒否が想定と違う、戻りで消去を送った回が Cookie の付いた回と一致しない、消去を送っていないのに
  `/probe` で消えている）。Cookie が付いたかと、消去を送った戻りで消えたかは合否にしない。
- 「届かなかった」（`not_arrived`）と「届いたが Cookie が無い」は分けて数える。

### 限界

- 結果は http の loopback の〔仮想〕で、https・Safari・実機に数えない。loopback の http そのものの扱いは #1988。
- 一致を見るのは属性の文字列だけで、`client` の開始・照合のコードはブラウザで動かしていない。7 個の上限は模さない。
- 認証側の form の `POST` から直接 303 で戻る形は入れていない（`form-action 'self'` を保つため。画面ありの場面は
  リンクの遷移で戻る）。#1986 で、確かめたか未実施かを書く。
- 戻りの応答が 303 のときの消去（受付の戻りの応答は 200 と 403 だけ）と、開始で古い Cookie を複数消去しながら
  発行する応答は、確かめていない。#1986 で、確かめたか未実施かを書く。
- `Sec-Fetch-Site` の想定は Chrome で流して確かめただけで、Firefox では確かめていない。
- CSP の違いは 1 か所で、別サイト役のページだけ `form-action` を `Rp` の origin 1 つにする（別サイトからの
  `POST` を送るため。`csrf_attack_env` の攻撃元と同じ形）。利用者が 2026-12-31 に認めた期限つきの例外（2027-06-12 まで）で、条件は
  `csrf-51-exception-e2e-form.md`。
- 負荷の高い環境（load average 20〜40 台）で、ドライバの起動の失敗が出た。一時の診断で 1 回見たのは、用意が
  できる前にドライバの子プロセスが終了していたことまでで、原因は未確認（ドライバの標準エラーは捨てている）。
  計測の前の起動だけを合わせて 3 回まで試す。
- Firefox の試験は、この作業の環境に Firefox と geckodriver が無く、流していない（未検証）。

### 実行と検出力（2026-12-31。Chrome 159 の〔仮想〕）

- `cargo test -p fandhe-auth-e2e-harness --locked --test chrome_state_cookie_same_site -- --ignored --test-threads=1 --show-output`
  は終了コード 0。
- 次の壊し方を 1 つずつ当てた（確かめた後は元に戻した。ブラウザの確認は Lax の各場面 1 回）。
  - 発行の `Set-Cookie` を付けない: 全場面がそろわず、試験が失敗した。
  - 消去を付けない: 戻りの 4 場面がそろわず（`invalid_runs: 4`）、試験が失敗した。戻りの「残った」は各 1 件だった。
    ブラウザなしの試験も 2 件落ちた。
  - 認証側の `/continue` が 303 を返さない: 画面ありの戻りが `not_arrived` になり、試験が失敗した。
  - `Strict` の発行を `Lax` の行で出す: ブラウザなしの試験が落ちた。
  - 対照表の行と `ATTRIBUTES` をそれぞれ 1 つ変える: `client` の照合の試験が落ちた。

### 残り

- 各 10 回の記録と値の案（#1986）、公開の設定に出すか、値の確定（人）。
- Firefox での実行。

追記（2026-12-31。#1986）: 2 構成をブラウザに流した結果は `t538-same-site-results.md` を見る（Firefox は結果に使える実行が無い）。上の文は記録した時点のもので、書き換えない。
