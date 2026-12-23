# TASK-214: 認証 Cookie の組み立てと確かめ（記録）

段ごとに節を足す。今あるのは 5/8 だけ。

## 5/8: `Set-Cookie` の箇所を探す走査

対象: #1102・`SESS-1`（組み立ての部品は `crates/core/src/session_cookie.rs` と子の `set_cookie_value.rs`）。
実体は `scripts/check-set-cookie.sh`（`make set-cookie`。名前は暫定）。`make check`（CI の `check` ジョブ）から呼ぶ。`.github/workflows/` は変えていない。
対象は本番メンバーの `src/`（`cfg(test)` の外）と `build.rs`。試験の範囲と試験専用メンバーは件数だけの参考。範囲・規則は Claude の案で暫定。

### 規則

| 規則 | 内容 | 期待 |
| --- | --- | --- |
| H1 | 文字列の `set-cookie`（大文字小文字を無視）、識別子 `SET_COOKIE`・`SetCookie` | 本番の全域で 0 件 |
| A1 | Cookie の形の文字列（`httponly`・`samesite`・`;` に続く `secure`／`partitioned`／`path=`／`domain=`／`max-age=`／`expires=`・`__Host-…=`／`__Secure-…=`） | 境界の 2 ファイルで各 1 件、ほかは 0 件 |
| C1 | `SetCookieValue(`・`SetCookieValue { 0:` の構築（値の型のファイルとその子 module の中の `Self(`・`Self { 0:` を含む） | 値の型のファイルに 1 件 |
| C2 | 値の型のファイルとその子 module の中の `assemble` の参照（定義を除く） | 値の型のファイルに 2 件（発行と消去）、子 module は 0 件 |
| N1 | `SameSite::None`、文字列の `samesite=none` | 本番の全域で 0 件 |
| R1 | `session_cookie.rs` とその子 module の中の `ATTRIBUTES`（定義を含む。文字列の `{ATTRIBUTES}` の取り込みも数える） | `session_cookie.rs` に 2 件、子 module は 0 件 |
| R2 | 同じ範囲の識別子 `attributes`（定義を含む） | `session_cookie.rs` と `set_cookie_value.rs` に各 1 件、ほかの子 module は 0 件 |

境界の件数が期待より少ない・部品の定義（`build`・`clear`・`assemble`・`SetCookieValue`）が無い・分類に無いメンバー・シンボリックリンク・たどれないファイルは検査不能（終了コード 2）。
別の Cookie（`state` の Cookie・`__Host-reg` など）を本番に足すと A1 か H1 で止まる。その PR で境界の表と件数を足し、人のレビューで確かめる。

### 実行結果（実装時に実際に流した値）

| コマンド | 結果 |
| --- | --- |
| `bash scripts/check-set-cookie.sh` | 自己試験の合格、違反 0、終了コード 0（参考: 試験の範囲は H1=27・A1=40・N1=2） |
| `bash scripts/hooks/test-hooks-34.sh` | `passed 29, failed 0`（SC0〜SC22・分類の表の一致 2 件・`check.sh` の結線 4 件） |

### 違反を入れると失敗する対照

- part 34: 部品の外のヘッダ名・属性の文字列・`SetCookie`、境界の 3 つ目の `assemble`・2 つ目の構築（波括弧の形を含む）、値の型のファイルの子 module からの `assemble` と `Self(`、`Secure`・`Partitioned` だけの手組みの値、境界の中と外の `SameSite::None` はそれぞれ 1。属性のファイルの子 module（`presented_value.rs`）からの `attributes()`・`ATTRIBUTES`・`{ATTRIBUTES}` の使い回しもそれぞれ 1。境界のファイルの欠落・`fn clear` の改名・未分類のメンバー・シンボリックリンク・引数は 2。
- 実物の木での注入: `crates/client/src/lib.rs` の末尾に手組みの `Set-Cookie` を 1 行足すと、H1 と A1 で終了コード 1。`fn clear` を改名すると終了コード 2。元に戻すと 0 になり、`git status --short crates` は空だった。

### 限界

- `concat!`・実行時の連結で作る名前、エスケープを含むバイト文字列、外部マクロの展開、依存 crate の中、組込み先の実装は見えない。
- `Self` 以外の別名や関数参照による値の型の構築は見えない。
- `SameSite` の `None` を `use` の別名（`use … SameSite as S; S::None`）などで書く形は見えない。
- 属性の語を含まない `name=value` だけの手組みの文字列は見えない。
- `.set_cookie(..)` のようなメソッド名だけで付ける形は見えない（H1 が見る識別子は `SET_COOKIE`・`SetCookie` だけ）。
- R1・R2 は `ATTRIBUTES` と `attributes()` が private のままであることが前提で、公開の範囲を広げると `session_cookie` の外の参照は数えない。
- 発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない。

### `SESS-1` の残り

この走査で `SESS-1` を満たしたとは書かず、確定にもしない（`ACPT-7`・`CG-2`）。残りは、応答の各 100 回の検査（#1103）、ブラウザでの確認（#1104。実行は組込み先）、組込み先の応答の経路の確かめ。
