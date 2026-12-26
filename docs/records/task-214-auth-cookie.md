# TASK-214: 認証 Cookie の組み立てと確かめ（記録）

段ごとに節を足す。今あるのは 5/8・6/8・8/8。全体の結果と残りは 8/8 の節。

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

2026-12-26 追記: 境界の表に client の `state_cookie/set_cookie.rs`（A1・C1 が各 1、C2・R1 が各 2）を足した。上の表は記録した時点のもの（`task-321-state-cookie.md` の 2/6。利用者の確認は #7984 のコメント `issuecomment-8083690464` を正とする。`TASK-83` の人のレビューには当たらず、そちらは未実施）。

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

この走査で `SESS-1` を満たしたとは書かず、確定にもしない（`ACPT-7`・`CG-2`）。残りは、ブラウザでの確認（#1104。実行は組込み先）、組込み先の応答の経路の確かめ。

## 6/8: ログイン・ログアウトの応答を各 100 回検査する

対象: #1103・`SESS-1`・`SESS-5`。実体は `crates/core/src/session_cookie/response_tests.rs`。結果は〔仮想〕。

### 方法

- 試験専用の受付（`cookie_receiver.rs`。`#[cfg(test)]`）を 1 つ作り、`/login/complete` と `/logout` を交互に各 100 回呼んで、応答の頭を検査する。
- 違反: 状態コードがログインで 200・ログアウトで 204 でない、または `Set-Cookie` がちょうど 1 本で期待の形（名前は `__Host-sid`、属性は過不足なく一致。発行は値が空でなく、消去は値が空で `Max-Age=0`）でない。
- ログインの Cookie の値が 100 件とも互いに異なることも確かめる。

### 結果

| 応答 | 検査した件数 | 違反 |
| --- | --- | --- |
| ログイン（`login_and_logout_responses_have_no_violation_in_100_each`） | 100 | 0 |
| ログアウト（同上） | 100 | 0 |

| コマンド（実装時に実際に流した値） | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib session_cookie` | 29 passed、0 failed、終了コード 0 |
| `make check`・`make lint`・`make test` | どれも終了コード 0（`make test` は 5274 passed、0 failed、246 ignored） |

### 対照と変異

- 対照（`violation_count_detects_broken_responses`）: 壊れた応答を発行に 10 件、消去に 11 件混ぜると、違反もそれぞれ 10 件・11 件。壊し方は `HttpOnly`・`Secure` の欠け、`SameSite=None`、`Domain` の追加、`Path` の違い、`__Host-` でない名前、`Set-Cookie` の 2 本と 0 本、状態コードの違い。発行は Cookie の無い 500、消去は `Max-Age=0` の欠けと空でない値も含む。
- 変異（コミットしない）: `ATTRIBUTES` から `HttpOnly` を外すと、100 回の試験はログインの違反 100 件で失敗した。元に戻した。

### 限界

- ソケットを使わないメモリ内の模型で、組込み先の応答・前段・ブラウザは見ていない。
- 消去の応答は毎回同じ内容なので、ログアウトの 100 回で分かるのは、発行と交互に呼んでも形が変わらないことまで。
- ログアウト前の値での要求の拒否は見ていない。
- `SESS-1`・`SESS-5` を満たした・確定したとは書かない（`ACPT-7`・`CG-2`）。人のレビュー（`TASK-83`）の代わりにならない。

## 8/8: 結果の一覧と残り

対象: #1105・`SESS-1`・`SESS-5`（読み取りは `SESS-4`）。調べた base は `981a1635`。
範囲はこの repo の結果に限る。ブラウザでの確認の実行は組込み先（`D-2026-12-18-6` の (3)(h)）。#1097 と #1104 は開いたままで、`SESS-1` を満たしたとは書かない（`D-2026-12-22-9` の (3)(a)。spec の本文は写さず ID で引く）。
判定と「確定」への変更は人が行う。この一覧で `SESS-1`・`SESS-4`・`SESS-5` を満たした・確定したとは書かない（`ACPT-7`・`CG-2`）。

### 結果の一覧

表の `tests.rs` などは `crates/core/src/session_cookie/` の下、`session_cookie.rs` は `crates/core/src/` の下。印は各ファイルの doc にあるものだけを書く。

| 項目・ID | 実装・試験 | 段・PR | 結果・注 |
| --- | --- | --- | --- |
| 名前の接頭辞 `__Host-` と属性の固定、`Domain` なし（`SESS-1`） | `session_cookie.rs` の `SessionCookieAttributes::new`・`ATTRIBUTES`。`tests.rs` の `accepts_host_prefixed_name_with_lax`・`attributes_are_exactly_the_required_four`・`attributes_have_no_domain_or_lifetime`・`rejects_name_without_exact_host_prefix`・`rejects_empty_suffix_and_injection_characters` | 1/8・#7508 | 単体試験で合格。型・名前・置き場は仮 |
| `SameSite=None` の構築の拒否（`SESS-1`） | `tests.rs` の `rejects_same_site_other_than_lax`、走査の N1 | 1/8・#7508、5/8・#7584 | 単体試験と字句の走査で合格。`Strict` も拒否する（下の「人の判断待ち」） |
| 発行の値の組み立て（`SESS-1`） | `set_cookie_value.rs` の `build`。`response_tests.rs` の `build_carries_the_value_and_exactly_the_four_attributes`・`build_rejects_empty_and_non_cookie_octets`・`failed_build_sets_no_cookie` | 2/8・#7511 | 〔仮想〕で合格 |
| 消去の値。発行と同じ属性に `Max-Age=0`（`SESS-5`） | `set_cookie_value.rs` の `clear`。`response_tests.rs` の `clear_is_the_issue_attributes_plus_max_age_zero` | 2/8・#7511 | 〔仮想〕で合格。ブラウザで消えることは見ていない |
| 1 応答に認証 Cookie は 1 本以下（`SESS-1`） | `response_tests.rs` の `every_route_sets_at_most_one_expected_cookie` | 2/8・#7511 | 〔仮想〕で合格。試験専用の受付で、発行 4 経路と消去 1 経路を各 1 回 |
| 付ける箇所は発行と消去の 2 つ（`SESS-1`・`SESS-5`） | `response_tests.rs` の `receiver_attaches_in_exactly_two_places`・`value_type_has_two_public_constructors`、`scripts/check-set-cookie.sh`（`make set-cookie`。CI は `check` ジョブ） | 2/8・#7511、5/8・#7584 | 違反 0。字句の走査で発見的。限界は 5/8 の節 |
| 違反を入れると失敗する対照（`SESS-1`・`SESS-5`） | `scripts/hooks/test-hooks-34.sh`、`response_tests.rs` の `checkers_reject_broken_responses`・`violation_count_detects_broken_responses` | 2/8・#7511、5/8・#7584、6/8・#7597 | 合格。方法は 5/8・6/8 の節 |
| ログイン・ログアウトの応答を各 100 回（`SESS-1`・`SESS-5`） | `response_tests.rs` の `login_and_logout_responses_have_no_violation_in_100_each` | 6/8・#7597 | 〔仮想〕で違反 0。100 回はこの 2 応答だけで、再認証・登録・復旧の完了は各 1 回 |
| 同名の Cookie が 2 つある要求は値なし（`SESS-4`） | `presented_value.rs` の `read_session_value`。`presented_value_tests.rs` の `duplicate_name_is_rejected_on_one_or_two_lines`、`crates/core/src/session_value/tests.rs` の `duplicate_cookie_is_missing_even_when_the_value_is_valid`（ストアを呼ばないことも見る） | 3/8・#7552 | 単体試験で合格（`presented_value_tests.rs` は〔モック〕）。`TASK-214` の対象ビヘイビアは `SESS-1`・`SESS-5` で、この期待は `SESS-4` の行にある |
| 暫定の実装（`SESS-1`） | `crates/backend/src/interim/set_cookie.rs` は中身の無い枠。差し替え点と保つ条件は `session_cookie.rs` の module doc | 4/8・#7573 | `crates/backend` には置かず core に置く（`D-2026-12-18-6` の (3)(h)）。差し替えは `TASK-527` |
| ブラウザでの属性と host-only の確認。Chrome・Firefox で各 3 回（`SESS-1`） | この repo には無い | 7/8・#1104 | **未実施**。実行は組込み先。記録の照合は #1104 |

### 8/8 で流したコマンドと結果

| コマンド | 結果 |
| --- | --- |
| `make set-cookie` | 自己試験の合格、違反 0、終了コード 0（参考: 試験の範囲は H1=28・A1=48・N1=3） |
| `cargo test -p fandhe-auth-core --locked --lib session_cookie` | 29 passed、0 failed、終了コード 0 |
| `cargo test -p fandhe-auth-core --locked --lib duplicate_cookie_is_missing_even_when_the_value_is_valid` | 1 passed、0 failed、終了コード 0 |
| `bash scripts/hooks/test-hooks-34.sh` | `passed 29, failed 0`、終了コード 0 |

### 残りの期待

| 残り | ID | 追跡先 |
| --- | --- | --- |
| Chrome・Firefox での属性と host-only の確認 | `SESS-1` | #1104（実行は組込み先。結果は〔仮想〕で、実機の合格に数えない） |
| 組込み先が実際に返す応答の検査 | `SESS-1`・`SESS-5` | 組込み先の統合試験。受け先の行が同じ強さで持つことを人が記録するまで、今の行が有効（`D-2026-12-03-20` の (4)(c)(i)） |
| ログアウト前の値での要求の成功 0 件と、API・ページの経路ごとの拒否の応答 | `SESS-5` | `TASK-230` の 1 段目（#1485〜#1489・#1492） |
| ブラウザで Cookie が消えることの確認 | `SESS-5` | `TASK-230` の 2 段目（#1490・#1491）。これで `SESS-5` の残りがすべて済むわけではない。https の段は別に追い、時期と追跡先は未決（`D-2026-12-07-10` の (5)(d)） |
| 認証の確認の経路、無効な状態の扱い、応答への対応付け | `SESS-4` | `TASK-217`（#2057 とその子 issue） |
| 人のセキュリティレビュー | `CG-2` | `TASK-83`。走査・試験・AI のレビューは代わりにならない |

### 人の判断待ち（ここでは決めない）

- 置き場（`LIB-15`）と、型・関数・make ターゲットの仮の名前・公開範囲。
- `SameSite=Strict` も拒否すること、発行時に `Max-Age` を付けないこと、名前の既定を置かないこと（いずれも Claude の案）。
- `SetCookieValue` を秘密値の型の一覧に含めるか（`docs/rules/secret-values/type-list.md` では暫定）。
- 試験専用の受付が本番側に出ないことの走査を `cookie_receiver` に広げるか。
- 別の Cookie（`CSRF-49`・`CSRF-50`）を本番に足すときの境界の表の直し（5/8 の節）。
