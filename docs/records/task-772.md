# TASK-772 画面の応答ヘッダの規則: 使い方と確認結果の記録

## 位置づけ

- 対象: `TASK-772` の 6/6（#5809）。行は `UISF-10`・`UISF-22`・`UISF-23`・`UISF-36`。値の正本は CSRF の行（`CSRF-24`・`CSRF-28`〜`CSRF-32`・`CSRF-51`。`D-2026-12-07-5`）で、画面ごとの検査と CSP の外の安全条件は `UISF` の行に残る。
- base: `d1793524`。spec の pin: `e28b49f5e2c91de86b8f8f6541a26b7ee8ae07a7`。
- 要求値と型は core、ヘッダの付与の実行と画面の描画は組込み先（`D-2026-12-03-20`。置き場の予定）。受け先の記録までは今の行が有効（規則 1）。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。型・module の名前は仮称。

## 使い方（組込み先向け）

型は `crates/core/src/security_headers.rs`、例はその module doc の doctest「使い方（組込み先）」。

1. 画面ごとに `ScreenScripting` を選ぶ。`LoadsWebAuthnWasm` は `CSRF-29` の前提の画面（登録・ログイン・再認証）で wasm を読むものだけ。`UISF-36` の画面群では、新しい passkey を登録する段だけ。迷ったら `Standard`。
2. 承認画面は `Standard`。wasm も `fetch` も使わず（`D-2026-12-11-1` の (3)(問1)）、スクリプトは 0 個（`D-2026-12-22-9` の (3)(e)）。最近の認証が古いときは再認証の画面へ移る。
3. `ContentSecurityPolicy::for_screen` と `SecurityHeaders::new` で組む。`StyleSrcMode` は明示して選ぶ。
4. `required_headers()` の全てを、全ての画面の応答（リダイレクトと誤りの応答を含む）に 1 つずつ付ける。前段や中継が同じ名前のヘッダを足さないようにする。
5. 組込み先の試験で、実際の応答の全ヘッダを `check_response` に渡す。規則は、その画面に選んだ種類で作る。
6. 指令の組を自前で持つときは `from_directives_for_screen` を通す。

指令と値の表はここに写さず、`security_headers.rs` の `required_directives` と `required_headers` を正とする。

`#[non_exhaustive]` のため、組込み先の `match` は wildcard の腕が要る。倒す側は次のとおり（〔提案〕）。

| 型 | 倒す側 |
|---|---|
| `ScreenScripting` | `Standard` の規則 |
| `HeaderRuleError`・`CspRuleError` | 不合格 |
| `ScreenHeader` | 要るヘッダとして扱う |

## 読み違えの注意

- `check_response` の `Ok` は次を意味しない。
  - `Cache-Control`・`Vary`（`CSRF-24`・`UISF-23`・`UISF-36`）。どの型が持つかは未決（`TASK-530`・#2101）。要求は有効で、組込み先が付ける。
  - HSTS（`CSRF-53`）と CORS の非サポート（`CSRF-54`。どちらも `TASK-813`・#6484）。
  - 状態を変える操作が `POST` だけであること（`CSRF-4`・`UISF-36`）。
  - スクリプトの数。
- 値は完全一致で比べ、CSP は指令の並び順にも依る。同じ値でも重複は拒否する。Report-Only のヘッダは数えない。名前は大文字小文字を区別しない。
- 本体は、画面と `ScreenScripting` の対応を検査しない。選び違いは組込み先の試験で見る。
- `frame-ancestors 'none'` と `X-Frame-Options` の要求値があることは、ブラウザで埋め込めないことの確認ではない（`UISF-22`・`CSRF-12`）。`no-referrer` の要求値も、招待・再招待のリンクの値が `Referer` で出ないことの確認ではない（`UISF-36`）。
- `style-src` の暫定の許可（`CSRF-30`）は型に無い。置くかは #3772 で人が決める。
- `UISF-23` の例の `connect-src` は PoC のパラメータと読む（`D-2026-11-29-1`）。
- 誤りの型は、受け取った名前・値を持たない。組込み先も応答の全ヘッダをログに出さない（`Set-Cookie` が混ざりうる。`SECR-23`）。
- `crates/e2e-harness` の試験用のページの期限つきの例外は `csrf-29-exception-e2e-harness.md` が正で、本番の画面に当てない。

## 行と試験の対応

試験は `crates/core/tests/` にある。下の試験名はファイルを省く。

| 行 | 本体で確かめたこと | 組込み先で確かめること | 残り |
|---|---|---|---|
| `UISF-10`（`CSRF-28`〜`CSRF-30`・`CSRF-51`） | `security_headers.rs`: `standard_policy_has_required_directives`・`missing_each_required_directive_fails`・`wasm_policy_has_exactly_the_two_exceptions`・`wasm_requires_both_exceptions_exactly` | 全画面の表示と操作、`/static/*` の配信 | 暫定の許可（#3772）。検討中 |
| `UISF-22`（`CSRF-31`） | `security_headers.rs`: `frame_ancestors_must_be_none`、`security_headers_response.rs`: `each_missing_header_fails`・`different_values_fail` | 実際の応答へ付けること、`iframe` の実機の試験 | 実機は未実施（`CSRF-12`）。検討中 |
| `UISF-23`（`CSRF-29`） | `security_headers.rs`: `standard_rejects_poc9_csp_shape`・`connect_src_is_not_allowed_in_standard`、`security_headers_scan`: `hs7_*` | 描画後の `script` 要素、画面のソース、`Cache-Control` | 組込み先が描く画面は本体から見えない |
| `UISF-36`（`CSRF-31`・`CSRF-32`） | `security_headers_response.rs`: `csp_of_the_other_screen_fails`・`csp_missing_one_directive_fails`・`csp_with_loosened_value_fails`・`standard_rejects_added_connect_src`・`report_only_csp_does_not_count`・`duplicate_headers_fail_and_first_violation_wins` | 画面群の各状態の応答ヘッダ、素の form POST、別 origin の form、`iframe`、`Referer`、状態を変える操作を `POST` だけで受け、`GET` では状態が変わらないこと（`CSRF-4`） | `no-store`・`Vary`（`TASK-530`）。検討中 |

全行に共通して `security_headers_scan` の `production_sources_have_no_violations`・`scan_covers_production_members` と、変異の試験 `hs1_*`〜`hs7_*` がある。

## 走査の範囲

入る範囲・入らない範囲・限界は `crates/core/tests/security_headers_scan/main.rs` の冒頭を正とする。

| 規則 | 見るもの |
|---|---|
| HS1 | ヘッダの値・指令の語が `security_headers` の外のリテラルに無い |
| HS2 | `security_headers` のリテラルが一覧どおり |
| HS3 | 値の列挙型の列挙子が増減しない |
| HS4 | wasm の例外の語が、定義・語への変換・`LoadsWebAuthnWasm` の枝だけに現れる |
| HS5 | 公開の口・`impl`・`derive` が一覧どおりで、後から書き換える口が無い |
| HS6 | 検査を外す入力（条件つきの構成・環境変数・取り込み・マクロ）が無い |
| HS7 | 本番のリテラルにスクリプトの形が無い。承認の型を使うファイルが一覧どおりで、それらがマークアップを組む口と wasm の画面を使わない |

## 限界

- 結果は〔仮想〕で、確定の範囲を広げない。`UISF-10`・`UISF-22`・`UISF-36` は検討中のまま。
- `UISF-23` の確定の範囲も広げない。承認画面のスクリプト 0 個の規則は未検証で、確定の範囲に入らない。
- 走査は発見的で、マクロや `concat!` の組み立ては見えない。実際の組込み先の画面は見ていない。
- 人のレビュー（`TASK-83`）の代わりにならない。この段で試験の関数は足さず、doctest を 1 つ足した。

## 人が決めること

- 型・module の名前。
- `CSRF-32`（Should）などを必須の組に入れたこと。
- 指令の並び順まで完全一致で比べること。
- `style-src` の暫定の許可（#3772）。
- `Cache-Control`・`Vary` をどの型が持つか（`TASK-530`）。
- 承認画面のスクリプトの `TASK-531` の分（`D-2026-12-22-9` の (5)(d)）。
- 画面の種類とヘッダの対応表を検査にする案（#5803 の 2026-12-11 の材料。未実施）。
- 組込み先が流せる契約部品を公開するか（`LIB-12`）。

## 検証の記録

base `d1793524`、rustc 1.100.0、cargo 1.100.0。doctest を足した後の実行。

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked --test security_headers --test security_headers_response --test security_headers_scan` | 終了コード 0。25・11・21 passed, 0 failed |
| `cargo test -p fandhe-auth-core --locked --doc security_headers` | 終了コード 0。13（通る例。追加した例を含む）・12（`compile_fail`） passed, 0 failed |
| `make test` | 終了コード 0。5195 passed, 0 failed, 246 ignored |
| `make lint` | 終了コード 0 |
| `make check` | 終了コード 0（この記録を書いた後に実行） |
| `make secret-scan` | 0 件、終了コード 0（この記録を書いた後に実行） |

ignored の試験は流していない。`make html-scan` は流しておらず、合否に使っていない。

## 判定

（人が記入する。）
