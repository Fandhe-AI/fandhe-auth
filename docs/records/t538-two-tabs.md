# TASK-538 同じブラウザの 2 つのタブで認可要求を重ねて始める試験（#1987。2026-12-31）

根拠は `CSRF-49` の (c)(d)・`OCL-49` の (d)（どちらも検討中）・`D-2026-12-30-5` の (3)(c)・`D-2026-12-30-6` の (3)(a)。
**ブラウザでは流していない。** 足したのは試験と、ブラウザなしの受付の確認だけで、「ブラウザで 2/2」は確かめていない。
採否・判定は人が行う（`ACPT-7`）。試験があることを、満たしたことと読まない（`CG-2`）。

## 扱い（Claude の案で、決定ではない）

- 「同時」は、2 つのタブの開始を両方済ませて認証側のページで待たせ、戻りを A→B と B→A の 2 通りで流す形にする。
  WebDriver の 1 セッションは命令を順に送るので、要求が時間的に重なる形は `client` の〔モック〕の試験
  （`crates/client/src/authorization_start/callback/tests/two_tabs.rs`）が見る。
- タブは WebDriver の New Window（`type: tab`）と Switch To Window で 2 つ作る。
- 認可要求の `state` は模さない。戻りの URL は秘密でない開始の番号（`entry`）だけを持ち、どの開始かは受付の表で引く（SECR-25）。
- `SameSite` は `Lax` だけ。`Strict` は #1986 の Chrome の記録で、画面を挟む戻りに Cookie が付かない。
- 合否は、2 件とも成立することと、片方の完了がもう片方の Cookie を壊さないこと。`Sec-Fetch-Site` は件数を記録し、同じサイトと分かる値（`same-origin`・`same-site`）の戻りだけ不成立にする（`none`・無しは落とさない）。
- 順ごとに 10 回（値はハーネスのもので、要件の値ではない）。毎回新しいセッションで、残りの `state` の Cookie は 0 個から。

## 試験

| 対象 | 内容 | 流し方 |
| --- | --- | --- |
| `tests/two_tabs_host.rs` | 受付の応答・成立の判定・記録の組み立て（生の TCP） | `make test` |
| `tests/chrome_state_cookie_two_tabs.rs` | Chrome の 2 タブ（`#[ignore]`） | `make e2e-chrome` |
| `tests/firefox_state_cookie_two_tabs.rs` | Firefox の 2 タブ（`#[ignore]`） | `make e2e-firefox` |
| `tests/webdriver_client.rs` | 窓の 3 命令（偽のドライバ） | `make test` |

受付は `tests/support/two_tabs_host.rs`。記録は標準出力の `format: fandhe-auth-e2e-state-cookie-two-tabs-record/1`。

## 流した結果

rustc 1.100.0。ビルドの出力先は作業ツリーの `target/`。

| コマンド | 終了コード | 件数など |
| --- | --- | --- |
| `cargo test -p fandhe-auth-e2e-harness --locked` | 0 | 214 件成功・0 件失敗・52 件 ignored（`two_tabs_host` 8 件、`webdriver_client` 29 件を含む） |
| `cargo test -p fandhe-auth-client --locked --lib -- two_tabs` | 0 | 8 件成功（指摘を直す前） |
| `make lint` | 0 | |
| `make check` | 124 | 590 秒の上限で打ち切り。打ち切りまでに通った段の残りを 1 本ずつ流してどれも 0 |
| `make test-hooks` | 0 | 4537 件成功・0 件失敗 |
| `make test-ci-1` | 0 | 7997 件成功・0 件失敗・446 件 ignored（指摘を直す前） |
| `make test-ci-2` | 0 | 371 件成功・0 件失敗・1 件 ignored（指摘を直す前） |
| `make test` | 124 | 時間の上限（595 秒）で打ち切り。打ち切りまで失敗 0。上の 2 組で代える（指摘を直す前） |

- ブラウザ: 未実施。このホストの `chromedriver`（snap）は `--version` の時点で `cannot track application process` となり
  起動しない。`geckodriver` と Firefox は入っていない。引数の追加やブラウザの導入はしていない。
  同じ日の #1986 では、ホストの Chrome（snap）とコンテナの Firefox で流せている（`t538-same-site-results.md`）。
  今回起動しなかった原因は調べておらず、流せないと決まったわけではない。

### 壊し方（受付を 1 つずつ変え、`tests/two_tabs_host.rs` を流して戻した）

| 壊し方 | 結果（成功／失敗） |
| --- | --- |
| Cookie の名前を 2 件で同じにする | 5／3 |
| 消去をもう一方の名前で返す | 5／3 |
| 1 件の戻りで両方を消去する | 5／3 |
| 消去を返さない | 5／3 |
| 開始の番号だけを見て Cookie を照合しない | 7／1 |
| 認証側がどの開始の番号にも最初の開始を返す | 4／4 |

ブラウザの試験の検出力は確かめていない。

## 限界

- http の loopback の〔仮想〕。https・実機・Safari には言えない。
- `client` の開始・照合のコードはブラウザで動かない。
- `state` の値の照合と、`state` から Cookie の名前を決める対応はこの受付では見ない。
- 開始の要求そのものの時間的な重なりは見ない。7 個の上限・1 回限りの使用・期限は模さない。

## 残り

- Chrome・Firefox で流して結果を記録する（`make e2e-chrome`・`make e2e-firefox`）。追跡先は #1987 で、ブラウザで受け入れ条件を確かめるまで閉じない（Claude の案）。
- Firefox は戻りの `Sec-Fetch-Site` が #1986 で `none` だった。この試験は `none` を不成立にしないが、2 タブの分を #8323 で扱うかは利用者に伺う。
- 公開の口への結線（#7877）、loopback の http の `__Host-`（#1988）、https・実機・Safari。

## 人の判定

（未記入）
