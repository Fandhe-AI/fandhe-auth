# TASK-538 同じブラウザの 2 つのタブで認可要求を重ねて始める試験（#1987。2026-12-31）

根拠は `CSRF-49` の (c)(d)・`OCL-49` の (d)（どちらも検討中）・`D-2026-12-30-5` の (3)(c)・`D-2026-12-30-6` の (3)(a)。
**ブラウザでは流していない。** 足したのは試験と、ブラウザなしの受付の確認だけで、「ブラウザで 2/2」は確かめていない。
（→ 2026-12-31: Firefox はコンテナで流した。Chrome は未実施。下の「ブラウザでの結果（2026-12-31）」を見る。）
（→ 2027-01-02: Chrome も流した。下の「Chrome の結果（2027-01-02）」を見る。）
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

## ブラウザでの結果（2026-12-31）

Firefox だけを流した記録〔仮想〕（http の loopback、試験用の受付）。https・実機・Safari には言えず、`client` のコードは動いていない。
採否・判定は人が行う（`ACPT-7`）。コードはコミット `13a9f023c` のままで、試験・受付・製品のコードを変えていない。

**Chrome は未実施。** このホストで snap のアプリが起動しない状態のためで、試験の失敗ではない。`chromedriver --version` は
`cannot track application process` で終了コード 46 だった。

### 版と照合

| 対象 | 版 | 照合 |
| --- | --- | --- |
| Firefox | 158.0.1（linux-x86_64） | #1986 で保存した配布物。保存した Mozilla の `SHA256SUMS` の値と一致（`sha256:dce45470139242cf294eb6ada3d192a9bb334696842b02b71ade448a139eb41a`）。`SHA256SUMS.asc` の署名は確かめていない |
| geckodriver | 0.37.1（linux64） | #1986 で保存した配布物。`task-524-csrf-e2e.md` の digest と一致（`sha256:e815130ea95983e162ae91843b48d3a3ce991735635fce83a647afde21e09f7e`） |
| Rust のイメージ | `rust:1.100.0` | `sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254`（#1986 と同じ） |
| Rust | rustc 1.100.0（コンテナ・ホスト） | — |

イメージ（`fandhe-auth-e2e-ff:1987`）は #1986 と同じ内容の Dockerfile から組んだ。全ての層がビルドのキャッシュに当たり、
Debian のパッケージは取り直していない（パッケージの版は、キャッシュの層を作った時点のもの）。

### コマンドと環境

同じコマンドを 3 回流した。1 回ごとに新しいコンテナを使った。

```bash
cargo test --jobs 2 --locked -p fandhe-auth-e2e-harness --test firefox_state_cookie_two_tabs -- --ignored --test-threads=1 --show-output
```

- コンテナ: `--init --rm`、CPU 3、メモリ 8 GiB、共有メモリ 2 GiB、root でない利用者（uid 1000）、ポートの公開なし、
  `--privileged`・追加の権限・`--security-opt` なし。作業ツリーは読み取り専用。
- 足した環境変数は `CARGO_TARGET_DIR` だけ（出力先を分けるため。`/tmp` の外で、#1986 と同じ出力先を使い回した）。
- **#1986 との違い:** ホストの cargo の registry を読み取り専用で渡した。3 回のログに、crate の取得と index の更新の行は無い。
- 流す前に `crates` の `*.rs` の更新時刻を新しくし、1 回目のログに `Compiling fandhe-auth-e2e-harness`（secret・core も）が出た。
  2・3 回目はその成果物を使った。
- ホスト: Linux 7.0.0-48-generic、10 コア。ほかの作業が同時に動いていた（load average は約 13〜25）。
- コンテナの中の `firefox --version` で `Sandbox: CanCreateUserNamespace() clone() failure: EPERM` が出た（#1986 と同じ）。
  検証を外す引数・pref・feature は足していない。

### 3 回の結果

| 実行の値 | 1 回目 | 2 回目 | 3 回目 |
| --- | --- | --- | --- |
| 終了コード | 0 | 0 | 0 |
| `completed` | true | true | true |
| `failed_runs` | 0 | 0 | 0 |
| 試験の時間 | 90.62 秒 | 74.44 秒 | 73.13 秒 |

### 記録の値

3 回とも、`format` の行から `note` の行まで次のとおりで同じだった。

```text
format: fandhe-auth-e2e-state-cookie-two-tabs-record/1
browser: Firefox
browser_version_major: 158
evidence: Virtual
counts_as_real_device: false
counts_as_safari: false
client_code_exercised: false
transport: http loopback
same_site: Lax
runs_per_order: 10
order_a_then_b: runs=10 driven=10 both_complete=10 other_attached_first=10 other_attached_second=0 remaining_zero=10
fetch_site_a_then_b: cross_site=0 same_site=0 same_origin=0 none=20 absent=0 unknown=0
order_b_then_a: runs=10 driven=10 both_complete=10 other_attached_first=10 other_attached_second=0 remaining_zero=10
fetch_site_b_then_a: cross_site=0 same_site=0 same_origin=0 none=20 absent=0 unknown=0
completed: true
failed_runs: 0
note: not a pass of CSRF-49 or OCL-49; test host, no client code; not a real-device result
```

### 読めること・読めないこと

読めること（Firefox 158.0.1・この受付・`Lax` の範囲）:

- 2 通りの順のどちらも、各回の実行で 10/10 が 2 件とも成立した（`both_complete`）。
- 1 件目の戻りにはもう片方の Cookie も正しい値で付き（10/10）、2 件目の戻りには 1 件目の Cookie が付かず（0/10）、
  後の確認の要求に残った `state` の Cookie は 0 個だった（10/10）。

読めないこと:

- 戻りの `Sec-Fetch-Site` は 40 件（順ごとに 20）すべて `none` だった。この試験は `none` を不成立にしない。
  `cross-site` と判定される戻りでの挙動は、この実行では観測していない。受付は `Referrer-Policy: no-referrer` を付ける。
  `none` の原因は #1986 の記録（`t538-same-site-results.md`）の読みと矛盾しないが、この受付では切り分けていない。
- Chrome、https・実機・Safari、`client` の開始・照合のコード、開始の要求の時間的な重なり（「限界」の節）。
- ブラウザの試験の検出力（受付を壊して落ちるかは、ブラウザでは確かめていない）。
- 起動の失敗は試験が合わせて 3 回まで黙って試し直すので、起きたかは分からない。

## Chrome の結果（2027-01-02）

ホストの計算機を再起動した後、`chromedriver --version` が終了コード 0 で返るようになったので流した〔仮想〕。採否・判定は人が行う（`ACPT-7`）。

- 版: Chromium 159.0.8154.112（snap）、ChromeDriver 159.0.8154.112、rustc 1.100.0。Linux 7.0.0-56-generic、10 コア
- Chromium と ChromeDriver はホストに入っているもので、配布物の照合はしていない。足した環境変数は無い。
- コードはコミット `311c38ddc`（`crates` は `13a9f023c` と同じ）。流す前に `crates` の `*.rs` の更新時刻を新しくし、1 回目のログに
  `Compiling fandhe-auth-e2e-harness` が出た
- コンテナは使わず、ホストで同じコマンドを 3 回流した。検証を緩める引数は足していない。load average（1 分）は約 8〜10

```bash
cargo test --jobs 2 --locked -p fandhe-auth-e2e-harness --test chrome_state_cookie_two_tabs -- --ignored --test-threads=1 --show-output
```

| 実行の値 | 1 回目 | 2 回目 | 3 回目 |
| --- | --- | --- | --- |
| 終了コード | 0 | 0 | 0 |
| `completed` | true | true | true |
| `failed_runs` | 0 | 0 | 0 |
| 試験の時間 | 22.03 秒 | 20.74 秒 | 21.49 秒 |

1 回目の記録の値（順ごとの 2 行は 3 回とも同じ）:

```text
format: fandhe-auth-e2e-state-cookie-two-tabs-record/1
browser: Chrome
browser_version_major: 159
evidence: Virtual
counts_as_real_device: false
counts_as_safari: false
client_code_exercised: false
transport: http loopback
same_site: Lax
runs_per_order: 10
order_a_then_b: runs=10 driven=10 both_complete=10 other_attached_first=10 other_attached_second=0 remaining_zero=10
fetch_site_a_then_b: cross_site=20 same_site=0 same_origin=0 none=0 absent=0 unknown=0
order_b_then_a: runs=10 driven=10 both_complete=10 other_attached_first=10 other_attached_second=0 remaining_zero=10
fetch_site_b_then_a: cross_site=20 same_site=0 same_origin=0 none=0 absent=0 unknown=0
completed: true
failed_runs: 0
note: not a pass of CSRF-49 or OCL-49; test host, no client code; not a real-device result
```

- 読めること（この版・この受付・`Lax` の範囲）: 2 通りの順のどちらも、各回の実行で 10/10 が 2 件とも成立し、片方の完了の後も
  もう片方の Cookie は残り、2 件の後に残った `state` の Cookie は 0 個だった。戻りの `Sec-Fetch-Site` は `cross-site` だった（Firefox は `none`）。
- 読めないこと: https・実機・Safari・`client` のコード・開始の要求の時間的な重なり・ブラウザの試験の検出力。
  起動の失敗は試験が合わせて 3 回まで黙って試し直すので、起きたかは分からない。

## 限界

- http の loopback の〔仮想〕。https・実機・Safari には言えない。
- `client` の開始・照合のコードはブラウザで動かない。
- `state` の値の照合と、`state` から Cookie の名前を決める対応はこの受付では見ない。
- 開始の要求そのものの時間的な重なりは見ない。7 個の上限・1 回限りの使用・期限は模さない。

## 残り

- Chrome・Firefox で流して結果を記録する（`make e2e-chrome`・`make e2e-firefox`）。追跡先は #1987 で、ブラウザで受け入れ条件を確かめるまで閉じない（Claude の案）。
  （→ 2026-12-31: Firefox は、同じ試験の `cargo test` をコンテナで直接流して記録した。`make e2e-firefox` は流していない。Chrome は未実施。）
  （→ 2027-01-02: Chrome は、同じ試験の `cargo test` をホストで直接流して記録した。`make e2e-chrome` の全体は流していない。）
- Firefox は戻りの `Sec-Fetch-Site` が #1986 で `none` だった。この試験は `none` を不成立にしないが、2 タブの分を #8323 で扱うかは利用者に伺う。
  （→ 2026-12-31: 2 タブの戻りも `none` だった。扱いは変えていない。）
- 公開の口への結線（#7877）、loopback の http の `__Host-`（#1988）、https・実機・Safari。

## 人の判定

（未記入）
