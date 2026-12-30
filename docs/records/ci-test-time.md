# TASK-718 追記（#8125）: 重い試験の時間を減らした記録

時間は手元の値で、本番の実測ではなく、どの ID の確定にも数えない（`ACPT-7`）。名前・形は案。

## 測り方

- 直す前の試験の実行ファイルを退避し、直した後の実行ファイルと交互に流した。`taskset -c 0-3`・`--test-threads=4`（CI の 4 コアを模す）。
- 計算機はほかの作業と共用で、無負荷の時は取れなかった（10 コアで load average 3〜23）。同じものでも 1.5 倍ほど揺れる。
- 内訳は `--exact` で 1 件ずつの時間と、`perf record`（フレームポインタを付けた別のビルド）で見た。

## 試験の単位（秒）

| 試験 | 前 | 後 | CI の前（1 回） | CI の後 |
| --- | --- | --- | --- | --- |
| `db-tests` の `plugin_contract` | 91・93・104 | 62・58 | 148 | 106 |
| `minimal-host` の `outbound_stalled_contract` | 108 | 57 | 109 | 57 |
| `minimal-host` の `outbound_contract` | 77 | 55〜57 | 77 | 55 |
| `db-tests` の `mutation` | 28〜35 | 20〜22 | 61 | 48 |

手元の後の値は、`mutation` の対照を 2 回に戻す前と、S256 の覚え方をハッシュの鍵に変える前に測った。変えた後は、条件をそろえずに流して `mutation` 21.7 秒・`plugin_contract` 36.0 秒だった。CI の値も、S256 の覚え方を変える前のもの。

CI の後の値は、PR #8155 の 1 回（コミット `b1ab10000`。2026-12-28）。全部の試験の時間の合計は 568 秒。ジョブの全体は 14 分 5 秒（前は 21〜23 分）で、このうち数分は、キャッシュが見つからず復元が 0 秒だった分であり、この変更の効果ではない。CI の値は実行ごとに大きく揺れるので、1 回の値で効果の大きさは決めない。

## 何に時間を使っていたか・何を変えたか

### `plugin_contract`（40 件。件数は変えない）

- CPU の計算が主（前は 4 コアで 300 秒前後、後は 220 秒前後）。3 回の呼び出しの作りを 1 件流した内訳は、試験用の S256（デバッグビルドの `ring`）が約 20%、出口の文字列の検索（`contract/plugin/inspect.rs`）が約 18%、秘密値の消去（`fandhe-auth-secret`）が約 10%。
- S256 は、同じ `code_verifier` の結果をスレッドごとに覚える（`tests/s256/mod.rs`。値は同じ）。平文は残さず、実行ごとに変わる鍵のハッシュで引く。
- 模擬の URL の符号化が 1 バイトごとに文字列を作っていたのをやめた（出力は同じ）。
- 1 本で長く残る試験があった。形を順に流していた `passes`・鍵の期限・鍵の経路の 3 か所を、4 つに分けて並べて流す。流す形・検査・理由の照合は同じ。
- 1 件ずつの例（前 → 後）: 鍵の経路 33 → 14、鍵の期限 20 → 9、古い `iat` 17 → 7、要求 3 回 13 → 6。

### `outbound_stalled_contract`（15 件）

- 待ちが主。全件の合格が 52 秒（2.5 秒 × 20 ラウンド）で、残りの 14 件の合計 57 秒と直列だった。
- 全件の合格だけを直列の lock の外に出し、名前を `a_conforming_client_passes_the_stalled_peer_contract` にして先に始まるようにした。受け口・CA・クライアントは試験ごとに別。変異の試験どうしは 1 件ずつのまま。
- 打ち切りの時間・許容・件数・ラウンド数は変えていない。時間を測る試験が 2 本並ぶので、遅い機械で偽の違反が出る余地は増える。手元では 5 回とも合格した。

### `outbound_contract`（29 件 → 22 件）

- 待ちが主（CPU は約 37 秒）。1 件は 9 ケースの表を直列に流して 6〜16 秒、解決しない変異は 50 秒待つ。テストの枠は 4 つなので、待つだけの試験が枠を塞いでいた。
- 1 つの変異だけを流す試験を、表にして並べて流す形へまとめた。変異と期待する違反は同じで、失敗の文には変異の名前が出る。

| まとめた先 | まとめた元の試験 |
| --- | --- |
| `mistaking_a_timeout_is_detected` | `returning_success_on_timeout_…`・`returning_another_kind_on_timeout_…` |
| `mistaking_a_certificate_failure_is_detected` | `returning_success_on_an_untrusted_ca_…`・`returning_another_kind_on_an_untrusted_ca_…` |
| `other_ways_of_mishandling_a_redirect_are_detected` | `following_a_post_on_uncommon_statuses_…`・`following_a_same_host_absolute_location_…`・`following_a_scheme_relative_location_…`・`following_behind_the_returned_redirect_…`・`turning_a_redirect_into_success_…`・`returning_an_error_for_a_redirect_…` |

- 20 件目の変異の 2 つ（16 秒 → 9 秒）も並べて流す。
- 解決しない変異は `a_client_that_never_resolves_is_detected` に名前を変え、先に始まるようにした。
- 同時に走る契約テストが増えるので、遅い機械で時間の判定が揺れる余地は増える。手元の 4 コアの 5 回は全て合格した。

### `mutation`（212 件。件数は変えない）

- CPU の計算が主で、同じ実行を繰り返していた。1 回にして分け合う。
  - `recovery_code_m4_1`: 対照の表（約 5.5 秒）を 4 回 → 2 回、変異の表を 2 回 → 1 回。
  - `session_rotate`: 変異ごとに流していた対照の表を、全体で 2 回にした。
  - `outbox_lease_m14`: M14-1 の実行（約 17〜20 秒）を 2 回 → 1 回。
- 変異の表は、期待が不合格のケースの全部を照合するので、表の全体を流すままにした。M14-1 は狙いのケースだけにしても時間が変わらず、戻した。

## 見なくなるもの

- 変異の種類と、期待する違反・不合格のケース: 無い。
- `recovery_code_m4_1`・`session_rotate` の対照は 2 回だけ流す（前はそれぞれ 4 回と、変異ごと）。2 回とも通ることは見るが、それより多い繰り返しは見なくなる。
- `outbound_contract` の失敗は、まとめた試験の名前で出る（どの変異かは失敗の文で分かる）。

## 触らなかったもの・残した案

- 走査の試験: `attempt_gate_scan` は実ソースをすでに 1 回だけ読む。`free_text_judgement_scan` は読み込みと字句解析が 1 秒未満で、重いのは語の走査と変異の解析。`prod_build_scan` は release ビルドが主。
- `outbound_contract` の 50 秒と全件の合格の 52 秒は、契約の待ち。ケース 1 件だけを流す公開の入口があれば変異の側は減らせるが、`src/` の口は変えていない。
- `plugin_contract` の残りは、`contract/plugin/inspect.rs` の検索と秘密値の消去が大きく、この変更の範囲外。

## 2026-12-30 追記（#8260）: 同じ実行の繰り返しと、模擬の全行走査を減らした

時間は手元の値で、本番の実測ではなく、どの ID の確定にも数えない（`ACPT-7`）。前の節の文は書き換えていない。

### 測り方

- 基準は `8fa864fce`。直す前と後の試験の実行ファイルを退避し、`taskset -c 0-3`・`--test-threads=4` で流した。10 コアの共用機で、無負荷の時は取れなかった。
- 経過時間は負荷で大きく揺れるので、CPU 時間（`/usr/bin/time` の user）を主に比べる。
- `db-tests` の単体（`src/lib.rs`）は直していない。

### 前の内訳

| 対象 | 経過（秒。3 回。load 6〜40） | CPU（秒。1 回） | 中身 |
| --- | --- | --- | --- |
| `plugin_contract`（48 件） | 92・104・76 | 244 | 計算。模擬の 1 ケースの実行が約 2,500 回で、変異・形・ケースの組の重なりは 3 組だけ。分散していて、目立つ 1 か所は無い（`Vec<u8>::extend_with` が約 8%、文字列の検索が約 15%。`perf` で 1 件を見た値） |
| 単体（84 件） | 68・91・56 | 157 | 計算。1 件ずつの合計 59 秒のほぼ全部が `contract::session_token_store::mocks::*` |
| `mutation`（232 件） | 52・78・47 | 117 | 計算。`identity_link_form_m74` の 2 試験、`outbox_lease_m14` の M14-1、`external_m83` が大きい |

固定の待ちが主のものは、この 3 つには見つからなかった（CPU 時間は経過の約 1.5〜3.2 倍。ほかの作業の負荷があるときの値なので、待ちが無いとは言い切れない）。

### 直したこと（すべて `crates/db-tests/tests/` の中。公開 API・契約のケースと定数は変えない）

| 対象 | 直し | 表・実行の回数（前 → 後） |
| --- | --- | --- |
| `outbox_lease_m14` | 模擬の `complete_outbox_notice` が全行を走査していた。M14-1 は完了済みの ID への完了が大量に出るので、ID の索引で引く | 回数は同じ |
| `identity_link_form_m74` | 2 つの試験が検知の結果を分け合う。対照の表は 1 回流して全変異の判定に使う | 表の実行 105 → 28 |
| `external_m83` | 個別の試験と一覧の試験が、変異ごとの結果を分け合う（`frame.rs` の `SharedDetections`）。対照の表も 1 回 | 検知の表の実行 120 → 31 |
| `identity_link_unlink_m74` | 同じく結果を分け合う。対照は前のとおり変異ごと | 検知 48 回 → 24 回 |
| `plugin_contract` | 同じ形（利用者情報を取る作り）の合格の確認が 2 つの試験にあったのを 1 つにする | 1 形ぶん |

変異の側は、どれも表の全ケースを流すままにした（ほかのケースに落ちないことを見るため）。

### 前後

| 対象 | 経過（秒。2 回） | CPU（秒。2 回） | 回ごとの load（1 分） |
| --- | --- | --- | --- |
| `mutation` 前 | 43.0・48.8 | 146・126 | 4.6・10.7 |
| `mutation` 後 | 25.8・37.1 | 63・61 | 4.6・13.6 |
| `plugin_contract` 前 | 53.7・48.9 | 203・189 | 6.8・11.7 |
| `plugin_contract` 後 | 51.0・55.1 | 178・213 | 10.4・11.3 |

- 上の 2 つの表は別の時に測った値で、CPU 時間も同じ実行ファイルで 2 割ほど違う。比べるのは同じ表の中にする。
- `plugin_contract` は、揺れの中で差が見えない。
- 1 件ずつ（前 → 後）: `m14_1_is_detected` 17.2 → 0.18 秒、`summary_records_m14` 17.4 → 0.29 秒、`summary_records_external_m83` 13.5 → 7.3 秒。
- `identity_link_form_m74` の 1 件だけの時間は縮まない（20.5・32.6 → 26.2・26.1 秒）。重いのは変異の側の表で、効くのは 2 試験を一緒に流すときの分け合い。
- CI の値は測っていない。

### 見なくなるもの

- 変異の種類・期待する違反・不合格のケース・試験の件数: 無い。
- 対照の表の繰り返し: `identity_link_form_m74` と `external_m83` の検知の判定は、変異ごとに流し直さず 1 回の結果を使う。対照の合格は、ほかに `control_passes_contract_table` でも見る。
- 同じ変異を、個別の試験と一覧の試験が別々に流すことは無くなる。まれにだけ出る揺れを 2 回目で拾う機会は減る。

### 壊して確かめたこと（直す前と後の両方で、同じ試験が落ちた。確かめた後に元へ戻した）

| 入れた壊し方 | 落ちた試験（前後で同じ） |
| --- | --- |
| `identity_link_form_m74`・`external_m83`・`identity_link_unlink_m74` の変異 1 つずつと M14-1 を、正しい模擬に差し替える | `mutation` の 8 件（4 つの対象の、個別の試験と一覧の試験） |
| 模擬 IdP の利用者情報の宛先を許可の一覧から外す | `plugin_contract` の 11 件（利用者情報を取る合格の確認の 2 件を含む） |
| `identity_link_form_m74` の変異が、ほかのケースにも落ちるようにする | `every_form_mutant_is_detected` の 1 件 |
| `identity_link_form_m74`・`external_m83` の対照を壊す | `mutation` の 14 件 |

### 残る案（今回は変えていない）

- 単体の `contract::session_token_store::mocks::*`: ほかの作業が触る範囲なので、手を付けていない。
- `identity_link_form_m74` の模擬の比較は、比べるたびに 3 要素の文字列を作る。畳む要素だけを作る形にすれば減る見込みがある（測っていない）。
- `plugin_contract`: 秘密値の型や検索の処理に試験用のビルドで最適化を掛ける案（`[profile.dev.package.*]`）。ビルド設定の変更なので利用者に確かめる。効果は測っていない。

## 2026-12-30 追記: CI の `make build + make test` のビルドを軽くした

### 許可の決定

利用者の許可（2026-12-30 10:58 UTC「推奨で」。伺い 145。緩める向き。仕様の `D-2026-12-30-4` の (3)(a)）。範囲は次の 3 点だけ。

1. `ci.yml` の `build-test` の `make build`・`make test`・`make scan-report` の step の `env:` に `CARGO_PROFILE_DEV_DEBUG: line-tables-only`・`CARGO_PROFILE_TEST_DEBUG: line-tables-only`・`CARGO_INCREMENTAL: "0"` を足す。
2. `scripts/check-ci-complete.sh` の step の `env:` の許可にこの 3 つを足す。`build-test` のジョブに限り、値もこの 3 つに固定した。
3. 同じジョブのキャッシュの版を `v3` から `v4` に上げる。

伺いで示したのは「試験のジョブの環境変数 3 つ」までで、変数の名前と値、step の特定、値とジョブの固定は Claude の具体化（`D-2026-12-30-4` の (4)(b)）。検査・試験の中身、制限時間、ほかのジョブ、ruleset は変えていない。

### 計測（手元。各 1 回。CPU は秒、出力先は試験までビルドした後の大きさ）

| 形 | build の CPU | 試験のビルドの CPU | 合計 | 出力先 |
| --- | --- | --- | --- | --- |
| 前の形（指定なし） | 40 | 1207 | 1247 | 33.0 GB |
| `line-tables-only` | 44 | 835 | 879 | 17.7 GB |
| `line-tables-only` + `CARGO_INCREMENTAL=0`（採った形） | 19 | 575 | 593 | 9.8 GB |
| さらに全体を `opt-level=1` | 74 | 2781 | 2855 | 11.0 GB |

- 合計は丸める前の値の和なので、内訳の和と 1 違うことがある。
- 測ったときの load は 5〜18 で揃っていない。593 は負荷が軽いときの値で、良く出ている可能性がある。
- CI の直近の実行 `52719387576` は、`make build` 15 秒・試験のビルド 3 分 45 秒・試験の実行 約 623 秒。短くなる見込みは 1.5〜2.5 分（推測。CI では測っていない）。

### 採らなかった形

- `opt-level=1`: 試験の実行の CPU は約 60% 減るが、ビルドの増加がそれを上回る。

### 失敗の出力

panic の位置・backtrace の行番号・assert の左右の値は変わらず、std の 2 フレームの関数名が短くなるだけだった（作業ツリーの外の小さな crate で確かめた）。

### 代償

- キャッシュの版を上げるので、`main` が新しい版を保存するまでは、この PR を含む PR の実行と、入れた直後の `main` の 1 回が、依存も作り直す。

### 先行の例

- Cargo 自身の CI（<https://github.com/rust-lang/cargo/blob/master/.github/workflows/main.yml>）は `CARGO_PROFILE_DEV_DEBUG: 1`・`CARGO_PROFILE_TEST_DEBUG: 1`・`CARGO_INCREMENTAL: 0` を置く。
- `Swatinem/rust-cache` の README は `CARGO_INCREMENTAL=0` を自動で設定すると書く。
