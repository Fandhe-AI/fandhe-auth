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
