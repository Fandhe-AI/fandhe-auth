# TASK-31 系列の失効の測り直しと R の決め方: 測定の手順と記録の形（下書き）

`TASK-31`（#1440。`AUDB-33`）の 1/6（#1441）の下書き。根拠は `AUDB-33`・`AUDB-19`・`D-2026-10-17-45` の (3)・`D-2026-10-17-84`。
読んだ spec の版は `9d9f12c`。判定・R の値の決定・「確定」への変更は人が行う（ACPT-7）。
この文書は手順・記録の形・比の定義の候補・未決を並べるだけで、R の値・閾値の候補・合否は持たない。測定はこの段で行わない。

## 確定の範囲と境界

- `AUDB-33` は検討中で、決まるまで R は検討中のまま。デッドロック（`40P01`）0 件の期待は変えない。
- 2026-12-03 の線引き（`D-2026-12-03-20`）で、系列の失効の実装と R の測定は組込み先へ移る予定である。受け先の行が同じ強さで持つことを人が `04-behavior/` に記録するまでは今の行が有効で、この手順は今の行の要求として書く（`.claude/rules/library-boundary.md` の規則 1）。
- 参照実装（`crates/adapter-pg`。仮称・試験専用）と模擬での結果は、組込み先の合格にも `AUDB-33` の確定にも数えない。
- PoC-1 の実行時間（8〜220 秒）と、`refresh_deadlock_repro_pg`・`refresh_deadlock_free_pg` の直す前の対照の所要時間は、R の入力にも比べる値にもしない（`TASK-595` の記録（`docs/records/` 配下）の「旧実装の値は R の根拠にしない」）。
- R の入力にできるのは、系列の失効を固定順序の 1 回の排他（または 1 文）にした実装で、デッドロック 0 件を確かめた実行の分布だけ。

## 入力（既にあるもの）

| 置き場 | 内容 |
| --- | --- |
| `crates/db-tests/src/contract/token/concurrent/timing.rs` | 区間 `present_window`（同時の回転の開始から全ての戻り値がそろうまで。準備と読み返しは含まない）。単位は整数の ns、百分位は最近順位法。`max_over_min_milli`（切り捨ての整数。最小が 0 なら `None`）と試行ごとの行 `refresh-concurrent-timing-trial` を出す |
| `crates/adapter-pg/tests/refresh_concurrent_suite_pg.rs` | 2 並列と 64 並列を 1 回ずつ流し、要約の行・試行ごとの行・デッドロックの増分の行を標準エラーに出す。実行全体の時間の行と繰り返しの仕組みは無い |
| `TASK-595` の記録（`docs/records/` 配下） | 1 回分の実行の事実（TASK-595）。この文書は値を写さない |
| `docs/harness/load.md` | 記録の形の流儀（形式・区分・単位・機材の属性・差し込み対策） |

## 比の定義（候補。採る候補は未決）

「試験の実行時間」は次の 2 通りに読めて、`AUDB-33` はどちらかを書いていない。PoC-1 の 8〜220 秒は ADB-11 の試験 1 回分の全体の時間を実行の間で比べた値で、`max_over_min_milli` は 1 回の実行の中で試行の `present_window` を比べた値である。別の量で、混ぜない。

共通の決まり:

- 標本は成功判定（成功 1 件・失効の記録と系列の整合・再ログイン）を通った試行だけ。
- 区間名と単位（整数 ns）を必ず併記する。
- 主な母集団は 64 並列。2 並列は参考として同じ形で記録する（R の対象に含めるかは未決）。
- 暖機は母集団に入れず、件数を別に数える（`load.md` の件数の規則）。
- 最小が 0 のときは比を作らず「なし」にする。
- 比べる形は整数で `max_ns <= R × min_ns` と書く案にする（`max_over_min_milli` の切り捨てで境界がずれないように）。R の分母・分子の持ち方は未決。

| 候補 | 比の作り方 | 作るのに要る記録 |
| --- | --- | --- |
| A | 1 回の実行の 100 試行の `present_window` の最大/最小。今の `max_over_min_milli` と同じ量 | 試行ごとの行 |
| B | 繰り返した各実行の、64 並列 × 100 試行の全体の時間の最大/最小。PoC-1 の比べ方と同じ単位。全体の時間は (B1) 試行ごとの `present_window` の和（今の行から作れる）か、(B2) 並列数ごとの壁時計の区間（今は出力が無く、#1442 で行を足す要がある）。B1/B2 は未決 | 実行ごとの `sum_ns`（B1）か壁時計の区間（B2） |
| C | 全ての実行の試行を合わせた母集団の最大/最小 | 全実行の試行ごとの行 |
| D | 各実行の A の値の最大 | 実行ごとの A の値 |

Claude の読み（決定ではない）: `AUDB-33` の「試験の実行時間」と PoC-1 の比べ方からは B に近く読める。決める人は利用者（#1444）。

## 測定の手順（下書き。#1442 向け）

1. 入口は `make it-db`、または `cargo test -p fandhe-auth-adapter-pg --locked --test refresh_concurrent_suite_pg -- --ignored --nocapture`。Docker が要り、CI では流れない（`TASK-6`）。CI の合格を根拠にしない。
2. 実行の前に固定して記録する条件（`class=test_condition`）: PostgreSQL のイメージのタグ、論理 CPU の数・メモリ量・arch・os_family・仮想化の有無（`load.md` の機材の属性だけ）、build profile、負荷用のプールの本数、tokio の worker 数、`deadlock_timeout`、試行数、繰り返しの回数 N。N は試験の条件で要件の値ではない。仮置きの値を置くかは #1442 で人が確かめる。
3. 同じ条件で N 回繰り返す。各実行で記録するもの: 実行の通し番号、並列数ごとの要約の行、試行ごとの行、デッドロックの増分（`pg_stat_database.deadlocks`）、成功・失敗・除外の件数、実行の開始・終了の時刻（UTC。差には使わない）。
4. 全ての実行を記録し、選り好みで落とさない。
5. デッドロックの増分が 0 でない実行や失敗した実行は、再実行で上書きしない。実測のまま記録して人に知らせ、その実行の分布から R の候補を作らない（`AUDB-6` の趣旨）。
6. 環境（上の条件）が違う実行の分布は混ぜない。
7. （2026-12-20 追記: 2/6 では、繰り返しは試験の外から N 回起動する形にした。jti が試行番号から決まり、DB は起動のたびに新しくなるため、1 プロセス内のループでは jti が衝突する。行は `ratio_run`・`ratio_run_wall` を足した。）#1442 への申し送り: 繰り返しのループの置き方（スクリプトか試験か）と、実行全体の時間（B2）の出力の行は今は無い。足すかは #1442 の計画で決める。この段では `crates/`・Makefile・scripts を変えない。

## 記録の形（下書き）

`docs/harness/load.md` の「結果の記録の形式」の 1〜6（形式・区分・単位・段階と回の配置・機材と構成・差し込み対策）に従い、文を写さずその節で引く。足す行は次の形で、キー名は仮置きで人が確かめる。見本の値は合成で、実測値ではない。

```
ratio_condition: repetitions=<N> trials=<k> parallel=<p> class=test_condition refs=harness_config
ratio_run: <並列>.<回> interval=present_window class=measured n=<n> min_ns=<v|none> max_ns=<v|none> sum_ns=<v|none> deadlocks=<c> refs=measured
ratio_candidate: <A|B1|B2|C|D> parallel=<p> class=measured n=<n> min_ns=<v|none> max_ns=<v|none> refs=measured
ratio_limit: R class=undecided value=none refs=AUDB-33
judgment:
```

- 見本（合成）: `ratio_run: 64.1 interval=present_window class=measured n=100 min_ns=1000 max_ns=5000 sum_ns=300000 deadlocks=0 refs=measured`
- `ratio_limit` は常に `class=undecided value=none`。測定値から要件の値・初期値へ上げる行を作らない。`judgment:` は常に空で、人が記入する。
- 時間は整数の ns、百分位は最近順位法で `n` を併記する。「最大」と「最悪の回」を分ける。
- 出さないもの: ホスト名・機材の名前・内部のアドレス・ホームのパス・接続情報・`jti`・トークンの値（`SECR-11`・`SECR-23`〜`27`）。

## 未決（決める人は利用者）

- どの比の定義を採るか（A〜D、B1/B2）。
- 繰り返しの回数 N。
- 2 並列を R の対象に含めるか。
- R の分母・分子の持ち方。
- 生の記録を commit するか、追跡ツリーの外に置くか（`load.md` の未決を引く）。
- キー名・ファイル名の仮称。
- 環境による実行時間のばらつきの扱い（`TASK-595` の記録の残り）。
- 線引きで組込み先へ移る部分を、受け先が持つことの確認（規則 1）。

## 後段との関係

- 2/6（#1442）: 繰り返して測る。3/6（#1443）: 候補を整理する（値は決めない）。4/6（#1444）: 利用者が R を決めて `D-` を残す。5/6・6/6（#1445・#1446）: `AUDB-33` の更新案と spec への反映の確認。反映の TASK は `TASK-596`。

## 測定の結果（2/6。#1442。事実。合否の判定ではない）

- 実行日 2026-12-20。読んだ spec の版は 1/6 と同じ `9d9f12c`（この段では読み直していない）。
- コマンド: `cargo test -p fandhe-auth-adapter-pg --locked --test refresh_concurrent_suite_pg -- --ignored --nocapture` を、試験の外から 10 回起動（N = 10 は仮置きで要件の値ではない。人の確認待ち）。最初の 1 回も数え、測り捨てなし。各回の所要は約 15 秒。
- 条件（10 回とも同一。`class=test_condition`）: PostgreSQL のイメージは `dev/postgres/compose.yaml` のタグ（`17.12`）、`server_version_num=170012`、`deadlock_timeout=1s`、試行数 100、負荷用のプール 70、tokio の worker 4。build profile は取得元が無く `unknown`（コマンドは `--release` なしの `cargo test`。この段の採取時は `debug` と記録したが、推測の値で、確かめていない）。機材は cpu_count 10・arch x86_64・os_family unix・memory_mib と virtualization は `unknown`。
- 同時に掛かっていた他の作業の負荷は統制しておらず、未知。環境が違う実行とは混ぜない。
- 手順 3 の各回の開始・終了時刻（UTC）は、2/6 では採取していない（未採取）。
- 各回の終了コードは 10 回とも 0。デッドロックの増分は 2 並列・64 並列とも 10 回すべて 0 件（下の `deadlocks=0` の行。デッドロック 0 件の確認は同じ実行で行った）。失敗した回・止めた回は無い。
- 区間: `present_window` は同時の回転の開始から全戻り値がそろうまで。`run_wall` は seed と読み返し・判定を含む壁時計で別の量。PoC-1 の「試験 1 回分の全体の時間」とは同じではなく、B2 にこれを採るかは未決。
- 下の行は各回の標準エラーから機械で抜き出した（手で書き写していない）。試行ごとの生の行は commit しない（置き場は未決）。

### 並列 64（主）

```
run=1 timing: n=100 min_ns=34414327 p50_ns=42091642 p95_ns=59331229 p99_ns=67678575 max_ns=84950050 class=measured
run=1 ratio_run: parallel=64 interval=present_window class=measured n=100 min_ns=34414327 max_ns=84950050 sum_ns=4444615339 deadlocks=0 refs=measured
run=1 ratio_run_wall: parallel=64 interval=run_wall class=measured ns=4868879243 refs=measured
run=1 refresh-concurrent-suite parallel=64 trials=100 deadlocks=0
run=2 timing: n=100 min_ns=33548615 p50_ns=40654775 p95_ns=53780778 p99_ns=56457939 max_ns=58510055 class=measured
run=2 ratio_run: parallel=64 interval=present_window class=measured n=100 min_ns=33548615 max_ns=58510055 sum_ns=4224035286 deadlocks=0 refs=measured
run=2 ratio_run_wall: parallel=64 interval=run_wall class=measured ns=4637273398 refs=measured
run=2 refresh-concurrent-suite parallel=64 trials=100 deadlocks=0
run=3 timing: n=100 min_ns=32583864 p50_ns=40516272 p95_ns=52105401 p99_ns=57839088 max_ns=69194257 class=measured
run=3 ratio_run: parallel=64 interval=present_window class=measured n=100 min_ns=32583864 max_ns=69194257 sum_ns=4233736710 deadlocks=0 refs=measured
run=3 ratio_run_wall: parallel=64 interval=run_wall class=measured ns=4652128842 refs=measured
run=3 refresh-concurrent-suite parallel=64 trials=100 deadlocks=0
run=4 timing: n=100 min_ns=35919042 p50_ns=45358022 p95_ns=58951570 p99_ns=71223627 max_ns=71860826 class=measured
run=4 ratio_run: parallel=64 interval=present_window class=measured n=100 min_ns=35919042 max_ns=71860826 sum_ns=4615876664 deadlocks=0 refs=measured
run=4 ratio_run_wall: parallel=64 interval=run_wall class=measured ns=5059645772 refs=measured
run=4 refresh-concurrent-suite parallel=64 trials=100 deadlocks=0
run=5 timing: n=100 min_ns=35194593 p50_ns=45316711 p95_ns=60582954 p99_ns=66535276 max_ns=71058687 class=measured
run=5 ratio_run: parallel=64 interval=present_window class=measured n=100 min_ns=35194593 max_ns=71058687 sum_ns=4641609937 deadlocks=0 refs=measured
run=5 ratio_run_wall: parallel=64 interval=run_wall class=measured ns=5093463951 refs=measured
run=5 refresh-concurrent-suite parallel=64 trials=100 deadlocks=0
run=6 timing: n=100 min_ns=39063501 p50_ns=56351430 p95_ns=84364482 p99_ns=101653346 max_ns=113038851 class=measured
run=6 ratio_run: parallel=64 interval=present_window class=measured n=100 min_ns=39063501 max_ns=113038851 sum_ns=5936747982 deadlocks=0 refs=measured
run=6 ratio_run_wall: parallel=64 interval=run_wall class=measured ns=6477109607 refs=measured
run=6 refresh-concurrent-suite parallel=64 trials=100 deadlocks=0
run=7 timing: n=100 min_ns=37284837 p50_ns=70084085 p95_ns=92792582 p99_ns=102691720 max_ns=118820100 class=measured
run=7 ratio_run: parallel=64 interval=present_window class=measured n=100 min_ns=37284837 max_ns=118820100 sum_ns=6777804997 deadlocks=0 refs=measured
run=7 ratio_run_wall: parallel=64 interval=run_wall class=measured ns=7391070884 refs=measured
run=7 refresh-concurrent-suite parallel=64 trials=100 deadlocks=0
run=8 timing: n=100 min_ns=29956973 p50_ns=45422354 p95_ns=58122853 p99_ns=64773590 max_ns=67721373 class=measured
run=8 ratio_run: parallel=64 interval=present_window class=measured n=100 min_ns=29956973 max_ns=67721373 sum_ns=4609388415 deadlocks=0 refs=measured
run=8 ratio_run_wall: parallel=64 interval=run_wall class=measured ns=5070737183 refs=measured
run=8 refresh-concurrent-suite parallel=64 trials=100 deadlocks=0
run=9 timing: n=100 min_ns=32278372 p50_ns=53185417 p95_ns=74876027 p99_ns=105522072 max_ns=148006371 class=measured
run=9 ratio_run: parallel=64 interval=present_window class=measured n=100 min_ns=32278372 max_ns=148006371 sum_ns=5547135341 deadlocks=0 refs=measured
run=9 ratio_run_wall: parallel=64 interval=run_wall class=measured ns=6121278585 refs=measured
run=9 refresh-concurrent-suite parallel=64 trials=100 deadlocks=0
run=10 timing: n=100 min_ns=33894666 p50_ns=43969630 p95_ns=58963996 p99_ns=80842660 max_ns=91800562 class=measured
run=10 ratio_run: parallel=64 interval=present_window class=measured n=100 min_ns=33894666 max_ns=91800562 sum_ns=4618990753 deadlocks=0 refs=measured
run=10 ratio_run_wall: parallel=64 interval=run_wall class=measured ns=5060089087 refs=measured
run=10 refresh-concurrent-suite parallel=64 trials=100 deadlocks=0
```

### 並列 2（参考）

```
run=1 timing: n=100 min_ns=1378573 p50_ns=1910160 p95_ns=2873042 p99_ns=4072555 max_ns=4909030 class=measured
run=1 ratio_run: parallel=2 interval=present_window class=measured n=100 min_ns=1378573 max_ns=4909030 sum_ns=199993841 deadlocks=0 refs=measured
run=1 ratio_run_wall: parallel=2 interval=run_wall class=measured ns=456604932 refs=measured
run=1 refresh-concurrent-suite parallel=2 trials=100 deadlocks=0
run=2 timing: n=100 min_ns=1441848 p50_ns=1940662 p95_ns=2842843 p99_ns=4057123 max_ns=5666610 class=measured
run=2 ratio_run: parallel=2 interval=present_window class=measured n=100 min_ns=1441848 max_ns=5666610 sum_ns=209188667 deadlocks=0 refs=measured
run=2 ratio_run_wall: parallel=2 interval=run_wall class=measured ns=473860765 refs=measured
run=2 refresh-concurrent-suite parallel=2 trials=100 deadlocks=0
run=3 timing: n=100 min_ns=1245488 p50_ns=1670502 p95_ns=2595825 p99_ns=3849890 max_ns=4859758 class=measured
run=3 ratio_run: parallel=2 interval=present_window class=measured n=100 min_ns=1245488 max_ns=4859758 sum_ns=182417795 deadlocks=0 refs=measured
run=3 ratio_run_wall: parallel=2 interval=run_wall class=measured ns=408603784 refs=measured
run=3 refresh-concurrent-suite parallel=2 trials=100 deadlocks=0
run=4 timing: n=100 min_ns=1459676 p50_ns=2511403 p95_ns=5778753 p99_ns=6164138 max_ns=7671089 class=measured
run=4 ratio_run: parallel=2 interval=present_window class=measured n=100 min_ns=1459676 max_ns=7671089 sum_ns=290397038 deadlocks=0 refs=measured
run=4 ratio_run_wall: parallel=2 interval=run_wall class=measured ns=680883521 refs=measured
run=4 refresh-concurrent-suite parallel=2 trials=100 deadlocks=0
run=5 timing: n=100 min_ns=1292583 p50_ns=1697815 p95_ns=2725393 p99_ns=4572592 max_ns=5663592 class=measured
run=5 ratio_run: parallel=2 interval=present_window class=measured n=100 min_ns=1292583 max_ns=5663592 sum_ns=186997947 deadlocks=0 refs=measured
run=5 ratio_run_wall: parallel=2 interval=run_wall class=measured ns=417667705 refs=measured
run=5 refresh-concurrent-suite parallel=2 trials=100 deadlocks=0
run=6 timing: n=100 min_ns=1372715 p50_ns=1738293 p95_ns=2515420 p99_ns=4148453 max_ns=5018957 class=measured
run=6 ratio_run: parallel=2 interval=present_window class=measured n=100 min_ns=1372715 max_ns=5018957 sum_ns=190108577 deadlocks=0 refs=measured
run=6 ratio_run_wall: parallel=2 interval=run_wall class=measured ns=435785085 refs=measured
run=6 refresh-concurrent-suite parallel=2 trials=100 deadlocks=0
run=7 timing: n=100 min_ns=1441318 p50_ns=1922180 p95_ns=2813816 p99_ns=4194648 max_ns=6646549 class=measured
run=7 ratio_run: parallel=2 interval=present_window class=measured n=100 min_ns=1441318 max_ns=6646549 sum_ns=207531480 deadlocks=0 refs=measured
run=7 ratio_run_wall: parallel=2 interval=run_wall class=measured ns=471990563 refs=measured
run=7 refresh-concurrent-suite parallel=2 trials=100 deadlocks=0
run=8 timing: n=100 min_ns=2366701 p50_ns=3164234 p95_ns=4523001 p99_ns=5641485 max_ns=11101786 class=measured
run=8 ratio_run: parallel=2 interval=present_window class=measured n=100 min_ns=2366701 max_ns=11101786 sum_ns=334695184 deadlocks=0 refs=measured
run=8 ratio_run_wall: parallel=2 interval=run_wall class=measured ns=766707514 refs=measured
run=8 refresh-concurrent-suite parallel=2 trials=100 deadlocks=0
run=9 timing: n=100 min_ns=1326741 p50_ns=1775190 p95_ns=2542548 p99_ns=3485950 max_ns=5501039 class=measured
run=9 ratio_run: parallel=2 interval=present_window class=measured n=100 min_ns=1326741 max_ns=5501039 sum_ns=191816886 deadlocks=0 refs=measured
run=9 ratio_run_wall: parallel=2 interval=run_wall class=measured ns=429820347 refs=measured
run=9 refresh-concurrent-suite parallel=2 trials=100 deadlocks=0
run=10 timing: n=100 min_ns=1245694 p50_ns=1570408 p95_ns=2329138 p99_ns=3482842 max_ns=7145599 class=measured
run=10 ratio_run: parallel=2 interval=present_window class=measured n=100 min_ns=1245694 max_ns=7145599 sum_ns=172477920 deadlocks=0 refs=measured
run=10 ratio_run_wall: parallel=2 interval=run_wall class=measured ns=386875021 refs=measured
run=10 refresh-concurrent-suite parallel=2 trials=100 deadlocks=0
```

決めていないこと: R の値・候補の選び（A〜D、B1/B2）・2 並列を R の対象に含めるか・N の確定・生の記録の置き場・キー名と区間名の仮称。候補の整理は #1443、決定は #1444（利用者）。参照実装での結果は `AUDB-33` の確定にも組込み先の合格にも数えない（ACPT-7）。

```
ratio_limit: R class=undecided value=none refs=AUDB-33
judgment:
```

## 分布の要約と比の候補の整理（3/6。#1443。観測値の整理で、決定ではない）

- 2026-12-20 の追記: この節の比は、上の 2/6 の節の測定値から作った定義ごとの観測値で、閾値でも R の案でもない。冒頭の「R の値・閾値の候補・合否は持たない」は変わらない。
- 入力は上の 2/6 の節の `run=` で始まる行だけ（試行ごとの生の行は commit していない）。数値は整数で機械が計算し、手で書き写していない。
- `ratio_milli` = 切り捨て（`max_ns*1000/min_ns`）。「最小の千分率」= この記録の全回が `max_ns*1000 <= R_milli*min_ns` を満たす最小の整数（切り上げ）。後者はこの記録で観測した下限で、R の案ではない。
- 条件は 2/6 のまま: N = 10 は仮置き、build profile は `unknown`、各回の時刻は未採取、他の作業の負荷は未統制。10 回すべてを使い、遅い回も落としていない。並列 64 と並列 2 は母集団を混ぜない。
- B2 の `run_wall` は seed・読み返し・判定を含む壁時計で、PoC-1 の「試験 1 回分の全体の時間」と同じ量ではない。B2 に採るかは未決。PoC-1 の値は R の入力にも比べる値にもしない。
- 参照実装（`crates/adapter-pg`）の結果は `AUDB-33` の確定にも組込み先の合格にも数えない（ACPT-7）。
- `ratio_candidate` の A の行は回ごとに `run=<r>` を足した形（キー名は仮置き）。B2 は区間が `run_wall` で、他は `present_window` または `sum_ns`。

### 並列 64（主）

回ごとの統計の 10 回をまたいだ幅（ns。各欄は 10 回の最小〜最大）:

| 統計 | 最小の回 | 最大の回 |
| --- | --- | --- |
| min_ns | 29956973（8 回目） | 39063501（6 回目） |
| p50_ns | 40516272（3 回目） | 70084085（7 回目） |
| p95_ns | 52105401（3 回目） | 92792582（7 回目） |
| p99_ns | 56457939（2 回目） | 105522072（9 回目） |
| max_ns | 58510055（2 回目） | 148006371（9 回目） |
| run_wall | 4637273398（2 回目） | 7391070884（7 回目） |

プールした 1000 試行: min_ns=29956973（8 回目）、max_ns=148006371（9 回目）、平均 = Σsum_ns ÷ 1000 = 49649941 ns（切り捨て）、デッドロックの増分の合計 0。プールした百分位は、試行ごとの行が無いので作れない（推定しない）。

A（各回の 100 試行の `present_window`）:

| 回 | min_ns | max_ns | ratio_milli | 最小の千分率 |
| --- | --- | --- | --- | --- |
| 1 | 34414327 | 84950050 | 2468 | 2469 |
| 2 | 33548615 | 58510055 | 1744 | 1745 |
| 3 | 32583864 | 69194257 | 2123 | 2124 |
| 4 | 35919042 | 71860826 | 2000 | 2001 |
| 5 | 35194593 | 71058687 | 2019 | 2020 |
| 6 | 39063501 | 113038851 | 2893 | 2894 |
| 7 | 37284837 | 118820100 | 3186 | 3187 |
| 8 | 29956973 | 67721373 | 2260 | 2261 |
| 9 | 32278372 | 148006371 | 4585 | 4586 |
| 10 | 33894666 | 91800562 | 2708 | 2709 |

候補の一覧（定義ごとの観測した比。この記録の全回を満たす最小の千分率で、R の案ではない）:

| 候補 | 母集団 | 観測した対と比 |
| --- | --- | --- |
| A（幅） | 各回 n=100、10 回 | 最小の回 2 回目 ratio_milli=1744、最大の回 9 回目 ratio_milli=4585（最小の千分率 4586） |
| B1 | 10 回の sum_ns | min_ns=4224035286（2 回目）, max_ns=6777804997（7 回目）, ratio_milli=1604, 最小の千分率=1605 |
| B2 | 10 回の run_wall | min_ns=4637273398（2 回目）, max_ns=7391070884（7 回目）, ratio_milli=1593, 最小の千分率=1594 |
| C | 1000 試行をプール | min_ns=29956973（8 回目）, max_ns=148006371（9 回目）, ratio_milli=4940, 最小の千分率=4941 |
| D | 各回の A の最大 | 9 回目の対 min_ns=32278372, max_ns=148006371, ratio_milli=4585, 最小の千分率=4586 |

```
ratio_candidate: A parallel=64 run=2 class=measured n=100 min_ns=33548615 max_ns=58510055 refs=measured
ratio_candidate: A parallel=64 run=9 class=measured n=100 min_ns=32278372 max_ns=148006371 refs=measured
ratio_candidate: B1 parallel=64 class=measured n=10 min_ns=4224035286 max_ns=6777804997 refs=measured
ratio_candidate: B2 parallel=64 class=measured n=10 min_ns=4637273398 max_ns=7391070884 refs=measured
ratio_candidate: C parallel=64 class=measured n=1000 min_ns=29956973 max_ns=148006371 refs=measured
ratio_candidate: D parallel=64 class=measured n=100 min_ns=32278372 max_ns=148006371 refs=measured
```

### 並列 2（参考）

回ごとの統計の 10 回をまたいだ幅（ns。各欄は 10 回の最小〜最大）:

| 統計 | 最小の回 | 最大の回 |
| --- | --- | --- |
| min_ns | 1245488（3 回目） | 2366701（8 回目） |
| p50_ns | 1570408（10 回目） | 3164234（8 回目） |
| p95_ns | 2329138（10 回目） | 5778753（4 回目） |
| p99_ns | 3482842（10 回目） | 6164138（4 回目） |
| max_ns | 4859758（3 回目） | 11101786（8 回目） |
| run_wall | 386875021（10 回目） | 766707514（8 回目） |

プールした 1000 試行: min_ns=1245488（3 回目）、max_ns=11101786（8 回目）、平均 = Σsum_ns ÷ 1000 = 2165625 ns（切り捨て）、デッドロックの増分の合計 0。プールした百分位は、試行ごとの行が無いので作れない（推定しない）。

A（各回の 100 試行の `present_window`）:

| 回 | min_ns | max_ns | ratio_milli | 最小の千分率 |
| --- | --- | --- | --- | --- |
| 1 | 1378573 | 4909030 | 3560 | 3561 |
| 2 | 1441848 | 5666610 | 3930 | 3931 |
| 3 | 1245488 | 4859758 | 3901 | 3902 |
| 4 | 1459676 | 7671089 | 5255 | 5256 |
| 5 | 1292583 | 5663592 | 4381 | 4382 |
| 6 | 1372715 | 5018957 | 3656 | 3657 |
| 7 | 1441318 | 6646549 | 4611 | 4612 |
| 8 | 2366701 | 11101786 | 4690 | 4691 |
| 9 | 1326741 | 5501039 | 4146 | 4147 |
| 10 | 1245694 | 7145599 | 5736 | 5737 |

候補の一覧（定義ごとの観測した比。この記録の全回を満たす最小の千分率で、R の案ではない）:

| 候補 | 母集団 | 観測した対と比 |
| --- | --- | --- |
| A（幅） | 各回 n=100、10 回 | 最小の回 1 回目 ratio_milli=3560、最大の回 10 回目 ratio_milli=5736（最小の千分率 5737） |
| B1 | 10 回の sum_ns | min_ns=172477920（10 回目）, max_ns=334695184（8 回目）, ratio_milli=1940, 最小の千分率=1941 |
| B2 | 10 回の run_wall | min_ns=386875021（10 回目）, max_ns=766707514（8 回目）, ratio_milli=1981, 最小の千分率=1982 |
| C | 1000 試行をプール | min_ns=1245488（3 回目）, max_ns=11101786（8 回目）, ratio_milli=8913, 最小の千分率=8914 |
| D | 各回の A の最大 | 10 回目の対 min_ns=1245694, max_ns=7145599, ratio_milli=5736, 最小の千分率=5737 |

```
ratio_candidate: A parallel=2 run=1 class=measured n=100 min_ns=1378573 max_ns=4909030 refs=measured
ratio_candidate: A parallel=2 run=10 class=measured n=100 min_ns=1245694 max_ns=7145599 refs=measured
ratio_candidate: B1 parallel=2 class=measured n=10 min_ns=172477920 max_ns=334695184 refs=measured
ratio_candidate: B2 parallel=2 class=measured n=10 min_ns=386875021 max_ns=766707514 refs=measured
ratio_candidate: C parallel=2 class=measured n=1000 min_ns=1245488 max_ns=11101786 refs=measured
ratio_candidate: D parallel=2 class=measured n=100 min_ns=1245694 max_ns=7145599 refs=measured
```

観測した事実（判定ではない）:

- 定義によって比の大きさが違う。並列 2 は絶対の時間が小さく、どの定義でも並列 64 より比が大きく出ている。
- 並列 64 では、6・7・9 回目で p50 または max が他の回より高い。並列 2 では 4・8 回目が高い。原因は記録が無く、断定しない（負荷は未統制）。
- プールした百分位は作っていない。要るなら試行ごとの生の行の置き場（未決）を決めて測り直す。

決めていないこと（#1444 で利用者が決める）: 採る定義（A〜D、B1/B2）・観測値に余裕を持たせるか・2 並列を R の対象に含めるか・N の確定と負荷を統制した測り直し・R の分母と分子の持ち方・生の記録の置き場・線引きで組込み先へ移る部分の受け先の確認（規則 1）。

```
ratio_limit: R class=undecided value=none refs=AUDB-33
judgment:
```

## 4/6・5/6（2026-12-22）

利用者の決定（R = 3）と `AUDB-33` の更新案は、30 KB の予算のため `docs/records/task-31-r-decision.md` に置いた。
