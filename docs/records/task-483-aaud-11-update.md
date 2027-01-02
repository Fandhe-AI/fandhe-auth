# TASK-483 `AAUD-11` の根拠欄に足す結果の更新案（下書き）

`TASK-483`（#1964）の 6/6（#1970）の記録。1/6〜4/6 は [`task-483-transfer-await.md`](task-483-transfer-await.md)、5/6 は [`task-483-restore-check.md`](task-483-restore-check.md)。
1 ファイル 30 KB の予算に収めるため、主題で分けた。spec の行の本文は写さず、ID と短い言い換えで書く。採否は利用者が決める。書いたのは Claude で、承認でも決定でもない。

## 1. 位置づけと基準

- これは下書きで、`AAUD-11` を置き換えも確定もしない。`AAUD-11` は検討中のままである（`ACPT-7`・`CG-2`）。
- この記録は規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）に当たらない。今の行の要求が有効である。
- 読んだ spec は `b7fb565`（2027-01-02 に読んだ時点の spec repo の main）。この repo の pin `6c34124` より後で、pin は変えていない。
- コードの版は実装 repo の `238c2c16c`。
- 利用者の決定は、方式（`D-2026-12-22-7` の (3)(e)。転送の完了を発行の応答の前に待つ）と、写しに足す 3 つの ID（`D-2027-01-02-1` の (3)(a)）。
- 推奨で進めただけの分は、番号 278・279・348〜350・392。利用者の指示「今後の確認は推奨で進めてください」の下で置いた案で、個別の答えではなく、spec に記録は無い。最後に利用者が確認する。
- `task-29-transfer-measure.md` の 7/8 の差分 2（停止の注入と実際の復元を `TASK-483` の結果で足す）の続きである。

## 2. 結果（材料）

参照実装（`adapter-pg`。試験専用）の観測である。業務の DB と保存先は別の PostgreSQL のコンテナ。実物の追記専用の保存先は使っていない。根拠の印は付けていない（付け方は人の確認待ち）。

| 確認 | 観測 | 出どころ |
| --- | --- | --- |
| 停止（`SIGTERM`・`SIGKILL` × 交換・回転。点ごとに各 50 回） | 成功を返した発行の欠け 0 件。後送りの後は commit 済みの欠け 0 件。後送りの前は、`at_commit` と `sink_before_write` で 50 件中 50 件が未到達 | 件数は `task-483-transfer-await.md` の 4/6（`bcc7b1f15`。5/6 の変更より前）。5/6 の変更後は、`df795c4fd`（5/6 の記録）と PR #8450 の `13c2eaf2c` の実行で成功（後者が stop を含むのは Claude の読み。件数の内訳の記録は無い） |
| 発行の記録の書き込みの失敗 | `Unknown`。業務の行も保存先の記録も増えない | 同上 |
| 保存先の上限超えの遅れ・無応答・切断 | 成功を返した発行は 0 件（`Unknown`）。業務の記録は 1 件残る。遅れた分は後送りなしで届き、ほかは後送りで届く | 同上 |
| 後送りの後に業務の DB を復元 | 交換・回転とも commit 済み 92、復元で消えた行 47、保存先の欠け 0、食い違い 0 | `task-483-restore-check.md`（`df795c4fd`）と、3 章のこの段の実行（`238c2c16c`） |
| 後送りなしで復元 | 交換・回転とも commit 済み 8 のうち、成功を返していない 2 件が業務の DB と保存先の両方から消える。成功を返した発行の欠けは 0 | 同上 |
| 写しの 3 つの ID | 失われた発行の 1 件は、保存先だけを読んだ本人・クライアント・系列の ID が控えと一致した。ほかの件は控えとの全欄の一致で見た | 同上 |

PR #8450 の本文は、`13c2eaf2c` で `adapter-pg` の `--ignored` の全対象を流し、138 対象・成功 434・失敗 0 と記す（この段では流していない）。

## 3. 実行手順

前提は Docker（Docker Compose）・`openssl`・`cargo`。ここに挙げる試験のうち `#[ignore]` のものは CI では流れない。

```bash
cargo test -p fandhe-auth-adapter-pg --locked --test issuance_transfer_restore_pg -- --ignored --nocapture --test-threads=1
cargo test -p fandhe-auth-adapter-pg --locked --test issuance_transfer_stop_pg -- --ignored
cargo test -p fandhe-auth-adapter-pg --locked --test issuance_transfer_await_pg -- --ignored
```

| 対象 | 期待（終了コード 0・失敗 0） | 中身 |
| --- | --- | --- |
| restore | 5 件成功、1 件は対象外（`--ignored` で外れる単体の判定） | `exchange_records_survive_a_restore_after_backfill`・`rotation_records_survive_a_restore_after_backfill`・`exchange_restore_without_backfill_loses_only_unreturned_records`・`rotation_restore_without_backfill_loses_only_unreturned_records` と、子の入口 `issuance_transfer_restore_child` |
| stop | 11 件（子の入口を含む）。このほかに `--ignored` で外れる `reconcile_counts_missing_extra_and_mismatched` がある | `sigterm_during_repeated_exchange_loses_no_record`・`sigterm_during_repeated_rotation_loses_no_record`・`sigkill_during_repeated_exchange_loses_no_record`・`sigkill_during_repeated_rotation_loses_no_record`・`exchange_record_write_failure_leaves_nothing_in_the_sink`・`rotation_record_write_failure_leaves_nothing_in_the_sink`・`exchange_gets_no_success_while_the_sink_is_slow_or_down`・`rotation_gets_no_success_while_the_sink_is_slow_or_down`・`sink_is_append_only_and_does_not_overwrite`、`a_differing_id_in_the_sink_is_not_overwritten` |
| await | 8 件 | `issuance_transfer_suite_passes` ほか、待ち・後送り・写しの ID の試験 |

4/6 は `--exact <試験名>` を足して、5/6（`df795c4fd`）は試験名で分けて stop を流した。PR #8450 の `13c2eaf2c` の全対象の実行は、stop の対象も含むと読んでいる（Claude の読み）。

`StartFailed`（DB の起動の失敗）が出た場合は、panic が全てそれであることを確かめて流し直す。

この段で流したもの（2027-01-02 08:53〜08:54 UTC、`238c2c16c`、rustc 1.100.0）:

- restore: 終了コード 0。5 件成功・失敗 0・1 件は対象外。`StartFailed` は 0 件。件数は 2 章の表と一致した。復元の後に使い回された `lineage_id` は交換 2 件・回転 3 件で、5/6 の記録と同じだった。

流していないもの:

- stop・await は流していない。`-- --list` で対象の名前と件数を確かめただけである。stop の件数の出どころは 4/6 の記録（`bcc7b1f15`）で、`a_differing_id_in_the_sink_is_not_overwritten` は 5/6 で足され、4/6 の記録には無い。

## 4. 更新案の表

| 要素 | 案の向き | 根拠 | 要求値への影響 |
| --- | --- | --- | --- |
| 前提・操作・期待・優先度・ステータス・確定の範囲 | 変えない | `ACPT-7` | なし |
| 根拠欄 | 日付付きの追記を 1 つ足す（5 章） | `TASK-483` の成果物 | なし |
| `D-2026-12-22-7` の追記が `TASK-483` で確かめるとした 3 点（PostgreSQL・保存先の停止・実際の復元） | 参照実装の結果が出たことを足す。保存先の停止は、追記の待ち・バックエンドの終了・経路の切断で代え、インスタンスは止めていないことも書く | 2 章、`task-483-transfer-await.md` の 4/6 | なし |
| 残る差 | 後送りなしの復元で失われる発行、停止の注入と復元が別の実行であること、特定の 1 件が届かないと後ろの記録が届かない点、対象の外の発行の操作を、結果と同じ段落に書く | 2 章、#8451、#8466 | なし |
| `D-2027-01-02-1` の追記の「#8450 は記録の時点で未マージ」 | その後マージされた（`3a0cea6bc`）と足す。元の文は書き換えない | 実装 repo の `main` | なし |

## 5. 反映の文の下書き

`AAUD-11` の 2026-12-22・2027-01-02 の追記と重なる内容は省いた。

> **（日付）追記（（決定 ID））。`TASK-483` の参照実装の結果**: 試験専用の参照実装（業務の DB と保存先は別の PostgreSQL）で、停止と失敗の注入と、業務の DB の復元を、別の実行で行った（コードの版は、停止と失敗の注入が実装 repo の `bcc7b1f15`、復元が `df795c4fd` と `238c2c16c`）。停止の注入は点ごとに `SIGTERM`・`SIGKILL` の各 50 回、発行の記録の書き込みの失敗は点ごとに 50 回で、この後に復元はしていない。復元の試験は自前の少数の注入（バックアップの前後で、停止は点ごとに各 3 回を `SIGTERM`・`SIGKILL` で交互。後には記録の書き込みの失敗を点ごとに 1 回と、保存先の上限超えを 1 回足す）に対するもので、50 回以上の注入に続けて復元まで確かめてはいない。注入の下で、成功を返した発行の欠けは 0 件だった。commit の後・転送の前に停止した発行は、後送りの前は保存先に無く、後送りの後は commit 済みの欠けが 0 件だった。復元の試験では、後送りの後に業務の DB を戻しても保存先の欠けは 0 件だった。待つ上限（既定 5 秒は、利用者が個別には確かめていない案の値。試験は 1 秒も）を超える保存先の遅れ・無応答の停止と、経路の切断の下でも、成功を返した発行は 0 件だった。保存先のインスタンスは止めておらず、追記の待ち・バックエンドの終了・経路の切断で代えた。一方、後送りをせずに業務の DB を復元した試験では、交換・回転のそれぞれで、commit 済みで成功を返していない 2 件が業務の DB と保存先の両方から失われた。後送りで特定の 1 件が届かないと、後ろの記録が届かない点も残る（実装 repo の #8451）。記録を受けない発行の操作などは対象の外にある。実物の追記専用の保存先、保存先の側の復元、並行の発行と停止・復元の組み合わせは確かめていない。PostgreSQL と実の時計での転送の遅れは測っていない。写しに 3 つの ID を足す実装（実装 repo の PR #8450）はその後マージされた。組込み先の保存先の確かめにも、本項の合格にも数えない。期待・優先度・ステータス（検討中）・確定の範囲は変えない。規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）に当たらない。

## 6. 期待との差・限界・人に伺う点

決める人は利用者。ここでは答えを出さない。

期待との差と、伺う点:

1. 「欠け 0 件」を後送りの後に照合するのは Claude の読みで、確かめていない。
2. commit 済み・未応答で、後送りの前に業務の DB が戻ると両方から消える発行の扱い。この欠けを認める答えは**緩める向き**になる。
3. 「全ての発行」の外に残る操作: `issue_with_request_id`・`exchange_device_request` は記録を受けず、回転はアクセストークンの行を同じ単位で書かない（#8466。open）。
4. 後送りで特定の 1 件が届かないと後ろの記録が届かない点と、契約テストが写しの中身を見ない点（#8451。open）。
5. `D-2026-12-22-7` の (5)(a)（本体が方式を決めるのか）と (5)(b)（待つ時間の上限などの細部）。番号 278・279・348〜350・392 の最後の確認。
6. 保存先の記録を保存する期間と見てよい人（`D-2027-01-02-1` の (5)(a)。本番の保存先へつなぐ前）。写しに `AAUD-2` の残りの項目（`sid`・認証イベント ID など）も要るか。

見ていないこと:

- 各点 50 回の停止の注入に続けての復元。復元の前の注入は、バックアップの前後で点ごとに各 3 回である（失敗の注入も少数）。
- 実物の追記専用の保存先と、保存先の側の復元。
- 保存先のインスタンス自体の停止と、後送りの途中の停止。
- 並行の発行と、停止・復元の組み合わせ。復元で未消費に戻ったコード・refresh の扱い。
- `SIGTERM` を受けて片付ける停止（子に signal の handler は無い）。
- PostgreSQL と実の時計での転送の遅れの測定。
- 保存先の追記だけの権限は、管理者の接続に `role` を指定して模したもので、別の資格情報ではない。

## 7. 反映の順序と人の段

- `04-behavior/audit.md` の `AAUD-11` が先で、`spec.md` の写し、`05-tasks.md` の `TASK-483` の順。spec repo への PR は、利用者の明示の指示を待つ。
- 検討中から確定への変更は、この更新案の採否とは別の段で、利用者だけが記録する。

採否: （利用者が記入する。空欄のまま）

確定への変更: （利用者が記録する。空欄のまま）

## 8. 受け入れ条件との対応

| #1970 の条件 | 節 |
| --- | --- |
| 結果と実行手順をまとめた更新案がある | 2〜5 |
| 検討中から確定への変更は利用者が記録する段として残し、AI は確定にしない | 1・7 |
| 〔仮想〕の合格で実機の項目を確定扱いしていない | 1・2・5。根拠の印を付けず、ステータスを変えない |
