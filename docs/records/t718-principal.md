# TASK-718: 領域「本人」の拒否・上書き・記録・role の契約テスト（#8002）

表は `contract::principal::profile::profile_cases`（13 件）。`contract::principal::cases`（2 件）と合わせて `suite::principal` が流す。
名前・ケース id は仮称で人の確認待ち。結果は〔仮想〕〔モック〕と、試験専用の PostgreSQL 参照実装で、行の充足・確定ではない（`ACPT-7`）。

## 変える条件と見るケース

| 条件 | 変えた値 | ケース | 落ちることを確かめた変異（`principal_profile_fake`） |
| --- | --- | --- | --- |
| 本人の有無 | 無い・有る | `LIFE-5/*-missing-principal` | `CreatesMissing` 等 |
| 同じ本人の再保存 | 同じ値・違う値、Member と Administrator の両方向 | `AUDB-49/*-not-overwritten` | `OverwritesAndSucceeds`・`DowngradesAdministrator` |
| 別の本人の同じ連絡先 | 逐次 | `AUDB-49/contact-not-overwritten`（同時は `cases`） | `RecordsOnTakenContact` |
| 先に持つ値と保存の順 | 連絡先の後に role・role の後に連絡先・両方を持った後の再保存 | `AUDB-49/*-then-*-kept` | `RoleSaveDropsContact`・`ContactSaveDropsRole`・`SecondRecordReplaces` |
| 記録の種類と件数 | 1 件・同じ種別 2 件と違う種別・順に 2 回 | `HOST-11/*-records-kept`・`AUDB-49/*-kept` | `DropsRecords`・`KeepsFirstRecordOnly`・`FixedKind`・`MergesSameKind` |
| 失敗の位置 | 状態の後・記録の後・記録の保存だけ | `HOST-11/*-injection-no-partial` | `SeparateCommits`・`SwallowsRecordError` |
| 失敗の時に先に持つ値 | 無い・他方の値を持つ（交互） | 同上 | `FailureDropsHeldValues` |
| 同じ本人への同時 | 連絡先どうし・role どうし・連絡先と role（各 16 本または 2 本 × 20 回） | `AUDB-15/*-concurrent` | `ReadsThenWrites`（読みを全部そろえてから書く固定の順） |
| 同時の `Retryable` | 上限内・上限超え・書き残し | `AUDB-15/*-concurrent` | `AlwaysRetryable`・`RetryableAfterRecording`（対照は `RetryableThenCorrect`） |

## 見ない範囲（変えない条件と理由）

- `Retryable` は同時のケースだけ 20 回（`tombstone_ledger` の表と同じ試験の値）までやり直す。逐次のケースは競合が無いので、`Retryable` を返せば不合格にする。`Unknown` はどちらも不合格。
- 契約の操作は記録の誤りを握りつぶし、注入の口だけが別に誤りを返す実装は見つけられない。
- 同時のケースは、実装の中の割り込みを制御できない。読んでから書く実装が落ちることを固定の順で確かめたのは偽の実装だけ。
- 別の本人の同時の保存は連絡先だけ（`cases`）。role には本人をまたぐ一意の条件が無い。
- 失敗の注入は記録 1 件の保存で行う。記録が 2 件以上の途中の失敗は見ない（注入の口に件の位置が無い。この 2 つの操作が記録を 2 件以上使うかは未決）。
- 記録の保存だけの失敗は、実装する側が本物の書き込みにつなぐことが前提で、型では防げない。`MemoryStore` と第三者役は記録の追記に誤りの経路が無く、状態の後の注入と同じ位置で止まる。参照実装は状態と記録が 1 文で、2 つは同じ仕掛け。
- 拒否の途中の失敗、複数プロセスにまたがる同時の保存（ケース ID の `AUDB-15/*-concurrent` は 1 つのプロセスの中の同時だけ）、保存した時刻（`AUDB-16`。追跡先は親 #5230）、連絡先の正規形（`TASK-253`）は見ない。
  - 2026-12-27 の注（`TASK-253` 1/4・#1733）: `contract::principal::cases` は 3 件になり、表の件数は合わせて 16 件。連絡先の大文字小文字の違いは `cases` と `AUDB-49/contact-not-overwritten` で見る。ほかの正規形の変種は #1734。

## 検証の記録

2026-12-27。`main` の `54ad5407` を取り込んだ作業ツリーで流した（それより後の `main` は取り込んでいない）。

| コマンド | 終了コード |
| --- | --- |
| `cargo fmt --all -- --check` | 0 |
| `cargo check --workspace --all-targets --locked` | 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | 0 |
| `cargo test --locked --no-fail-fast`（`-p` は core・db-tests・minimal-host・adapter-pg・third-party-host） | 0（5448 passed・0 failed・284 ignored） |
| `make db-contract`・`make secret-expose`・`make check` | 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test principal_contract_pg -- --ignored` | 0（1 passed） |

- Docker を使う試験は、上の `principal_contract_pg` だけを流した（PostgreSQL の参照実装で 15 件）。ほかの `--ignored` の試験は未実施。
- `api-diff` は未実施。

再監査への対応（`Retryable` のやり直し・同じ種別の 2 件）の後に、同じ木で流し直した。上の表の `principal_contract_pg`・`secret-expose`・`make check`・core と adapter-pg の test は、この対応の後には流していない。

| コマンド | 終了コード |
| --- | --- |
| `cargo fmt --all -- --check`・`cargo clippy`（db-tests・minimal-host・third-party-host、`--all-targets -- -D warnings`） | 0 |
| `cargo test --locked --no-fail-fast`（同じ 3 crate） | 0（1179 passed・0 failed・5 ignored） |
| `make db-contract`・`editorconfig-checker` | 0 |

`main`（`e19e1cb2`）を取り込んだ `c811a351` で流し直した。core・db-tests・minimal-host・adapter-pg・third-party-host の `cargo test --locked --no-fail-fast` は 5503 passed・0 failed・286 ignored。`make check`・`make lint`・`make secret-expose`・`make secret-scan` は終了コード 0。Docker の試験は `principal_contract_pg`・`profile_ops_pg`・`invitation_contract_pg`・`enrollment_pg` の 17 件が合格。`cargo semver-checks`（`--release-type minor`）は 5 crate とも 0 件。
