# TASK-505 復旧コードの保存の記録

`task-504-storage-forms.md` の分母 8 の下に付いていた TASK-505 の節を、そこから原文のまま移した（30 KB の予算のため）。

全体の形（識別部 + 区切り + 秘密部）の案は `task-256-recovery-code.md` にある。案で、決定ではない。

## TASK-505 1/6（#737）復旧コードの保存の列の形（分母 8 は変えない）

- 列の形は既存（`recovery_codes`: `code_id`・`principal_id`・`secret_sha256`〔32 バイトの CHECK〕・`consumed`・`revoked`）のまま。形は spec の `D-2026-12-19-5` の (3)(a)（128 ビット・鍵なしの SHA-256・salt なし）による。人が NIST の原文を確かめた記録ではなく、同 (5)(a) の差が残る。salt・HMAC・argon2 は足していない。
- 足したもの: `HighEntropyKind::RecoveryCodeSecret`（名前は仮称で人の確認待ち。`LIB-15`）と、秘密部だけの SHA-256 であることの単体試験。契約の発行の経路（`reissue_recovery_codes`）で 8 本が 8 行になり、秘密部が 32 バイトの SHA-256 だけで、文字列・直列化の型の列が 0 件であることの `make it-db` の試験（`recovery_code_pg.rs`）。
- 範囲外と追跡先: 対応表の #6 の行の更新は #738、ダンプの走査は #740、変異 M4-2 は #741、client secret は #742。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-2`・`SECR-3`・`SECR-4` を確定にしない（`ACPT-7`・`CG-2`）。

## TASK-505 2/6（#738）ハッシュの種類の一覧への記載（分母 8 は変えない）

- 対応表の #6 の行を、「更新の仕方」が `TASK-505` に割り当てた更新として直した。区分（128 ビット）・ハッシュの種類（鍵なし SHA-256）・鍵（なし）は変えず、分母 8 と集計（鍵なし SHA-256 が 6、HMAC が 2、今の列がある値が 6）も変わらない。
- core の種類は `HighEntropyKind::RecoveryCodeSecret`（仮称。`LIB-15`）。
- 「argon2・鍵付きの列が 0 件」の範囲は `recovery_codes` に限る。client secret の argon2id（`TASK-507`・#742）と #7 の `user_code_hmac` は別の行で、repo 全体の 0 件ではない。
- 確かめの置き場: 列の集合が許可の集合（`code_id`・`principal_id`・`secret_sha256`・`consumed`・`revoked`）と完全一致し、秘密部の列が 32 バイトの bytea 1 つだけであることの単体試験と、入力が秘密部のバイト列だけであることの単体試験（`recovery_code.rs`。CI の `make test`）。PG の `information_schema` の列の集合の完全一致（`recovery_code_pg.rs`。`make it-db`。CI の外）。
- 範囲外と追跡先: 復旧の試験（#739）、ダンプの走査（#740）、変異 M4-2（#741）、client secret（#742）。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-2`・`SECR-3`・`SECR-4` を満たした・確定にしたことにはならない（`ACPT-7`・`CG-2`）。

## TASK-505 3/6（#739）復旧の試験と SHA-256 の保存（分母 8 は変えない）

- 置き場: `crates/adapter-pg/tests/recovery_sha256_pg.rs`（`#[ignore]`。CI の外）。契約の発行（`reissue_recovery_codes`）→ 照合 → 開始 → 完了と再発行 → 再開始を 1 つの DB で続け、各段の保存が鍵なしの SHA-256（32 バイト）で 1 コード 1 行、どの列にも平文が無いことを確かめる。期待値は Rust 側（`ring`）で計算する。
- 対照: 誤った秘密部・別の本人は同じ拒否で、行は未消費のまま。失効した旧いコードも拒否。
- 流した試験（実行日 2026-12-21、対象の 5 ファイルを `cargo test -p fandhe-auth-adapter-pg --test <名前> -- --ignored` で流し、全て passed・failed 0）: 新規の `recovery_sha256_pg`、既存の `recovery_code_pg`・`recovery_code_contract_pg`・`recovery_flow_pg`・`recovery_flow_contract_pg`。`make it-db` 全体は時間内に終わらず未検証。
- 範囲外と追跡先: 確認コードを含む流れは `TASK-257`、ダンプの走査は #740、変異 M4-2 は #741、client secret は #742、NIST の原文の確かめは `D-2026-12-19-5` の (5)(a)。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-2`・`SECR-3`・`SECR-4` を満たした・確定にしたことにはならない（`ACPT-7`・`CG-2`）。

## TASK-505 4/6（#740）全表のダンプの復旧コードでの走査（分母 8 は変えない）

- 置き場: 駆動は `crates/adapter-pg/tests/common/storage_dump_recovery.rs`、確認は `storage_dump_pg.rs` の (f)（`#[ignore]`。CI の外）。本人 100 人に 8 本（800 本）を契約の発行の口で入れ、25 人ずつの群で 消費（照合・再提示の拒否を含む）・失効・再発行（+200 本）・手つかず に分ける。合計 1,000 本で、1 本につき秘密部と全体の 2 件、針は 2,000 件。
- 「全体」は試験専用の仮の形（識別部の 16 進 + `.` + 秘密部）で、発行・表示の形は未決（人の確認待ち。発行・表示の TASK で決める）。識別部は `code_id` として正当にダンプへ入るので、単独では針にしない。
  - → #1739（TASK-256 2/6）: 試験の「全体」は発行の形（base64url の識別部 8 バイト + `.` + 秘密部 16 バイト）に合わせた。試験専用の値で、生成部の値ではない。形は人の確認待ちのまま（`task-256-recovery-code.md`）。
- 確かめたこと: 針が 2,000 件、行が 1,000 行、消費済み・失効のみ・未使用の行と記録の行がある、ダンプの表に復旧の 2 表が入る、`RecoveryCode` の一致が 0 件（既存の全形の 0 件・対照・検査不能 0 件に加えて）、`recovery_codes` に文字列・直列化の列が 0 件、手つかずの 1 本の SHA-256（bytea の 16 進）がダンプに入る（空振りの防止）。Docker なしの `#[test]` で、秘密部・全体・base64url の検出と、SHA-256 の 16 進と識別部だけでは検出しないことを確かめる（CI の `make test`）。
- 流した試験（2026-12-21）: `storage_dump_pg`・`storage_dump_m25_1_pg` を `-- --ignored` で流し、どちらも passed・failed 0（M25-1 の判定は変わらない）。出力は件数と固定の語だけ。
- 範囲外と追跡先: 変異 M4-2 は #741、client secret は #742、確認コードを含む流れは `TASK-257`、NIST の原文の確かめは `D-2026-12-19-5` の (5)(a)。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-2`・`SECR-3`・`SECR-4` を満たした・確定にしたことにはならない（`ACPT-7`・`CG-2`）。

## TASK-505 5/6（#741）秘密部を平文で保存する変異 M4-2 の検知（分母 8 は変えない）

- 置き場: 変異の試験は `crates/adapter-pg/tests/storage_dump_m4_2_pg.rs`（`#[ignore]`。CI の外）。駆動の差し替え口 `run_with_stores`（refresh と復旧コードの store を渡せる。`run_with` は委譲）と、種類を引数にとる判定の読み `read_only_kind` は `tests/common/storage_dump.rs`。M25-1 の `read_m25_1` は変えていない。
- 変異の形（Claude の選択で、決定ではない）: `recovery_codes` に平文を書く `text` 列を足し、発行（`reissue_recovery_codes`）の成功後に各コードの秘密部を書く。`secret_sha256` は 32 バイトの CHECK があり、そこへ平文を入れると制約が落とす見かけの検知になるため、別の列にした。変異の store は試験の中だけで、feature・環境変数による切り替えは作らない（`DPOL-30`〜`32`）。
- 確かめたこと: 針 2,000 件・発行 1,000 本・操作の網羅（対照の 4/6 と同じ）、平文の行が 1,000 行（消費済み・失効済みを含む）、文字列・直列化の列が 1 件（対照は 0 件）、走査の対照が通り検査不能 0・`RecoveryCode` の一致が平文の行数以上・他の種類の一致 0、終了コード 1（試験が不合格になる＝検知）。Docker なしの `#[test]` で、秘密部を含むダンプだけが検知となり、きれいなダンプ・別の種類の値・SHA-256 の 16 進と識別部だけでは検知にならないことを確かめる（CI の `make test`）。
- 流した試験（2026-12-21、`-- --ignored`）: `storage_dump_m4_2_pg`・`storage_dump_pg`・`storage_dump_m25_1_pg` がいずれも passed・failed 0。出力は件数と固定の語だけ。
- 範囲外と追跡先: client secret の `argon2` を変えていない確認は #742、確認コードを含む流れは `TASK-257`、「全体」の発行・表示の形は未決（発行・表示の TASK で決める）、NIST の原文の確かめは `D-2026-12-19-5` の (5)(a)。
- この合格は〔仮想〕の参照実装での確かめで、`SECR-2`・`SECR-3`・`SECR-4` を満たした・確定にしたことにはならない（`ACPT-7`・`CG-2`）。

## TASK-505 6/6（#742）client secret の argon2 を変えていないことの確かめ（分母 8 は変えない）

- 確かめた範囲: TASK-505 の 5 本のマージ（#7424・#7429・#7434・#7436・#7440）のどれも、`crates/core/src/client_registry` と `docs/records/task-507-client-secret.md` に触れていない（コミットごとの変更ファイル 0 件）。`TASK-505` 1/6 の親から確かめた時点の HEAD までの同じ範囲の差分も 0 件。`client_registry` に鍵なし SHA-256 の型（`KeylessSha256Hash`・`HighEntropyKind`）の参照が 0 件で、`HighEntropyKind` に client secret の種類が無い。`Cargo.lock` に `argon2`・`password-hash` の crate が無いままである。
- `argon2` の語を含むファイルの集合は、1/6 の親の時点から `crates/adapter-pg/src/recovery_code.rs`・`crates/adapter-pg/tests/recovery_code_pg.rs` の 2 つが増えただけで、どちらも「`recovery_codes` に argon2 の列を足すと落ちる」ことを述べるコメントで、client secret の経路ではない。
- 流した試験（実行日 2026-12-21、試験も本番コードも手直ししていない）: `cargo test -p fandhe-auth-core --locked --lib client_registry::client_secret` が 19 passed・failed 0（`storage_form_tests`・`dump_scan_tests` の試験を含む）、`client_registry::credentials` が 2 passed・failed 0、`client_registry::load_tests` が 40 passed・failed 0。
- 限界: 試験は argon2id の PHC 文字列の形（字句と構造）だけを見ていて、argon2 のハッシュの計算・照合はしていない（argon2 の crate は依存に無い。`task-507-client-secret.md` の 2/4・3/4）。DB の実物の表は組込み先の担当（`D-2026-10-30-1`）。
- 範囲外と追跡先: 確認コードを含む流れは `TASK-257`、「全体」の発行・表示の形は未決（発行・表示の TASK で決める）、NIST の原文の確かめは `D-2026-12-19-5` の (5)(a)、照合の crate の採否・強さの下限は `task-507-client-secret.md` の 2/4 の人の判断事項。
- この合格は〔仮想〕の確かめで、`SECR-2`・`SECR-3`・`SECR-4`・`SECR-8` を満たした・確定にしたことにはならない。#736 の成果物が spec とそろっているかの判定は人が行う（`ACPT-7`・`CG-2`）。
