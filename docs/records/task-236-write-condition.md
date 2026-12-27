# TASK-236 書き込みの時の操作中のセッションの条件

同じ場所の鮮度の記録（`TASK-236`）の続き。根拠は `SESS-38`・`AUDB-49`・`AUDB-2`・`LIFE-28`・`LIFE-29`・`D-2026-12-26-1` の (3)(l)。

## 1. 復旧コードの発行（#7991。2026-12-26）

- `RecoveryCodeReissue` が `ActingSessionCondition` を持ち、`reissue_recovery_codes` の実装は、発行と同じ原子的な操作の中で条件を確かめる。鮮度の窓は見直さない。
- セッションなしの発行の道は無い。最初の発行も同じ入口を通る。復旧の完了は `RecoveryFlowStore::complete_recovery` で、今回は変えていない。
- PostgreSQL の参照実装は、本人のアドバイザリロックの後に操作中の行を `FOR SHARE` で読み、その後で旧いコードを失効させる。

検証（2026-12-26。参照実装・試験専用の実装での確認で、組込み先の合格にも確定にも数えない。`ACPT-7`）:

- 条件の契約ケース 3 件（`reissue_condition_cases`）を、メモリの実装と PostgreSQL の参照実装で通した。
- 競合の試験（`recovery_code_session_race_pg.rs`。`--ignored`）は 2 件とも通った。`FOR SHARE` を外す手元の変異では 2 件とも失敗した（変異はコミットしていない）。

残り・未決（決める人は利用者）:

- passkey の追加（#7990）・削除（#7992）の分と、5 操作の走査・記録のまとめ（#7993）。
- ほかの書き込みに条件を足すか、アイドルの期限（`SESS-19`）を条件に含めるか。
- 名前と置き場（`LIB-15`）、拒否に `AlreadyConsumed` を使うこと、条件を衝突より先に判定すること（Claude の案）は、人の確認待ち。
- `AUDB-49`・`LIFE-28`・`LIFE-29`・`SESS-38` のステータスは変えていない。
- `security-auditor` の監査は未実施（この段の実行環境に専門のサブエージェントが無い）。安全の確定ではない（`CG-2`）。

## 2. 確認と書き込みを分けた実装を落とすケース（#8065。2026-12-27）

事後の確認（1 章の実装への追記）:

- #8044 のマージ（`9d0e02dfd`。2026-12-26）の後の監査は高 0・中 0・低 3。出典は #8065 の本文。AI による一次監査で、安全の確定ではない（`CG-2`）。
- `main` の `f1be3a7c` を取り込んだ head `080bdb81` で流し直した PostgreSQL の試験（`--ignored`）は `recovery_code_pg`・`recovery_sha256_pg`・`recovery_code_session_race_pg`・`recovery_code_contract_pg`・`profile_ops_pg`・`storage_dump_pg`・`storage_dump_m4_2_pg`・`serializable_consume_once_pg` で、終了コード 0。ほかの `--ignored` は流していない。出典は #8044 の本文。

この変更（名前と形は Claude の案で、人の確認待ち）:

- 口 `RecoveryCodeInterleavedReissue`・`CredentialInterleavedAddition`・`OwnRevocationInterleavedChange` と型 `InterleavedOperation`・`InterleavedOutcome` を足し、復旧コードの発行の表を 3 件から 5 件、passkey の追加の表を 5 件から 7 件、個別失効の表を 7 件から 9 件にした（確認の後の失効と値の入れ替え）。
- 値の入れ替えのケースは、`SessionId` が変わらず同じ行を指し続ける実装だけは成功を許す（`SessionId` と値の関係は未決。`TASK-213`）。passkey の表にも `renew_session_value` を使う形が入った。
- 復旧コードと passkey の挟むケースは `Retryable` を許さず、`AlreadyConsumed` だけを合格にする。個別失効は、未知の対象と同じ拒否か、何も反映しない `Retryable` を許す。
- PostgreSQL の参照実装は、試験の DB にだけ入れるトリガーと advisory lock で、実際の操作を commit の前で止める（`tests/common/acting_change.rs`。`src/` は変えていない）。
- `recovery_code_session_race_pg` に、全失効・復旧の完了・値の入れ替えを相手にする試験（相手が先・発行が先）を足した。

検証（2026-12-27。参照実装・試験専用の実装の確認で、組込み先の合格にも確定にも数えない。`ACPT-7`）:

- 分けた偽の実装（復旧コード・passkey・個別失効）は、足したケースで不合格になる。復旧コードと passkey は足す前のケースを全て通り、個別失効は足す前の同時のケースでも落ちる。
- `--ignored` の `recovery_code_session_race_pg`（3 回追加で流した）・`recovery_code_contract_pg`・`credential_additional_pg`・`session_contract_pg`・`recovery_code_pg`・`recovery_sha256_pg`・`recovery_start_concurrent_pg`・`profile_ops_pg`・`serializable_consume_once_pg`・`storage_dump_pg` は終了コード 0。
- 手元の変異（コミットしていない）: `LOCK_ACTING` の `FOR SHARE OF s` を外すと、復旧コードと passkey の挟むケースと、全失効・値の入れ替えを相手にする競合の試験が落ちる。復旧の完了は本人の advisory lock で直列になるので落ちない。`LOCK_OWN_SESSIONS` の `FOR UPDATE OF s` を外すと、個別失効の挟むケースと同時のケースが落ちる。
- `security-auditor` の監査は未実施（この段の実行環境に専門のサブエージェントが無い）。安全の確定ではない（`CG-2`）。

残る限界と未決（決める人は利用者）:

- 口を正しい位置に挟まない実装（契約の操作を呼ばずに拒否を返す形を含む）は検知しない。`SessionId` が入れ替えで変わらない実装の分割は、失効のケースだけが見る。複数接続・複数プロセスの並行（`AUDB-15`）は実装の試験が持つ。
- PostgreSQL の競合の試験を CI に載せるか。招待の `InterleavedWrite` を共通の型へ寄せるか。
- `SESS-38`・`AUDB-2`・`AUDB-49`・`AUDB-54`・`SESS-29` のステータスは変えていない。
