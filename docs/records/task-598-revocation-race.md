# TASK-598 失効と延長の競合の契約テスト

`TASK-598` の記録。3/4（#756）で失効と延長の競合のケースを足した。名前・定数は仮称で人の確認待ち。
合格は `ADB-12`・`AUDB-21` の確定にも組込み先の合格にも数えない（`ACPT-7`）。

## 変更記録（`LIB-12`）

公開の契約テストの追加（`fandhe-auth-db-tests` の `contract::session`）。実装側は準備用の口を足さないと表が動かないため、互換を壊す追加として印（`!`）を付ける。

- 追加した契約ケース `revocation_race_cases`: 同時に出す・延長を止めて失効する・失効の commit の後に 8 並列（どれも `ADB-12`・`AUDB-21`）。
- 追加した試験専用の口: `SessionExpirySeed`・`SessionPausedTouch`・`TouchPause`。既定の実装は置かない（`HOST-23`）。
- 待ちは std の `Waker` で起こし、ビジーループにしない（`LIB-2`）。
