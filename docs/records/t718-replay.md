# TASK-718 招待の登録の再送の照合の契約テスト（#8003）

「TASK-718 送られている項目と後続の段」の続き。事実と ID だけを書く。判定は人が行う（`ACPT-7`）。

## 足したもの

`fandhe-auth-db-tests` の表 `contract::invitation::replay::replay_cases`（4 件）を `suite::invitation` に結線した。`grant_suite` には結線しない。

| ケース | 見ること |
| --- | --- |
| `LIFE-11/replay-returns-recorded-principal` | 4 値の一致で記録済みの本人を返し、照合で行が増えない |
| `THRT-25/replay-partial-match-is-none` | 2 件の登録を混ぜた組・未知の値を含む組・記録なしが、どれも `Ok(None)` |
| `LIFE-11/replay-and-expiry` | 招待の期限を過ぎても一致は本人を返し、期限切れで拒まれた登録は記録が無い |
| `LIFE-11/attempt-is-recorded-once` | 同じ `state` は `AlreadyRegistered` で上書きせず、本人が無ければ `AlreadyConsumed` で行を作らない |

違反する模擬の実装は `crates/db-tests/tests/invitation_replay_fake.rs`。

## 見ないもの

- 照会の失敗を `None` に倒さず `Err` で返すこと（`LIFE-11`。失敗を起こす口が無い）。
- `record_registration_attempt` の同時の呼び出しと、途中の失敗での原子性。
- 応答時間の差（`TASK-473`）と、HTTP の応答の同じ形（組込み先）。

先頭の 2 点（照会の失敗を `Err` で返すことと、`record_registration_attempt` の同時の呼び出し・原子性）の専用の issue は、計画を作った時点で見当たらなかった。起票はしていない。追跡先は親 #5230（`TASK-718`）。

## 人の確認待ち

- 期限を過ぎた再送でも本人を返すという読み（契約の操作は時刻を受け取らず、期限の条件が無い。Claude の読みで、記録の保存期間は未決。`task-247-register-finish.md`）。
- 表とケースの名前（仮称）。
- 本人が無いときの拒否の分類と、単独の記録の種別（どちらも契約で未決。ケースは `AlreadyConsumed` と `ChangeKind::Issuance` を使う）。

## 検証の記録

実装を担当した agent が `b99fbb072` の上の隔離 worktree で実行した（末尾の行は `1f17a0b5` に積み直した後）。合格は〔仮想〕の証拠で、`LIFE-11`・`THRT-25`・`LIB-12` の確定に数えない。

| コマンド | 結果 |
| --- | --- |
| `make lint`・`make build`・`make check`・`make secret-scan` | 終了コード 0 |
| `cargo test --workspace --locked`（`make test` と同じ指定） | 終了コード 0。合格 7100・不合格 0・`#[ignore]` 338 |
| `cargo test --locked -p fandhe-auth-adapter-pg --test invitation_contract_pg -- --ignored`（Docker） | 5 件合格（`replay.rs` の型名の改名の後は `replay` の 1 件を流し直して合格） |
| 偽の実装（`invitation_replay_fake`） | 正しい模擬は 4 件合格。壊した模擬はどれも想定のケースで不合格で、4 件のどれも落ちる模擬がある |
| 負の確認（`MemoryStore` の照合から結び付けの条件を一時的に外す） | `contract_suite_tests::invitation` が `THRT-25/replay-partial-match-is-none` と `LIFE-11/replay-and-expiry` で失敗した（確認の後に戻した） |
| `cargo test -p fandhe-auth-minimal-host --lib` | 初回に `contract_suite_tests::recovery_code`（この変更で触れていない）が 1 回失敗した。単独と全体 3 回の流し直しは合格で、原因は調べていない |
| `cargo semver-checks -p fandhe-auth-db-tests --baseline-rev 1f17a0b5 --release-type minor` | 208 検査が合格（版は上げていない） |
| `make api-diff` | 未検証（`cargo-public-api` が無い） |
| セキュリティの確認 | 実装した agent が OWASP Top 10 の観点で差分を確かめた（値のリテラル・不合格の理由への値と ID の出力・SQL への値の埋め込みは無し）。`security-auditor` の監査と人のレビューはしていない |
| `1f17a0b5` に積み直した後の `make check`・`make lint`、`db-tests` と `minimal-host` の `cargo test` | 終了コード 0（試験は合格 1159・不合格 0・`#[ignore]` 5） |

### レビューの指摘の後（PR #8078）

上の表はレビューの前の記録で、次の変更の前の結果である。

- `LIFE-11/attempt-is-recorded-once` の成功させる記録を、完了済みの登録の招待・結び付け・credential と新しい `state` に替えた。模擬の `IgnoresState` は、このケースでも不合格になる。
- `scripts/secret-expose-list.txt` の変更を取り下げた（base と同じ）。結び付けの値は `replay.rs` で別に作り、`contract/invitation.rs` の `redemption` は元の形に戻した。一覧の変更の承認は取得していない。
- base を取り込み、ケースの ID の印が重ならないように `replay.rs` の 1 つを替えた。

| コマンド | 結果 |
| --- | --- |
| `make lint`・`make check`・`make secret-scan` | 終了コード 0 |
| `cargo test --locked -p fandhe-auth-db-tests -p fandhe-auth-minimal-host` | 終了コード 0。合格 1172・不合格 0・`#[ignore]` 5 |
| `cargo test --locked -p fandhe-auth-adapter-pg --test invitation_contract_pg -- --ignored`（Docker） | 終了コード 0。5 件合格 |
