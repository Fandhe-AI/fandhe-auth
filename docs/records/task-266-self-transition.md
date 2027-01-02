# TASK-266 (4/8) 自己停止・自己削除と外部経路の禁止の記録（#1874）

## 位置づけ

- 対象の行: `LIFE-49`・`LIFE-50`（どちらも検討中）。関連: `LIFE-39`・`HOST-14`・`HOST-15`・`HAPR-3`。
- この文書と試験は行を「確定」にする記録でも、満たしたという判定でもない（`ACPT-7`）。型・操作・語の名前は仮称で人の確認待ち。

## 設計

- 管理者の停止・削除: `AdminAction::forbids_self_target` が `Reinvite`・`Suspend`・`Delete` で真。認可が許可しても、人の承認の判定より前に拒否する。
- 本人の削除: 再認証の関門 → 組込み先の認可（`DeleteOwnPrincipal`）→ 台帳先行の書き込み。台帳は戻せないので、拒否は追記の前に決める。
- 再認証を認可より先にしたのは、走査が `require_fresh` の結果の使用を確かめられる形を保つため。再認証の古い管理者は、再認証の後に拒否される。

## 採らなかった案

| 案 | 採らない理由 |
|---|---|
| `Delete` を自分自身について問い、`Allow` なら管理者とみなす | 認可は自己対象を拒否する側で書かれうるので、管理者が `Deny` になり通る |
| 保存した役割（`PrincipalRole`）を読む | 役割を判定に使わない今の形と合わず、保存先の必須の操作が増える |
| 呼び出し側から `bool` で受ける | 呼び出し側の誤りで通る |

## 限界

- 組込み先が新しい操作に答えるまで、本人の削除は全て拒否される。
- 管理者にも `DeleteOwnPrincipal` を許可する組込み先では、管理者の自己削除が通る。本体も契約テストも方針の正しさは見ない。
- 公開の口では、`actor` と `resource` の表し方が違うと同じ本人と分からない。
- 走査は別名の取り込み・マクロ・組込み先の repo の呼び出しを見ない。人のレビュー（`TASK-83`）の代わりにならない。

## 経路 0 件の根拠（試験）

| 内容 | 試験 |
|---|---|
| 状態を変える呼び出しと入力の構築は、`core/src/ledger_append.rs` と `db-tests/src/contract/principal_state.rs` に各 1 件だけ | `ledger_write_paths_scan.rs` の `life_49_state_changes_have_no_other_path_in_any_crate` |
| 入口の要求は、操作者・役割・組織・自動処理の欄を持たない | 同 `life_49_the_requests_take_no_actor_organization_or_automation` |
| 運用担当の ID では再開・削除の入力を作れない | `db_contract/principal_state.rs` の `compile_fail` |
| 自動の actor では本人の状態の台帳の記録を作れない | `db_contract/tombstone_ledger.rs` の `every_state_changing_kind_requires_a_human_actor` |
| 操作中のセッションの本人と actor が違う記録は添えられない | `db_contract/principal_state.rs` の `audb_68_only_a_fully_matching_record_is_accepted` |
| 復旧のスコープのセッションは通さない | `principal_state_change/tests.rs` の `host_12_a_session_lost_after_the_gate_writes_nothing` |

自己拒否の試験は `principal_state_change/tests.rs`・`admin_operation.rs`・`host_authorizer_fail_closed.rs`（いずれも〔モック〕）。

## 残り

監査の理由欄と成功・再認証の拒否の監査（#1875）、許可されない遷移の拒否の監査（#1876）、管理者が 2 名を下回る操作（#1883）、停止・削除の後の失効とログインの拒否（#2328・#2349）、削除の入口の PostgreSQL での通し（#8417）。`LIFE-39` としての確認は #1882。

## 確認結果


`origin/main` の `c22c72a57` を取り込んだ `e77708e20` の上で 2027-01-02 に実行した（以後の変更はこの節だけ）。

| コマンド | 終了コード | 件数・範囲 |
|---|---|---|
| `cargo build --workspace --locked` | 0 | |
| `cargo test -p fandhe-auth-core --locked --no-fail-fast` | 0 | 4885 件成功・失敗 0・対象外 2。走査 `ledger_write_paths_scan`・`important_operation_gate_scan`・`host_authorizer_fail_closed` を含む |
| `cargo test --workspace --exclude fandhe-auth-core --exclude fandhe-auth-db-tests --locked --no-fail-fast` | 0 | 2605 件成功・失敗 0・対象外 500（PostgreSQL 等の要る試験を含み、流していない） |
| `cargo test -p fandhe-auth-db-tests`（分けて実行） | 下記 | `--no-fail-fast` の全体は 595 秒で打ち切り（124。そこまで失敗 0）。打ち切りの時点で残った `session_renewal_tokens_fake` 以降の 13 の試験対象を `--test` で流して 0（94 件）。`--doc` は 0（14 件） |
| `make lint` | 0 | |
| `make check` の各段（`scripts/check.sh` の順のコマンドを 1 つずつ） | 全て 0 | `make check` 1 回は時間の上限で打ち切られ、通しでは未確認 |
| `make secret-scan` | 0 | 検出 0 件 |
| `cargo semver-checks -p <crate> --baseline-rev c22c72a57 --release-type minor`（core・db-tests） | 0・0 | 版の更新は要らないという判定。版は変えていない |

未検証: `make api-diff`（`cargo-public-api` が無く 2。署名の変化は見ていない）・`make test` の 1 回の通し・PostgreSQL の要る試験・CI。
`make test-ci-1` は 2 回とも 595 秒で打ち切り、上の分けた実行に替えた。

追記: その後 `origin/main` の `83f05e50f` を取り込んだ `729f25110` で、`cargo test -p fandhe-auth-core --locked --no-fail-fast` は 0（4900 件成功・失敗 0・対象外 2）、`make lint` は 0。上の表のほかのコマンドは流し直していない。
