# TASK-789 承認の再利用防止と管理者の操作の判定の使い方・確認結果の記録

## 位置づけ

- 対象: `TASK-789`（#5696）の 1/6〜6/6（#5697〜#5702）。行は `HAPR-19`・`HAPR-20`（関連: `DGRT-9`・`DGRT-10`・`DGRT-34`・`DGRT-36`・`ADLG-3`・`HAPR-3`・`HAPR-9`・`HOST-14`〜`HOST-16`・`HOST-24`・`AUDB-2`・`AUDB-28`）。
- base: `ae67e6b`。spec の pin: `2598f1fdd9d603c5c0ce971c0d1ab62cf7710e74`。
- 全ての行は検討中のまま。この文書は「確定」への変更でも、規則 1 の確認の記録でもない（`ACPT-7`）。型・module の名前は仮称（`D-2026-12-11-5` の (5)(c)・`LIB-15`）。
- `HAPR-19` の期待は変えない。承認の型との関係は承認の型を作る TASK の計画で確かめる（`D-2026-12-19-2`）。ここでは決めない。

## 使い方（本体の中の呼び手向け）

`approval_exchange` と `host_authorizer::admin_operation` は crate 内のみ（可視性を広げない）ため、通る例の doctest は置かない。型と関数の形は各 module の doc を正とする。

### 承認の 1 回の交換

- `exchange_approval_once(store, id, now_ms)`。承認済みの要求の交換は必ずこの関数を通す（呼び出し箇所は 1 つ。`HAPR-19`）。
- `Ok(())` だけを「使えた」と読み、他は全て使えなかった扱い（fail-closed）。時刻は引数で受け、時計を読まない。
- 承認済みを示す値・文章は受けない。クライアント・鍵の照合は呼ぶ前に済ませる義務がある（`TODO(TASK-416)`）。順序を誤ると正規の要求を失わせる。
- 拒否の内訳は内部の分類で、外向きに区別して出さない（`THRT-25`）。

### 管理者の 5 操作の関門

`run_admin_operation(host, op, actor, resource, approval, effect)`。

| 入力・状況 | 結果 |
|---|---|
| 組込み先が `Allow` 以外、または `Err` | 拒否。`apply` を呼ばない |
| 印が別の操作・主体・対象のもの | 拒否。`apply` を呼ばない |
| 人の承認の条件を満たさない | 拒否。`apply` を呼ばない |
| 全てを満たす | `AdminOperationEffect::apply` を 1 回だけ呼び、その戻り値を返す |
| 組込み先の応答なし | 本体も `Pending` のまま。本体はタイマーを持たない |

- 順序は「組込み先の認可 → 印の照合 → 人の承認の条件 → `apply`」で固定。拒否は理由を区別しない 1 種類の `AdminOperationRefused`（`HOST-15`・`THRT-25`）。
- 組込み先の側の義務は `docs/records/task-725-host-authorizer.md` に委ね、ここでは重ねない。

### まだできないこと（待ち先）

- 本番の呼び出し箇所: 発行の結線 `TASK-263`。クライアント・鍵の照合: `TASK-416`。
- 再認証の窓の判定の実体: `TASK-238`。資格情報の種別の判別: `TASK-781`・`TASK-457`。
- 拒否の理由の監査への受け渡し: `TASK-724`。組込み先が流せる提供形: `TASK-718`。並行呼び出し: `TASK-727`。
- 承認の証拠の型・公開・置き場: `D-2026-12-11-5` の (5)(c)。

## 読み違えの注意

- `Ok(())`・`HostAuthorized` の印・`HumanApprovalOutcome::ConditionsMet` は、いずれも承認の証拠ではない。状態を変える側が原子的に確かめ直す（`HOST-16`）。
- `Allow` は人の承認を代えない。AI・自動処理が承認する経路は作らない（`HAPR-1`・`HAPR-3`）。
- 渡された `bool` が事実かは本体で確かめられない。
- `AdminOperationRefused` の `Display`・`Debug` は理由によらず同じ。`409` などの HTTP の形への写しは組込み先。

## 行と試験の対応

試験名は `crates/core` の実名。

| 行 | 本体で確かめたこと | 残り |
|---|---|---|
| `HAPR-19` | `approval_exchange/tests.rs` の `hapr19_dgrt9_second_exchange_after_approval_is_refused`・`hapr19_unapproved_and_unknown_requests_are_refused`・`dgrt36_denied_request_cannot_be_approved_or_exchanged`・`dgrt34_expiry_boundary_is_exclusive`・`adlg3_approval_of_another_request_does_not_allow_exchange`・`audb28_every_store_result_maps_fail_closed_with_one_call`、`approval_exchange/tests/reuse_tests.rs` の `hapr19_dgrt9_parallel_exchanges_of_one_approval_succeed_once`（100 回×8 並列で成功 1 件）ほか、`tests/approval_exchange_single_site.rs` の `hapr19_exchange_is_called_from_exactly_one_site`。store の原子性の契約は `crates/db-tests/src/contract/` の `consume_once`・`device_request`・`expiry_boundary` | 別のクライアント・鍵（`TASK-416`）。`409` の写し（組込み先）。承認の型との関係（`D-2026-12-19-2`）。新しい構成での確認（`PoC-15` または組込み先） |
| `HAPR-20` | `admin_operation.rs` の `mod tests`（`hapr_20_a_host_denied`〜`hapr_20_e_non_human_subject`、`hapr_20_no_admission_unless_allow_and_conditions`）、`admin_operation_contract_tests.rs` の `hapr_20_contract_holds_for_core_with_fake_adapter`・`hapr_20_contract_holds_for_core_with_independent_adapter`・`hapr_20_contract_holds_for_reference_gate`・`hapr_20_mutants_are_caught_on_fake_adapter`・`hapr_20_mutants_are_caught_on_independent_adapter`・`hapr_20_a_to_e_each_100_on_independent_adapter` | (c) の窓の判定の実体（`TASK-238`）。(e) の種別の判別（`TASK-781`・`TASK-457`）。監査（`TASK-724`）。結線（`TASK-263`）。組込み先が流せる形（`TASK-718`） |
| `HOST-14`（関連） | 関門は入ったが本番の呼び出し箇所が無く、「呼ばない経路 0 件」は未検証のまま | `TASK-263` の結線の後 |
| `HAPR-3`（関連） | `tests/approval_screen_scan.rs` の走査 | 実行時の確認は組込み先 |

## 限界

- 試験は〔モック〕〔仮想〕で、行を満たした根拠にも「確定」にもならない（`ACPT-7`・`CG-2`）。
- AI の監査は人のレビュー（`TASK-83`）の代わりにならない。走査は発見的。

## 人が決めること

- 名前・置き場・公開（`D-2026-12-11-5` の (5)(c)）。
- 承認を個別の操作に結び付けるか、再開・削除で確認の方法を必須にしない暫定（〔提案〕）。
- `AdminOperation` の集合。

## 検証の記録

作業ツリーで新しく流した結果。

rustc 1.100.0。

| コマンド | 終了コード | 結果 |
|---|---|---|
| `cargo test -p fandhe-auth-core --locked --lib approval_exchange` | 0 | 14 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --lib host_authorizer` | 0 | 90 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test approval_exchange_single_site` | 0 | 5 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test approval_screen_scan` | 0 | 17 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --test host_authorizer_fail_closed` | 0 | 3 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --doc host_authorizer` | 0 | 14 passed・0 failed |
| `make build` | 0 | 警告 0 |
| `make test`（`cargo test --workspace --locked`） | 0 | 306 件の `test result` の合計で 3905 passed・0 failed |
| `make lint` | 0 | 指摘 0 |
| `make check` | 0 | 指摘 0（`crypto-scan` の advisory の警告は従来どおりで数に入らない） |
| `make secret-scan` | 0 | 0 件 |

ゲートの通過は「このコマンドがこの範囲で通った」証拠で、行の「確定」ではない（`ACPT-7`）。

## 判定

（人が記入する。）

## 2026-12-25 の追記（#7174。上の文は記録した時点のもので、書き換えない）

上で `TASK-724` とした拒否の理由の監査への受け渡しは、`host_authorizer/audit.rs` と `audit_tests.rs` に入った。2 つ以上の条件が欠けたときは最初に当たった 1 つを残す（`D-2026-12-22-7` の (3)(n)）。詳細は `task-724-auth-event-sink.md` と `task-725-host-authorizer.md` の 2026-12-25 の追記。

## 2026-12-31 の追記（`TASK-263` 3/10・#1862。上の文は記録した時点のもので、書き換えない）

関門の順序の印の照合と人の承認の条件の判定の間に、再招待の自己対象の拒否を 1 段足した（Claude の案）。詳細は `task-263-reinvite-issue.md`。
