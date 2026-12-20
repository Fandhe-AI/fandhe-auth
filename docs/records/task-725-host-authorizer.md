# TASK-725 組込み先の認可のポートの使い方・確認結果の記録

## 位置づけ

- 対象: `TASK-725`（#5284）の 1/6〜6/6（#5285〜#5290）。行は `HOST-14`・`HOST-15`・`HOST-16`（関連: `HAPR-1`・`HAPR-9`・`HAPR-10`・`HOST-24`・`HOST-25`・`LIB-3`・`DPOL-1`）。
- base: `1e3e458`。spec の pin: `9d9f12c54e97c822b7a148be48b96ebbd5cec084`。
- 全ての行は検討中のまま。この文書は「確定」への変更でも、規則 1 の確認の記録でもない（`ACPT-7`）。型・module の名前は仮称。
- 使い方の短い版と通る例は `crates/core/src/host_authorizer.rs` の module doc（doctest）にある。

## 使い方（組込み先向け）

### 今できること

- `HostAuthorizer` を実装する。義務は次の 3 つ（`HOST-14`・`HOST-15`・`HOST-25`）。
  - 判定できないときは `Ok(Decision::Allow)` を返さず `Err` を返す。
  - 期限は組込み先が持ち、超えたら `AuthorizeError::Timeout` を返す。
  - `Send + Sync` を満たす。
- `ActorId`・`ResourceId` は空文字だけを拒否し、正規化しない。渡すのは内部 ID に限り、メールアドレスなどを渡さない（`LIB-3`・`HOST-13`）。
- 本体は管理操作で `authorize_admin_action` を通す。

| 組込み先の返り値 | 本体の扱い |
|---|---|
| `Ok(Decision::Allow)` | `HostAuthorized` の印を返す。次の判定へ進める |
| `Ok(Decision::Deny)` | `AdminActionDenied` |
| `Err`（3 種別のどれも） | `AdminActionDenied` |
| 応答なし | 本体も `Pending` のまま。本体はタイマーを持たない（期限は組込み先。`D-2026-11-21-8`） |

`AdminActionDenied` は理由によらず同じ形で、外向きに理由を区別させない（`HOST-15`）。

### まだできないこと（待ち先）

- 契約テスト（`contract_tests`）と代替アダプター（`fake`）は `cfg(test)` で、crate の外から流せない。提供形は `TASK-718`。
- 人の承認の判定 `judge_human_approval` は `pub(crate)`。公開と置き場は人の確認待ち（`D-2026-12-11-5` の (5)(c)）。
- 人の承認を要する操作の契約は `TASK-789`。`HostDeps` と `dyn` の取り方は `TASK-714`。
- 並行呼び出しの試験は `TASK-727`。拒否の理由の監査への受け渡しは `TASK-724`。
- 確認の方法の型と再招待の注記の型・検証は `TASK-456` の 1/8・2/8 で `pub(crate)` の仮称として入った。保存の口は 3/8、管理者の本文の入口は 4/8 で入った（下の 2 節）。運用コマンドの入口は 5/8 で入った。公開は人の確認待ち。窓の判定は `TASK-238`。

## 読み違えの注意

- `Decision` に `Default`・`From<bool>` は無い。許可に倒れる既定を作らない。
- `HostAuthorized` は人の承認の証拠ではない。`HumanApprovalOutcome::ConditionsMet` も承認の証拠ではなく、状態を変える側が原子的に確かめ直す（`HOST-16`・`HAPR-1`）。
- `Allow` は人の承認を代えない。
- `AdminActionDenied` の `Display`・`Debug` は理由によらず同じで、理由で比較できない。
- `authorize` を直接呼ぶ誤用は型で止められない。管理操作が印を引数に取る形で塞ぐ。管理操作がまだ無いため、`HOST-14` の「呼ばない経路 0 件」は未検証。

## 行と試験の対応

試験名は `crates/core/src/host_authorizer.rs` と `host_authorizer/` の下の実名。

| 行 | 本体で確かめたこと | 残り |
|---|---|---|
| `HOST-14` | `host_authorizer.rs` の単体試験と `compile_fail` の doctest、`decide.rs` の `mark_carries_granted_actor_action_resource`、`fake.rs` の `host_14_fixed_outcomes`・`host_14_script_exhausted_fails_closed` | 管理操作の呼び出し箇所（`TASK-789`）。行の〔未決〕の印と `Q-2026-10-30-2` |
| `HOST-15` | `decide.rs` の `host_15_only_ok_allow_yields_mark`・`host_15_every_error_variant_is_covered`・`host_15_outward_form_is_identical_for_every_reason`、`contract_tests.rs` の `host_15_contract_holds_for_core_gate`・`host_15_contract_holds_for_reference_gate`・`host_15_gate_mutants_are_caught`・`host_15_all_error_kinds_are_listed`・`host_15_dropped_while_pending_never_admits` | 理由コードの監査（`TASK-724`）。外向きの応答の実行は組込み先 |
| `HOST-16`・`HAPR-9` | `human_approval.rs` の `host_16_allow_alone_never_passes`・`host_16_exhaustive_table`・`host_16_non_human_subject_never_passes`・`hapr_9_unconfirmed_or_stale_auth_never_passes`・`hapr_9_identifiers_and_method_kind_do_not_change_outcome`、`contract_tests.rs` の `host_16_contract_holds_for_core_judge`・`host_16_allow_substitutes_human_mutants_are_caught` | 人の承認を要する操作の契約（`TASK-789`）。種別の判別（`TASK-781`・`TASK-457`） |
| `HOST-24`（関連） | `contract_tests.rs` の `host_24_impl_fails_closed_under_injected_failures`・`host_24_impl_fail_open_adapters_are_caught`・`host_24_timeout_returns_timeout_kind`・`host_24_timeout_mutants_are_caught` | 組込み先が流せる形（`TASK-718`） |
| `HOST-25` | `fake.rs` の `host_25_send_sync` | なし |

## 再招待の注記の保存の口（TASK-456 3/8。#551）

注記（`reinvite_attestation`）は判定の関数に渡さず、`audit_writer` の `reinvite_issued` から `AuditStore` の契約の確認の 3 項目（`AuditConfirmation`）として保存する（`HAPR-9`・`HAPR-10`・`AAUD-19`）。
判定の側（`human_approval`）に注記の型が 0 件であることは `approval_screen_scan.rs` が数える。運用コマンドの入口は 5/8（#553）、各 100 件の試験は #554・#555・#556。

## 管理者の再招待の入口（TASK-456 4/8。#552）

`reinvite_entry` の `accept_admin_body` は、組込み先がデコードした本文の確認（`Option<bool>`）・方法（列挙）・注記の ID を受け、通ったときだけ `ReinviteConfirmation` を返す（`HAPR-8`・`HAPR-10`・`LIFE-40`）。
確認が無い・偽、方法が無い、ID が無い・構造に合わないは、値を持たない 1 種類の拒否で、`400` に写すのは組込み先。判定へは `bool` と方法だけを渡し、注記は監査の保存にだけ渡す。通っても承認ではない。
入口の一覧（`accept_admin_body` と `accept_ops_attest` の 2 件）と型の置き場は `approval_screen_scan.rs` が数える。方法の語から列挙への変換は組込み先で、公開は人の確認待ち（`D-2026-12-11-5` の (5)(c)）。
〔モック〕の試験で `HAPR-8`〜`HAPR-10` を満たした根拠にはならない（`ACPT-7`）。

## 運用コマンドの attest の入口（TASK-456 5/8。#553）

`reinvite_entry` の `accept_ops_attest` は、組込み先がデコードした運用コマンドの確認（`Option<bool>`）・方法（列挙）・注記の ID を `OpsAttestInput` で受け、管理者の入口と同じ検査（非公開の `confirm`）を通ったときだけ同じ `ReinviteConfirmation` を返す（`HAPR-8`〜`HAPR-10`）。
「同じ型」は、欄の型・成功の型・拒否の型・検査が同一という読み（計画者の読み）。入れ物だけ別にし、2 つの入口の取り違えをコンパイルで気づかせる。
フラグが無いときは `None` で渡し、真で補わない。確認を自動で真にする入口は無い。運用者・対象・セッションの引数は取らない。通っても承認ではなく、判定は `human_session`・`recently_authenticated` を別に要る（`HOST-16`）。
引数の解析・語から列挙への変換は組込み先。呼べる資格情報の制限は `TASK-457`、発行条件と運用者の監査は `TASK-265`。公開・置き場は人の確認待ち（`D-2026-12-11-5` の (5)(c)）。
〔モック〕の試験で `HAPR-8`〜`HAPR-10` を満たした根拠にも「確定」にもならない（`ACPT-7`）。

## 構造に合わない注記の拒否の試験（TASK-456 6/8。#554）

- `HAPR-10`・`HAPR-9`・`D-2026-12-12-13`。`reinvite_entry.rs` の `mod tests` に置く（入口の型の置き場の走査を変えないため）。
- 6 分類（列挙に無い方法・許される文字の外・64 文字超・制御文字・注記なし・ID が空）を、2 つの入口それぞれに 100 件ずつ流す。1 件の欠陥は 1 つだけ。
- 入口 → 判定 → 監査の組み立て → 追記の順に通し、拒否 100・通過 0・条件を満たした判定 0・事象 0・保存 0 を数える。欠陥だけを直した双子は全件が保存まで届く（空振りでないことの対照）。
- 分類 1 は欠陥の値が 1 つなので ID の連番、分類 5・6 は方法の巡回で 100 件の差を付け、各件を 2 つの入口に流す。
- core が確かめるのは 1 種類の拒否まで。語のままの方法の 100 件と `400` への写しは組込み先の担当。発行の実数は `TASK-263` の結線の後。
- 〔モック〕で、`HAPR-10` を満たした根拠にも「確定」への変更にもならない（`ACPT-7`）。

## 注記だけを変えた要求での可否不変の試験（TASK-456 7/8。#555）

- `HAPR-9`・`HAPR-10`・`D-2026-12-12-13`。`reinvite_entry.rs` の `mod tests` に置く（入口の型の置き場の走査を変えないため）。
- 比べる注記は、64 文字ちょうど 2 値・固定のサンプル・1 文字の 4 値。2 つの入口・3 つの方法・4 つの文脈（本人のセッションと再認証の組）で、全ての順序対を流す。
- 同じ管理者・同じ対象・同じ bool・同じ方法で、入口の可否・判定の入力・判定・監査の行の 4 段が等しい。監査の行は、種類・actor・対象・時刻・確認の真偽が等しく、注記は送った値のまま届く（`AAUD-19`）。
- 判定は条件を満たす側と拒否の側の両方が現れる（等しさが自明でないこと）。確認が偽・無しの対は、どの注記でも同じ拒否で、判定・監査に進まない。
- 空・欠けの注記は、方法・bool・入口によらず一律に拒む。空と構造に合う値の対は可否が違う（空は拒む側）。`400` への写しは組込み先の担当。
- 対照は 2 つ。bool だけを変えると可否が変わる。注記に依存する 3 つの変異体（判定の入力の作り方を差し替えた閉包）は、どれも不一致を検出する。
- 方法の種類の不変は `human_approval.rs` の `hapr_9_identifiers_and_method_kind_do_not_change_outcome` が持つ。発行の実数は `TASK-263` の結線の後。
- 〔モック〕で、`HAPR-9` を満たした根拠にも「確定」への変更にもならない（`ACPT-7`）。

## 限界

- 試験は〔モック〕〔仮想〕で、行を満たした根拠にも「確定」にもならない（`ACPT-7`・`CG-2`）。
- AI の監査は人のレビュー（`TASK-83`）の代わりにならない。

## 人が決めること

- 名前・置き場・`AdminAction` と `AuthorizeError` の集合（〔提案〕）。
- `HOST-14` の〔未決〕の印と `Q-2026-10-30-2`。
- `human_approval` の公開と置き場（`D-2026-12-11-5` の (5)(c)）。
- 方法を求める操作の範囲（提案）。

## 検証の記録

作業ツリーで新しく流した結果。rustc 1.100.0・cargo 1.100.0。

| コマンド | 終了コード | 結果 |
|---|---|---|
| `cargo test -p fandhe-auth-core --locked --lib host_authorizer` | 0 | 35 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --doc host_authorizer` | 0 | 実行する例 5 passed・`compile_fail` 9 passed・0 failed（追加した例を含む） |
| `make test`（`cargo test --workspace --locked`） | 0 | 129 件の `test result` の合計で 1599 passed・0 failed |
| `make lint` | 0 | 指摘 0 |
| `make check` | 0 | 指摘 0 |
| `cargo test -p fandhe-auth-core --locked --lib reinvite_entry`・`--test approval_screen_scan`（4/8） | 0 | 7 passed・17 passed・0 failed |
| `make lint`・`make check`・`make build`（4/8） | 0 | 指摘 0 |
| `make test`（4/8） | 失敗 0 | 3699 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --lib reinvite_entry`・`--test approval_screen_scan`（5/8） | 0 | 12 passed・17 passed・0 failed |
| `make lint`・`make build`・`make check`（5/8） | 0 | 指摘 0 |
| `make test`（5/8） | 0 | 3751 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --lib reinvite_entry`・`--test approval_screen_scan`（7/8） | 0 | 26 passed・17 passed・0 failed |
| `make lint`・`make check`（7/8） | 0 | 指摘 0 |
| `make test`（7/8） | 0 | 4120 passed・0 failed |
| `make secret-scan` | 0 | 0 件 |

## 2026-12-20 の追記（TASK-789 6/6。#5702。上の文は記録した時点のもので、書き換えない）

管理者の 5 操作の関門 `run_admin_operation` は `TASK-789` の 3/6 で入った。ただし本番の呼び出し箇所はまだ無く、`HOST-14` の「呼ばない経路 0 件」は未検証のまま（結線は `TASK-263`）。使い方と行・試験の対応は `docs/records/` の TASK-789 の記録（ファイル名の頭は `task-789-appr` で、`docs/records/` で 1 件だけに当たる）。

## 判定

（人が記入する。）
