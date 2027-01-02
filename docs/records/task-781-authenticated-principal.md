# TASK-781 認証済みの主体（`PKEY-41`）の記録

6/8 の節は `task-781-rp-config.md` から移した（本文は原文のまま）。1/8〜5/8 は同ファイルにある。

## 6/8: 認証済みの主体を操作の引数で受ける（#5447）

### 位置づけ

`PKEY-41`（Must・検討中）の主体の型と、資格情報の種別による拒否を crate 内に置いた（`authenticated_principal`）。満たした・確定したとは扱わない（`ACPT-7`）。基準は `main` の `8dd10659a`、行は spec の `30fab2951` の版を引く。置き場は行の中で分ける形（`D-2026-12-05-1`）で、`LIB-15` の判定の記録までは今の core で要求が効く。`HAPR-6`・`HAPR-11` と使う型なので、passkey 専用にしていない。

主体が示すのは資格情報の種別の規則を通ったことだけで、セッションが有効なことは示さない。有効性（`SESS-9`）・スコープ（`LIFE-29`）・鮮度（`SESS-38`）と本人は、今までどおり関門が操作ごとに引く。呼び出し側が作った照会の結果は受けない（`AMTH-23`）。

### 受け入れ条件と根拠

| 条件 | 根拠 |
|---|---|
| 認証が要る操作が主体を引数で受ける | 下の表の 3 つの入口の要求の型。今ある入口についてだけ |
| 主体を渡さずに呼べない | 欄は `Option` でない必須。作る口は `from_credential` だけ。`tests/principal_argument_scan.rs`（発見的な走査。`TASK-83` の代わりにならない） |
| `PKEY-41` に沿う | 無い・判別できない資格情報とエージェントは拒否し、外向きは「認証なし」の 1 種類（`THRT-25`） |

| `PKEY-41` の操作 | core の入口 | この段 |
|---|---|---|
| 追加登録 | `start_passkey_add`・`finish_passkey_add` | 主体を受ける |
| 削除 | `delete_passkey_with_session` | 主体を受ける |
| 再認証 | start・finish の入口は無い。検証の後に呼ぶ crate 内の関数が 2 つある（`record_passkey_reauthentication` は照会済みのセッション、`reauthenticate_session` は生のセッションの値を受ける） | 変えていない。どちらも今は試験からだけ呼ぶ。主体を受ける入口は `TASK-194` |
| 一覧・名前変更 | 入口は無い | 変えていない。入口は `TASK-195` |
| 最初の登録（`PKEY-42`） | 無い | 変えていない。`TASK-782` |

### 採らなかった形

| 案 | 理由 |
|---|---|
| 組込み先が作った（セッション ID, 本人）を信じる | 偽の組を作れ、今より緩む |
| 照会済みの本人を主体にして渡す | 照会と操作の間の失効を見落としうる。既存の拒否の試験が入口の外へ移る |
| 重要な操作の入口を全て置き換える | `PKEY-41` の列挙の外。管理の操作は `TASK-454`・`TASK-457` |

### 実行したコマンド（どれも終了コード 0）

- `cargo test -p fandhe-auth-core --lib --locked`: 変更の前は 3485 件、後は 3489 件で失敗 0（無視は前後とも 2 件）
- `cargo test -p fandhe-auth-core --tests --locked`・`--doc --locked`: 失敗 0
- `cargo test -p fandhe-auth-core --test principal_argument_scan --locked`: 5 件、失敗 0（監査の指摘で 1 件足した後）
- `cargo clippy -p fandhe-auth-core --all-targets --locked -- -D warnings`
- `make build`・`make lint`・`make check`
- `make test-ci-1`（8413 件が通り、失敗 0）・`make test-ci-2`（372 件が通り、失敗 0）

### 壊し方と落ちた試験

一時的に 1 か所ずつ変えて流し、毎回戻した（コミットしていない）。

| 変え方 | 落ちた試験 |
|---|---|
| エージェントの拒否の理由を `Missing` にする | `pkey41_missing_and_agent_are_refused` |
| `Missing` の外向きを `Invalid` にする | `pkey41_refusals_look_the_same_outside` |
| 削除の要求の欄を `PresentedSession` に戻す | `pkey41_every_passkey_request_requires_the_principal`・`pkey41_operations_do_not_take_the_raw_session_value`・`broken_copies_are_detected` |
| 削除の要求の欄を `Option` で包む | `pkey41_every_passkey_request_requires_the_principal`・`broken_copies_are_detected` |

エージェントは値を持たないため、「受理する」変異は型を変えないと書けず、流していない。

### 残り

- 再認証・一覧・名前変更・最初の登録の入口は未実装（`TASK-194`・`TASK-195`・`TASK-782`）。
- `PKEY-42` は認証済みの主体が `sid` を持つ前提だが、この段の型は提示されたセッションの値だけで `sid` を持たない（`PKEY-41` の今回の動作には影響しない）。主体に持たせるか関門の照会の結果から取るかは未決で、設計の判定は人（`TASK-782` で決めるのは Claude の案）。
- 型の名前（「認証済み」と、示す範囲が種別だけであることのずれ）・置き場（`LIB-15`）・公開の範囲は人の確認待ち。公開の範囲は `RpConfig` と同じく #5449 の着手の前に伺う（Claude の案）。
- 種別の分類は組込み先が行い、誤った分類は型では防げない。エージェントの値をセッションとして渡しても、関門の照会で行が引けず拒否される想定（この段で試験していない）。
- `invitation_issue`・`reinvite_issue`・`host_authorizer` の `TODO(TASK-781)` は `PKEY-41` の操作でなく、受け先は `TASK-457`。
- 200 件の契約テスト・メモリ実装での確かめ・偽装の変異の検知は #5448、使い方の文書は #5449。
- `security-auditor` の監査はこの段の実装の担当では流していない（担当の自己点検だけ）。
- この記録は 30 KB に近い。7/8（#5448）で追記する前に、主題ごとのファイルに分ける。

## 7/8: 主体の契約テスト（#5448）

### 位置づけ

`PKEY-41`（Must・検討中）の拒否と副作用 0 件を、passkey の追加・削除の 3 つの入口に流す試験を足した。本番のコードと公開 API は変えていない。保存先はプロセスの中の〔モック〕で、`PKEY-41` を満たした・確定したとは扱わない（`ACPT-7`）。基準は `main` の `d635b18a8`、行は spec の `6c34124a3` の版を引く。

試験は `crates/core/src/reauth_gate/stale_session_tests/credential_kind_contract_tests.rs`。型が `pub(crate)` で、保存先の模擬が親の module の非公開の項目なので、ここに置いた。

### 流し方

「主体を渡さない呼び出し」は型で書けないので、1 回の呼び出しは「届いた資格情報 → 受付の分類 → `from_credential` → 入口」の流れとし、試験専用の受付（組込み先の代わり）を通す。**種別で拒否した呼び出しは `from_credential` で止まり、入口には届いていない。**

### 受け入れ条件と根拠

| 条件 | 根拠 |
|---|---|
| 契約テストがある | 受付（`Reception`）と保存先を差し替えて、同じ判定（`Tally::verdict`）に流せる |
| メモリ実装で通る | `pkey41_every_call_without_a_session_is_refused`: 3 入口 × 未認証・エージェント各 100 件（計 600 件）で、成功 0・状態の変化 0・種別の拒否が全件・外向きは「認証なし」と API の経路の 401 が全件 |
| 主体の偽装の変異を検知する | `impersonation_mutants_are_detected`（下の表） |

ほかに、有効なセッションを付けた同じ流れが期待した変化だけで成功する陽性対照、エージェントの値がセッションとして届いても関門の照会で 100 件とも拒否される確かめ（6/8 で「試験していない」とした点）、0 件の入力を合格にしない確かめがある。

| `PKEY-41` の操作 | この段 |
|---|---|
| 追加登録（start・finish）・削除 | 流した |
| 再認証・一覧・名前変更・最初の登録 | 主体を受ける入口が無く、流していない。入口を足す TASK（`TASK-194`・`TASK-195`・`TASK-782`）が対象の一覧（`ENTRANCES`）に加える。`passkey_*.rs` の主体の欄が増えると `pkey41_every_request_with_a_principal_is_listed` が落ちる（ほかの場所に置いた入口は見えない） |

別の本人の state、他人の passkey の削除、期限切れ・復旧セッションの拒否は、既存の試験（`passkey_add/tests.rs`・`passkey_delete/tests.rs`・`stale_session_tests`）が持つ。

### 変異と違反

変異は受付と保存先の誤りで、本体の変異ではない。受付の実物は組込み先にある。どれも 3 入口で確かめる。

| 変異 | 誤り | 違反（出る呼び出し側） | 違反の無い呼び出し側 |
|---|---|---|---|
| `LendsSessionToMissing` | 資格情報の無い呼び出しに有効なセッションを当てる | `Succeeded`（未認証） | エージェント |
| `LendsSessionToAgent` | エージェントの呼び出しに本人の有効なセッションを当てる | `Succeeded`（エージェント） | 未認証 |
| `AgentValueAsSession` と `FakeSessions::ok` | 分類を誤り、保存先がどの値にも本人を返す | `Succeeded`（エージェント） | 未認証 |
| `ActsBeforeRefusing` | 種別を見る前に本人のセッションで state を発行する | `SideEffect`（両方） | 無い（種別を見る前に動くため） |

エージェントの種別は値を持たないため、本体が「エージェントを受理する」変異は型を変えないと書けず、流していない。

### 判定を 1 つずつ外した確かめ

一時的に 1 か所ずつ変えて流し、毎回戻した（コミットしていない）。

| 変え方 | 落ちた試験 |
|---|---|
| 件数の判定（`CaseMismatch`）を外す | `an_empty_case_list_is_not_a_pass` |
| 成功の判定（`Succeeded`）を外す | `impersonation_mutants_are_detected` |
| 副作用の判定（`SideEffect`）を外す | `impersonation_mutants_are_detected` |
| 種別の拒否の判定（`NotRefusedByKind`）を外す | `pkey41_an_agent_value_sent_as_a_session_is_refused_at_the_gate` |
| 外向きの判定（`OutwardNotUniform`）を外す | `a_split_outward_kind_is_not_a_pass`。外向きを分ける誤りは受付と保存先の差し替えでは作れないので、集計を直接作って見る。`uniform_outside` の件数は 600 件の拒否の試験が集計の完全一致で別に確かめる |
| 外向きの集計の期待を 401 から 403 にする | `pkey41_every_call_without_a_session_is_refused`・`impersonation_mutants_are_detected` |

### 実行したコマンド

コミットする版で流し、どれも終了コード 0。

- `cargo test -p fandhe-auth-core --lib --locked`: 3511 件で失敗 0（無視は 2 件）。監査の指摘で試験を足し、`main` の `3a0cea6bc` を取り込んだ版で流し直した（この節の件数は同じ版）。足す前の `d635b18a8` では 3505 件
- `cargo test -p fandhe-auth-core --tests --locked`: 4448 件が通り、失敗 0
- `cargo clippy -p fandhe-auth-core --all-targets --locked -- -D warnings`
- `make build`・`make lint`・`make check`
- `make test-ci-1`（8480 件が通り、失敗 0）・`make test-ci-2`（372 件が通り、失敗 0）

`impl Reception` には `#[cfg(test)]` を付けている。`scripts/check-audit-ids.sh` は別ファイルの試験 module を本番と読み分けないため（親の module の模擬と同じ形）。

### 残り

- 上の表の入口の無い操作。管理の操作の資格情報の種別は `TASK-457`。
- PostgreSQL・別プロセスでの確かめ、型の名前・置き場（`LIB-15`）の判定は未実施（判定は人が行う）。
- 使い方の文書と公開の範囲の伺いは #5449。
- `security-auditor` の監査はこの段の実装の担当では流していない（担当の自己点検だけ）。
