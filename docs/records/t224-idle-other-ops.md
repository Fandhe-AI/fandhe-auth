# 無操作の期限をほかの操作にも当てる（#8096・TASK-224）

根拠: `SESS-19`・`SESS-38`・`AUDB-2`・`D-2026-12-27-2` の (3)(a) と #8096 の本文（2026-12-29 の追記を含む）。
結果は参照実装（PostgreSQL・メモリ）と偽の実装の範囲で、行の確定にも組込み先の合格にも数えない（`ACPT-7`）。

## 対象の洗い出し（1 つ目の段）

SQL は `crates/adapter-pg/src/`、メモリは `crates/minimal-host/src/memory_store/`、偽の実装は `crates/db-tests/tests/`。

| 操作（契約の trait） | 参照実装の SQL | メモリ | 偽の実装 | 足したケース |
| --- | --- | --- | --- | --- |
| `AuthCodeStore::exchange_auth_code` | `auth_code.rs` の `EXCHANGE`・`CLASSIFY` | `auth_code.rs` | `refresh_idle_fake.rs` | `session_idle_exchange_cases` の 4 件 |
| `CredentialStore::register_additional_credential` | `session.rs` の `LOCK_ACTING` | `own_session.rs` の `require_acting` | `credential_lifecycle_fake.rs` | `SESS-19/addition-acting-idle` |
| `RecoveryCodeStore::reissue_recovery_codes` | `session.rs` の `LOCK_ACTING` | `own_session.rs` の `require_acting` | `recovery_code_reissue_fake.rs` | `SESS-19/reissue-acting-idle` |
| `InvitationStore::issue_invitation` | `invitation.rs` の `ISSUE` | `redemption.rs` | `invitation_issue_fake.rs` | `SESS-19/issue-acting-idle` |
| `InvitationStore::revoke_invitation` | `invitation.rs` の `REVOKE` | `redemption.rs` | `invitation_issuer_fake.rs` | `SESS-19/revoke-acting-idle` |

`ActingSessionCondition` を使うが、この段で直すコードが無いもの:

- 連絡先の変更（`crates/core/src/contact_change.rs` の `ContactChangeEffect`）: 条件を持つだけで、保存の trait と実装がまだ無い（TASK-253）。実装する時の条件は `ActingSessionCondition` の doc に従う。

`ActingSessionCondition` を使わない重要な操作（決定が必要。変えていない）:

- passkey の削除（`delete_passkey_with_session`）: 書き込みは `revoke_credential_with_notice` で、操作中のセッションの条件を引数に持たない（`passkey_delete.rs` の `TODO(#7965)`）。
  手前の確認は認証時刻の読み取りで、無操作の期限の分は 2 つ目の段で扱う。書き込みの条件にはならない。

2 つ目の段（未着手）: 再認証の記録、スコープの割り当て、値の入れ替え、認証時刻の読み取り、本人のセッションの一覧、端末の失効の 2 操作（操作する側）、復旧セッションの長さの上限の契約テスト。

決定の一覧に無い、セッションの有効性を見る書き込み（変えていない）: 復旧の開始と完了（復旧セッション）。認可コードの発行は、契約がセッションの有効性を条件にしない。

## 決めたことでなく、そろえたこと

- 条件は未失効・絶対期限と同じ 1 つの操作の中で見る。和を `i64` で表せない行は満たさない（#1135 と同じ形）。
- 交換の拒否は、契約の doc の「結び付いたセッションが無効なとき」と同じ（`Expired`。どの行も変えず、コードを消費しない）。消費済みの再提示は、時刻とセッションの状態によらず再利用として系列を失効させるまま。
- 成立した書き込みが最後の操作の時刻を進めることは、契約にも決定にも無いので足していない。ケースも見ない。

## 確かめ

- 偽の実装の壊し方（条件なし・ちょうどを通す・長さ 30 分固定・飽和の和・拒否で時刻を進める、交換は期限を消費済みより先に見る形も）は、前からあるケースには合格し、足したケースだけで落ちる。
- 直す前のメモリと PostgreSQL の参照実装は、5 つの操作すべてで足したケースが不合格だった。
- 足したケースの置き場は既存の表なので、表を流す回数は増えない。
