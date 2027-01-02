//! 本人の状態・遷移の表と、停止・再開・削除の保存の契約（`LIFE-49`・`LIFE-50`・`LIFE-55`。名前・置き場は仮称で人の確認待ち。#1870）。
//!
//! 表は状態の組だけの判定で、操作者の権限・再認証・監査を含まない。表にあることは操作の許可ではない。
//! 停止に伴うセッションの失効とログインの拒否は含まない。TODO(#2328)
//! 型と表を置いただけで `LIFE-49`・`LIFE-50` を満たしたことにはならない（`ACPT-7`）。

use std::future::Future;

use super::{
    ActingSessionCondition, LedgerActor, LedgerEntryKind, LedgerRecord, LedgerSeq, LedgerTarget,
    PrincipalId, Recorded, StoreError,
};

/// 本人の状態。
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalState {
    /// 有効。
    Active,
    /// 停止中。
    Suspended,
    /// 削除済み。終端で、ここから出る遷移は無い。
    Deleted,
}

/// 状態の組が遷移の表にあるか。`true` でも、操作者の許可は呼び出し側が別に判定する。
///
/// 台帳の再適用には使わない（停止の渡し直しは正当に起きる）。
#[must_use]
pub const fn is_listed_transition(from: PrincipalState, to: PrincipalState) -> bool {
    use PrincipalState::{Active, Deleted, Suspended};
    // wildcard の腕を置かない。状態を足したら、ここで扱いを決めるまでコンパイルが通らない。
    match (from, to) {
        (Active, Suspended) | (Suspended, Active) | (Active, Deleted) | (Suspended, Deleted) => {
            true
        }
        (Active, Active) | (Suspended, Suspended) | (Deleted, Active | Suspended | Deleted) => {
            false
        }
    }
}

/// 本人の状態と版。
///
/// 版は最後に状態を変えた台帳の番号（`LIFE-55`）。変えていないか、台帳の ID を登録していない DB で
/// 記録なしに再開した場合は `None`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalStateSnapshot {
    state: PrincipalState,
    version: Option<LedgerSeq>,
}

impl PrincipalStateSnapshot {
    /// 保存した値から作る。
    #[must_use]
    pub fn new(state: PrincipalState, version: Option<LedgerSeq>) -> Self {
        Self { state, version }
    }

    /// 状態。
    #[must_use]
    pub fn state(&self) -> PrincipalState {
        self.state
    }

    /// 版。
    #[must_use]
    pub fn version(&self) -> Option<LedgerSeq> {
        self.version
    }
}

/// 停止・再開・削除の入力に共通する欄。
#[derive(Debug)]
struct StateChange {
    principal: PrincipalId,
    expected_version: Option<LedgerSeq>,
    acting: ActingSessionCondition,
    ledger_record: Option<LedgerRecord>,
}

impl StateChange {
    fn new(
        principal: PrincipalId,
        expected_version: Option<LedgerSeq>,
        acting: ActingSessionCondition,
    ) -> Self {
        Self {
            principal,
            expected_version,
            acting,
            ledger_record: None,
        }
    }

    /// 種類・対象・時刻・操作者（操作中のセッションの本人）の全部が合う記録だけを添える。
    fn with_record(mut self, record: LedgerRecord, kind: LedgerEntryKind) -> Option<Self> {
        let matches = record.kind() == kind
            && matches!(record.target(), LedgerTarget::Principal(id) if *id == self.principal)
            && record.at_ms() == self.acting.at_ms()
            && matches!(record.actor(), Some(LedgerActor::Principal(id)) if id == self.acting.principal());
        matches.then(|| {
            self.ledger_record = Some(record);
            self
        })
    }
}

/// 本人の停止 1 件の入力（仮称）。欄は private で、時刻は操作中のセッションの条件が持つ。
///
/// 期待する状態は有効。操作者は本人のセッションからだけ取る。
#[derive(Debug)]
pub struct PrincipalSuspension(StateChange);

impl PrincipalSuspension {
    /// 対象・読んだ版・操作中のセッションの条件から作る。
    #[must_use]
    pub fn new(
        principal: PrincipalId,
        expected_version: Option<LedgerSeq>,
        acting: ActingSessionCondition,
    ) -> Self {
        Self(StateChange::new(principal, expected_version, acting))
    }

    /// 台帳に先に書いた記録を添える。
    ///
    /// 種類が本人の停止でない・対象が違う・時刻が [`Self::at_ms`] と違う・actor が操作中のセッションの本人で
    /// ない記録は `None`。
    #[must_use]
    pub fn with_ledger_entry(self, record: LedgerRecord) -> Option<Self> {
        self.0
            .with_record(record, LedgerEntryKind::PrincipalSuspension)
            .map(Self)
    }

    /// 添えた台帳の記録。
    #[must_use]
    pub fn ledger_entry(&self) -> Option<&LedgerRecord> {
        self.0.ledger_record.as_ref()
    }

    /// 対象の本人。
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.0.principal
    }

    /// 読んだ版。保存された版と同じときだけ変える。
    #[must_use]
    pub fn expected_version(&self) -> Option<LedgerSeq> {
        self.0.expected_version
    }

    /// 操作中のセッションの条件。
    #[must_use]
    pub fn acting(&self) -> &ActingSessionCondition {
        &self.0.acting
    }

    /// 停止の時刻（UTC ミリ秒）。
    #[must_use]
    pub fn at_ms(&self) -> i64 {
        self.0.acting.at_ms()
    }
}

/// 本人の再開 1 件の入力（仮称）。欄は private で、時刻は操作中のセッションの条件が持つ。
///
/// 期待する状態は停止中。操作者は本人のセッションからだけ取る。
///
/// 運用担当の ID を操作者に渡す口は無い（再開できるのは管理者だけ。`LIFE-49`）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::*;
/// fn f(target: PrincipalId, operator: LedgerOperatorId) {
///     let _ = PrincipalResumption::new(target, None, operator);
/// }
/// ```
///
/// 陽性対照（操作中のセッションの条件なら作れる）。
///
/// ```
/// use fandhe_auth_core::db_contract::*;
/// fn f(target: PrincipalId, acting: ActingSessionCondition) {
///     let _ = PrincipalResumption::new(target, None, acting);
/// }
/// ```
#[derive(Debug)]
pub struct PrincipalResumption(StateChange);

impl PrincipalResumption {
    /// 対象・読んだ版・操作中のセッションの条件から作る。
    #[must_use]
    pub fn new(
        principal: PrincipalId,
        expected_version: Option<LedgerSeq>,
        acting: ActingSessionCondition,
    ) -> Self {
        Self(StateChange::new(principal, expected_version, acting))
    }

    /// 台帳に先に書いた記録を添える。
    ///
    /// 種類が本人の再開でない・対象が違う・時刻が [`Self::at_ms`] と違う・actor が操作中のセッションの本人で
    /// ない記録は `None`。
    #[must_use]
    pub fn with_ledger_entry(self, record: LedgerRecord) -> Option<Self> {
        self.0
            .with_record(record, LedgerEntryKind::PrincipalReactivation)
            .map(Self)
    }

    /// 添えた台帳の記録。
    #[must_use]
    pub fn ledger_entry(&self) -> Option<&LedgerRecord> {
        self.0.ledger_record.as_ref()
    }

    /// 対象の本人。
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.0.principal
    }

    /// 読んだ版。保存された版と同じときだけ変える。
    #[must_use]
    pub fn expected_version(&self) -> Option<LedgerSeq> {
        self.0.expected_version
    }

    /// 操作中のセッションの条件。
    #[must_use]
    pub fn acting(&self) -> &ActingSessionCondition {
        &self.0.acting
    }

    /// 再開の時刻（UTC ミリ秒）。
    #[must_use]
    pub fn at_ms(&self) -> i64 {
        self.0.acting.at_ms()
    }
}

/// 本人の削除 1 件の入力（仮称）。欄は private で、時刻は操作中のセッションの条件が持つ。
///
/// 期待する状態は有効か停止中。操作者は本人のセッションからだけ取る。
/// passkey などの削除と墓標は含まない。TODO(#2349)
///
/// 運用担当の ID を操作者に渡す口は無い。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::*;
/// fn f(target: PrincipalId, operator: LedgerOperatorId) {
///     let _ = PrincipalDeletion::new(target, None, operator);
/// }
/// ```
///
/// 陽性対照（操作中のセッションの条件なら作れる）。
///
/// ```
/// use fandhe_auth_core::db_contract::*;
/// fn f(target: PrincipalId, acting: ActingSessionCondition) {
///     let _ = PrincipalDeletion::new(target, None, acting);
/// }
/// ```
#[derive(Debug)]
pub struct PrincipalDeletion(StateChange);

impl PrincipalDeletion {
    /// 対象・読んだ版・操作中のセッションの条件から作る。
    #[must_use]
    pub fn new(
        principal: PrincipalId,
        expected_version: Option<LedgerSeq>,
        acting: ActingSessionCondition,
    ) -> Self {
        Self(StateChange::new(principal, expected_version, acting))
    }

    /// 台帳に先に書いた記録を添える。
    ///
    /// 種類が本人の削除でない・対象が違う・時刻が [`Self::at_ms`] と違う・actor が操作中のセッションの本人で
    /// ない記録は `None`。
    #[must_use]
    pub fn with_ledger_entry(self, record: LedgerRecord) -> Option<Self> {
        self.0
            .with_record(record, LedgerEntryKind::PrincipalDeletion)
            .map(Self)
    }

    /// 添えた台帳の記録。
    #[must_use]
    pub fn ledger_entry(&self) -> Option<&LedgerRecord> {
        self.0.ledger_record.as_ref()
    }

    /// 対象の本人。
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.0.principal
    }

    /// 読んだ版。保存された版と同じときだけ変える。
    #[must_use]
    pub fn expected_version(&self) -> Option<LedgerSeq> {
        self.0.expected_version
    }

    /// 操作中のセッションの条件。
    #[must_use]
    pub fn acting(&self) -> &ActingSessionCondition {
        &self.0.acting
    }

    /// 削除の時刻（UTC ミリ秒）。
    #[must_use]
    pub fn at_ms(&self) -> i64 {
        self.0.acting.at_ms()
    }
}

/// 本人の状態の保存の契約（仮称。`LIFE-49`・`LIFE-55`・`AUDB-68`）。
///
/// 停止・再開・削除の実装の義務。1 つの原子的な操作で次を順に確かめて書き、1 つでも満たさなければ何も変えずに
/// `Err` にする（`AUDB-2`・`HOST-12`）。
///
/// 1. 記録を添えた入力は、記録の台帳の ID を登録した ID と照らす（未登録は
///    [`Rejection::UnregisteredLedger`](super::Rejection::UnregisteredLedger)、違えば
///    [`Rejection::DifferentLedger`](super::Rejection::DifferentLedger)）。記録の無い停止と削除は、台帳の ID の
///    登録によらず [`Rejection::LedgerRecordRequired`](super::Rejection::LedgerRecordRequired) にする
///    （API Key・PAT の失効を台帳の番号で表すので、記録が無いと表せない。`HOST-11`。停止は番号 362 の推奨で
///    進めた扱いで、削除にも当てるのは Claude の案。どちらも人の確認待ち）。記録の無い再開は、ID を登録した DB では同じ拒否にし、未登録の
///    DB では通す（番号 292。#1870。この DB は復元で状態が戻るのを防げない）。
/// 2. 操作中のセッションの条件（[`ActingSessionCondition`]）。あわせて、その本人が停止中でも削除済みでも
///    ないこと。不成立は理由を区別しない拒否。
/// 3. 対象の本人がいて、状態が期待（停止は有効、再開は停止中、削除は有効か停止中）で、版が
///    `expected_version` と同じこと。版があって記録を添えた入力は、記録の番号が版より大きいことも要る
///    （`LIFE-55`）。違えば [`Rejection::StateMismatch`](super::Rejection::StateMismatch)。
/// 4. 状態を変え、版を記録の番号にし、渡された全ての種別を記録し、記録があれば適用済みの番号に含める。
///
/// 停止は同じ単位で、本人が発行した未消費の招待を使えなくし（再開しても戻さない。`D-2026-12-28-4`）、
/// 本人が発行した未消費の再招待も同じく使えなくし（再開しても戻さない。`D-2026-12-31-3` の (3)(l)。
/// [`InvitationStore::redeem_reinvitation`](super::InvitationStore::redeem_reinvitation) の義務）、
/// 本人の API Key・PAT をまとめて失効させる。セッションの失効とログインの拒否は、この操作では起きない。
/// TODO(#2328)
///
/// 削除は終端で、招待と再招待の無効化と API Key・PAT の失効は停止と同じ（台帳の再適用の削除と同じ結果）。
/// セッション・refresh の失効は起きない。TODO(#2328)・TODO(#2349)
///
/// 再招待の無効化は契約の文だけで、契約テストの表は無い。TODO(#8424)
/// 台帳へ追記した後にこの操作が拒否・失敗した削除の記録は台帳に残り、再適用で効く。削除は戻せない。
/// TODO(#2122)・TODO(#8324)・TODO(#8325)
///
/// API Key・PAT の失効は、この操作では番号を残すだけである。鍵の検証がこの番号を見て拒否する契約はまだ無く、
/// 停止か削除の前に発行した鍵は、それが入るまで通りうる。TODO(#5668)
///
/// 同じ状態と版への同時の呼び出しで成功するのは高々 1 件。
pub trait PrincipalStateStore: Send + Sync {
    /// 本人の状態と版を読む。本人がいなければ `None`。
    ///
    /// この読みの結果だけで書き込みを決めない。書き込みは状態と版を比べ直す。
    fn principal_state(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<PrincipalStateSnapshot>, StoreError>> + Send;

    /// 有効な本人を停止する。台帳の記録を添えない入力は拒否する。
    ///
    /// この操作だけではセッションの失効もログインの拒否も起きない。TODO(#2328)
    fn suspend_principal(
        &self,
        suspension: Recorded<PrincipalSuspension>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 停止中の本人を再開する。
    fn resume_principal(
        &self,
        resumption: Recorded<PrincipalResumption>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 有効か停止中の本人を削除済みにする。台帳の記録を添えない入力は拒否する。
    ///
    /// この操作だけではセッションの失効もログインの拒否も起きない。TODO(#2328)
    fn delete_principal(
        &self,
        deletion: Recorded<PrincipalDeletion>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::PrincipalState::{Active, Deleted, Suspended};
    use super::*;
    use crate::db_contract::{
        AuthenticatedSession, LedgerChange, LedgerId, LedgerOperatorId, LedgerWriterId, SessionId,
    };

    // LIFE-49・LIFE-50: 9 組の期待は手で書き、判定の関数から作らない。
    #[test]
    fn life_49_only_four_transitions_are_listed() {
        let table = [
            (Active, Active, false),
            (Active, Suspended, true),
            (Active, Deleted, true),
            (Suspended, Active, true),
            (Suspended, Suspended, false),
            (Suspended, Deleted, true),
            (Deleted, Active, false),
            (Deleted, Suspended, false),
            (Deleted, Deleted, false),
        ];
        // wildcard の無い match なので、状態を足すとここもコンパイルが止まる。
        // 足すときは `* 3` を状態の数に直し、全ての組の行を表に足す。
        let position = |state| match state {
            Active => 0,
            Suspended => 1,
            Deleted => 2,
        };
        for (row, (from, to, listed)) in table.into_iter().enumerate() {
            assert_eq!(position(from) * 3 + position(to), row);
            assert_eq!(is_listed_transition(from, to), listed, "{from:?} -> {to:?}");
        }
        assert_eq!(table.iter().filter(|(_, _, listed)| *listed).count(), 4);
    }

    fn principal(name: &str) -> PrincipalId {
        PrincipalId::new(name.as_bytes().to_vec()).expect("principal id")
    }

    /// 実行ごとに変わるセッションの値。
    fn runtime_session_value() -> String {
        let state = std::hash::RandomState::new();
        format!(
            "{:016x}",
            std::hash::BuildHasher::hash_one(&state, "acting-admin")
        )
    }

    fn acting() -> ActingSessionCondition {
        acting_as(&runtime_session_value())
    }

    fn acting_as(value: &str) -> ActingSessionCondition {
        let session = SessionId::new(value.to_owned()).expect("session id");
        let session = AuthenticatedSession::new(session, principal("admin-0b91"));
        ActingSessionCondition::new(session, 1_000)
    }

    fn record(change: LedgerChange, actor: Option<LedgerActor>, at_ms: i64) -> LedgerRecord {
        let seq = LedgerSeq::new(1).expect("seq");
        let writer = Some(LedgerWriterId::new([2; 16]));
        LedgerRecord::new(LedgerId::new([1; 16]), seq, change, actor, at_ms, writer)
    }

    // AUDB-68: 種類・対象・時刻・操作者のどれか 1 つだけが違う記録は添えられない。
    #[test]
    fn audb_68_only_a_fully_matching_record_is_accepted() {
        let target = principal("target-5c2e");
        let by_admin = || Some(LedgerActor::Principal(principal("admin-0b91")));
        let suspend = || LedgerChange::principal_suspension(target.clone());
        let resume = || LedgerChange::principal_reactivation(target.clone());
        let suspension = || PrincipalSuspension::new(target.clone(), None, acting());
        let resumption = || PrincipalResumption::new(target.clone(), None, acting());
        let delete = || LedgerChange::principal_deletion(target.clone());
        let deletion = || PrincipalDeletion::new(target.clone(), None, acting());

        let good = record(delete(), by_admin(), 1_000);
        assert!(deletion().with_ledger_entry(good).is_some());
        let good = record(suspend(), by_admin(), 1_000);
        assert!(suspension().with_ledger_entry(good).is_some());
        let good = record(resume(), by_admin(), 1_000);
        assert!(resumption().with_ledger_entry(good).is_some());

        let operator = LedgerOperatorId::new(b"operator".to_vec()).expect("operator id");
        let actors = [
            None,
            Some(LedgerActor::Principal(principal("other-admin"))),
            Some(LedgerActor::Operator(operator)),
        ];
        let other = principal("other-target");
        let mut suspensions = vec![
            record(resume(), by_admin(), 1_000),
            record(
                LedgerChange::principal_suspension(other.clone()),
                by_admin(),
                1_000,
            ),
            record(suspend(), by_admin(), 1_001),
        ];
        let mut resumptions = vec![
            record(suspend(), by_admin(), 1_000),
            record(
                LedgerChange::principal_reactivation(other.clone()),
                by_admin(),
                1_000,
            ),
            record(resume(), by_admin(), 1_001),
        ];
        let mut deletions = vec![
            record(suspend(), by_admin(), 1_000),
            record(LedgerChange::principal_deletion(other), by_admin(), 1_000),
            record(delete(), by_admin(), 1_001),
        ];
        for actor in actors {
            suspensions.push(record(suspend(), actor.clone(), 1_000));
            resumptions.push(record(resume(), actor.clone(), 1_000));
            deletions.push(record(delete(), actor, 1_000));
        }
        for (row, wrong) in deletions.into_iter().enumerate() {
            assert!(
                deletion().with_ledger_entry(wrong).is_none(),
                "deletion row {row}"
            );
        }
        for (row, wrong) in suspensions.into_iter().enumerate() {
            assert!(
                suspension().with_ledger_entry(wrong).is_none(),
                "suspension row {row}"
            );
        }
        for (row, wrong) in resumptions.into_iter().enumerate() {
            assert!(
                resumption().with_ledger_entry(wrong).is_none(),
                "resumption row {row}"
            );
        }
    }

    // SECR-13・SECR-30: 記録を添えても添えなくても、セッションの値は `Debug` に出ない。
    #[test]
    fn secr_13_debug_does_not_show_the_session_value() {
        let value = runtime_session_value();
        let target = principal("target-5c2e");
        let by_admin = Some(LedgerActor::Principal(principal("admin-0b91")));
        let suspend = LedgerChange::principal_suspension(target.clone());
        let resume = LedgerChange::principal_reactivation(target.clone());
        let suspension = PrincipalSuspension::new(target.clone(), None, acting_as(&value));
        let resumption = PrincipalResumption::new(target.clone(), None, acting_as(&value));
        let delete = LedgerChange::principal_deletion(target.clone());
        let deletion = PrincipalDeletion::new(target.clone(), None, acting_as(&value));
        let mut outputs = vec![
            format!("{suspension:?}{suspension:#?}"),
            format!("{resumption:?}{resumption:#?}"),
            format!("{deletion:?}{deletion:#?}"),
        ];
        let suspension = suspension
            .with_ledger_entry(record(suspend, by_admin.clone(), 1_000))
            .expect("matching record");
        let resumption = resumption
            .with_ledger_entry(record(resume, by_admin.clone(), 1_000))
            .expect("matching record");
        let deletion = deletion
            .with_ledger_entry(record(delete, by_admin, 1_000))
            .expect("matching record");
        outputs.push(format!("{deletion:?}{deletion:#?}"));
        outputs.push(format!("{suspension:?}{suspension:#?}"));
        outputs.push(format!("{resumption:?}{resumption:#?}"));
        for output in outputs {
            // 失敗の表示に値を出さない。先頭の 8 文字だけが出る形も見る。
            assert!(!output.contains(value.as_str()), "session value");
            assert!(!output.contains(&value[..8]), "part of the session value");
        }
    }

    // LIFE-49: 削除は終端。
    #[test]
    fn life_49_nothing_leaves_deleted() {
        for to in [Active, Suspended, Deleted] {
            assert!(!is_listed_transition(Deleted, to), "Deleted -> {to:?}");
        }
    }
}
