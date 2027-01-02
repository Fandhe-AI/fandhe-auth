//! 状態を変える操作と記録を 1 つの値で渡す型（`TASK-724` 2/10。`HOST-11`）。
//!
//! - 呼び出し元: 本体と契約の実装。`HOST-11` が挙げる操作は変更と記録を [`Recorded`] で受ける。
//! - 記録の型は `AuthEvent` と別で、`AuthEventSink` に渡せない（契約の外の記録と取り違えない）。
//! - 型が保証するのは「記録が渡ること」まで。同じ単位で書くことの〔モック〕の参照モデルでの確認は `auth_event_sink::contract_tests`。実ストレージへの結線は未定。
//! - 範囲外: 操作そのもの、記録の欄（`TASK-611`）、種別の整理（`HOST-13`）。失敗の扱いは、記録を書けないとき操作ごと失敗させる義務を実装側が負う（`HOST-12`）。
//! - 名前・置き場・種別の集合は提案で人の確認待ち。`HOST-11` を満たしたことにはならない（`ACPT-7`）。

/// 同じ単位で残す記録の種別（`HOST-11` の前提と 2026-10-31 追記が挙げる操作）。
///
/// `AuthEvent` の種別との重なりは人が確かめる。`Link`・`Unlink` は契約の中で記録し、`AuthEvent` には成功の種別を置かず拒否の種別（`ExternalIdentityLinkRejected`・`ExternalIdentityUnlinkRejected`）だけを置く（人の確認待ち）。方式の追加の発行・失効・登録などの成功も契約の中で記録し、`AuthEvent` には拒否と送出要求の種別だけを置く（人の確認待ち）。`PrincipalCreation` は `HOST-11` により契約の中で記録し、`AuthEvent` に入れていない（`LIFE-15` との食い違いは人の確認待ち）。
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// 発行。
    Issuance,
    /// 失効。
    Revocation,
    /// 連結。
    Link,
    /// 解除。
    Unlink,
    /// 本人の作成。
    PrincipalCreation,
    /// 最初の passkey の登録の許可の発行。
    FirstPasskeyGrantIssuance,
    /// 同じ許可の消費。
    FirstPasskeyGrantConsumption,
    /// 引き継ぐ再認証の完了（監査の種類 `reauth_ok` に当たる。`SESS-12`）。失効でも発行でもない。
    /// 名前は仮称で人の確認待ち。
    Reauthentication,
    /// 管理者の招待の発行。一般の招待は [`ChangeKind::Issuance`]。名前は仮称で人の確認待ち。
    AdministratorInvitationIssuance,
    /// 本人の停止（`LIFE-49`）。停止に伴う失効は別に [`ChangeKind::Revocation`] で記録する。名前は仮称で人の確認待ち（#1870）。
    Suspension,
    /// 停止中の本人の再開（`LIFE-49`）。名前は仮称で人の確認待ち（#1870）。
    Resumption,
    /// 管理者の再招待の発行。招待の [`ChangeKind::Issuance`] と分ける。名前は仮称で人の確認待ち。
    AdministratorReinvitationIssuance,
    /// 本人の削除（`LIFE-49`）。削除に伴う失効は別に [`ChangeKind::Revocation`] で記録する。名前は仮称で人の確認待ち。
    Deletion,
}

/// 1 件の記録。`Recorded` からだけ得られる。
///
/// 文字列・JSON・秘密値の欄を持たない（`HOST-10`・`SECR-23`）。
/// 時刻・本人の内部 ID などの欄は `TASK-611`・#5277 以降で足す。
///
/// crate の外から直接作れない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{ChangeKind, ChangeRecord};
/// let _ = ChangeRecord { kind: ChangeKind::Issuance };
/// ```
///
/// 陽性対照（`Recorded` から得ると通る）。
///
/// ```
/// use fandhe_auth_core::db_contract::{ChangeKind, Recorded};
/// let (_, recs) = Recorded::new((), ChangeKind::Issuance).into_parts();
/// assert_eq!(recs[0].kind(), ChangeKind::Issuance);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct ChangeRecord {
    kind: ChangeKind,
}

impl ChangeRecord {
    /// 記録の種別。
    #[must_use]
    pub fn kind(&self) -> ChangeKind {
        self.kind
    }
}

/// 変更 `C` と、同じ単位で残す 1 件以上の記録の組。
///
/// 記録の無い値を作れず、変更だけを取り出す口も置かない。
/// 実装側の義務: 記録を書けないときは操作ごと `Err` にし、状態を残さない（`HOST-12`）。
/// `C` が秘密値を含みうるため `Debug` は実装しない（`SECR-23`）。
///
/// 記録の無い素の変更は渡せない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::Recorded;
/// fn apply(_: Recorded<u8>) {}
/// apply(1u8);
/// ```
///
/// 陽性対照。
///
/// ```
/// use fandhe_auth_core::db_contract::{ChangeKind, Recorded};
/// fn apply(_: Recorded<u8>) {}
/// apply(Recorded::new(1u8, ChangeKind::Issuance));
/// ```
///
/// 所有した記録は `AuthEventSink` に渡せない。
///
/// ```compile_fail
/// use fandhe_auth_core::auth_event_sink::AuthEventSink;
/// use fandhe_auth_core::db_contract::{ChangeKind, Recorded};
/// async fn send<S: AuthEventSink>(sink: &S) {
///     let (_, mut recs) = Recorded::new((), ChangeKind::Issuance).into_parts();
///     let _ = sink.record(recs.remove(0)).await;
/// }
/// ```
///
/// 陽性対照（`AuthEvent` を受ける形は通る）。
///
/// ```
/// use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink};
/// async fn send<S: AuthEventSink>(sink: &S, ev: AuthEvent) {
///     let _ = sink.record(ev).await;
/// }
/// ```
#[must_use]
pub struct Recorded<C> {
    change: C,
    first: ChangeRecord,
    rest: Vec<ChangeRecord>,
}

impl<C> Recorded<C> {
    /// 変更と、その記録 1 件から作る。
    pub fn new(change: C, kind: ChangeKind) -> Self {
        Self {
            change,
            first: ChangeRecord { kind },
            rest: Vec::new(),
        }
    }

    /// 同じ単位に記録を 1 件足す（複数の状態を 1 つのトランザクションで変える操作。`AUDB-79`）。
    pub fn with_kind(mut self, kind: ChangeKind) -> Self {
        self.rest.push(ChangeRecord { kind });
        self
    }

    /// 記録を足した順に返す（常に 1 件以上）。
    pub fn records(&self) -> impl Iterator<Item = &ChangeRecord> {
        std::iter::once(&self.first).chain(self.rest.iter())
    }

    /// 変更と全ての記録に分ける。
    #[must_use]
    pub fn into_parts(self) -> (C, Vec<ChangeRecord>) {
        let mut all = Vec::with_capacity(1 + self.rest.len());
        all.push(self.first);
        all.extend(self.rest);
        (self.change, all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_record_fields_are_copy_only() {
        // 欄を足すとここが壊れ、秘匿の見直しを促す。
        let r = ChangeRecord {
            kind: ChangeKind::Link,
        };
        let ChangeRecord { kind } = r;
        fn assert_copy<T: Copy>(_: T) {}
        assert_copy(kind);
    }

    #[test]
    fn new_has_one_record_and_with_kind_keeps_order() {
        let r = Recorded::new(7u8, ChangeKind::Issuance);
        assert_eq!(r.records().count(), 1);
        let r = r
            .with_kind(ChangeKind::Revocation)
            .with_kind(ChangeKind::Link);
        let kinds: Vec<_> = r.records().map(ChangeRecord::kind).collect();
        assert_eq!(
            kinds,
            [
                ChangeKind::Issuance,
                ChangeKind::Revocation,
                ChangeKind::Link
            ]
        );
        let (c, all) = r.into_parts();
        assert_eq!(c, 7);
        assert_eq!(all.len(), 3);
    }
}
