//! 状態を変える操作と記録を 1 つの値で渡す型（`TASK-724` 2/10。`HOST-11`）。
//!
//! 呼び出し元は本体と契約の実装。`HOST-11` が挙げる操作は、変更と記録を [`Recorded`] で受け、
//! 1 つの原子的な操作の中で同じ単位に書く。記録の型は `AuthEvent` と別で、
//! [`crate::auth_event_sink::AuthEventSink`] に渡せない（契約の外の記録と取り違えない）。
//!
//! 型が保証するのは「記録が渡ること」まで。同じ単位で書くことは契約テストで確かめる。
//! 操作そのもの（`TASK-619`・`TASK-602`・`AUDB-79` の TASK）、記録の欄（`TASK-611`）、
//! 失敗の扱い（`HOST-12`。#5276）、種別の整理（`HOST-13`。#5277〜#5280）はここで扱わない。
//! 名前・置き場・種別の集合は提案で、人の確認待ち。`HOST-11` を満たしたことにはならない（`ACPT-7`）。
//!
//! 記録を `AuthEventSink` に渡せない。
//!
//! ```compile_fail
//! use fandhe_auth_core::auth_event_sink::AuthEventSink;
//! use fandhe_auth_core::db_contract::{ChangeKind, Recorded};
//! async fn send<S: AuthEventSink>(sink: &S) {
//!     let r = Recorded::new((), ChangeKind::Issuance);
//!     let _ = sink.record(r.records().next().unwrap()).await;
//! }
//! ```
//!
//! 陽性対照（`AuthEvent` を受ける関数は通る）。
//!
//! ```
//! use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink};
//! async fn send<S: AuthEventSink>(sink: &S, ev: AuthEvent) {
//!     let _ = sink.record(ev).await;
//! }
//! ```
//!
//! 記録の無い素の変更は、`Recorded` を取る操作に渡せない。
//!
//! ```compile_fail
//! use fandhe_auth_core::db_contract::Recorded;
//! fn apply(_: Recorded<u8>) {}
//! apply(1u8);
//! ```
//!
//! 陽性対照（`Recorded::new` を渡すと通る）。
//!
//! ```
//! use fandhe_auth_core::db_contract::{ChangeKind, Recorded};
//! fn apply(_: Recorded<u8>) {}
//! apply(Recorded::new(1u8, ChangeKind::Issuance));
//! ```
//!
//! crate の外から `ChangeRecord` を直接作れない。
//!
//! ```compile_fail
//! use fandhe_auth_core::db_contract::{ChangeKind, ChangeRecord};
//! let _ = ChangeRecord { kind: ChangeKind::Issuance };
//! ```
//!
//! 陽性対照（`Recorded` から借りると通る）。
//!
//! ```
//! use fandhe_auth_core::db_contract::{ChangeKind, Recorded};
//! let r = Recorded::new((), ChangeKind::Issuance);
//! assert_eq!(r.records().next().map(|c| c.kind()), Some(ChangeKind::Issuance));
//! ```

/// 同じ単位で残す記録の種別（`HOST-11` の前提と 2026-10-31 追記が挙げる操作）。
///
/// `HOST-13` の `AuthEvent` の種別との重なりの整理は #5277〜#5280 で人が確かめる。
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
}

/// 1 件の記録。`Recorded` からだけ得られる。
///
/// 文字列・JSON・秘密値の欄を持たない（`HOST-10`・`SECR-23`）。
/// 時刻・本人の内部 ID などの欄は `TASK-611`・#5277 以降で足す。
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
/// `C` が秘密値を含みうるため `Debug` は実装しない（`SECR-23`）。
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

    /// 変更の参照。
    #[must_use]
    pub fn change(&self) -> &C {
        &self.change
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
        assert_eq!(*r.change(), 7);
        let (c, all) = r.into_parts();
        assert_eq!(c, 7);
        assert_eq!(all.len(), 3);
    }
}
