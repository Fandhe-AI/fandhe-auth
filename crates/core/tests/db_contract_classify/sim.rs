//! 模擬の DB 実装。生の失敗を `StoreError` へ写すのは [`classify`] の 1 か所だけ。

use fandhe_auth_core::db_contract::{Rejection, StoreError};

/// 模擬の DB が返す生の失敗（試験の中だけ。契約側へ出さない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimFault {
    /// 直列化の衝突。
    SerializationConflict,
    /// 確定の要求を送った後に応答が失われた（AUDB-28 の向き）。
    CommitOutcomeLost,
    /// 分類できない失敗。
    Unrecognized,
    /// credential ID の一意制約の違反（23505 相当）。登録の操作の分だけ。
    UniqueViolationOnCredentialId,
    /// 消費済みの state への条件付きの消費が、一致する行を持たない（AUDB-9 の向き）。
    ConsumeMatchedNoRow,
}

/// 生の失敗を 3 分類へ写す。`_` を使わず、列挙子が増えたらコンパイルを止める。
/// 分類できない失敗は成功・拒否と読まず成否不明に倒す。
/// 契約の結果（登録済み・消費済み）は再試行の対象にしない（AUDB-30）。
pub fn classify(fault: &SimFault) -> StoreError {
    match fault {
        SimFault::SerializationConflict => StoreError::Retryable,
        SimFault::UniqueViolationOnCredentialId => {
            StoreError::Rejected(Rejection::AlreadyRegistered)
        }
        SimFault::ConsumeMatchedNoRow => StoreError::Rejected(Rejection::AlreadyConsumed),
        SimFault::CommitOutcomeLost | SimFault::Unrecognized => StoreError::Unknown,
    }
}

pub fn every_fault() -> [SimFault; 5] {
    let probe = |f: SimFault| match f {
        SimFault::SerializationConflict
        | SimFault::CommitOutcomeLost
        | SimFault::Unrecognized
        | SimFault::UniqueViolationOnCredentialId
        | SimFault::ConsumeMatchedNoRow => f,
    };
    [
        probe(SimFault::SerializationConflict),
        probe(SimFault::CommitOutcomeLost),
        probe(SimFault::Unrecognized),
        probe(SimFault::UniqueViolationOnCredentialId),
        probe(SimFault::ConsumeMatchedNoRow),
    ]
}

#[test]
fn each_fault_maps_to_expected_kind() {
    assert_eq!(
        classify(&SimFault::SerializationConflict),
        StoreError::Retryable
    );
    assert_eq!(classify(&SimFault::CommitOutcomeLost), StoreError::Unknown);
    assert_eq!(classify(&SimFault::Unrecognized), StoreError::Unknown);
    let dup = classify(&SimFault::UniqueViolationOnCredentialId);
    assert_eq!(dup, StoreError::Rejected(Rejection::AlreadyRegistered));
    assert_ne!(dup, StoreError::Retryable);
    let used = classify(&SimFault::ConsumeMatchedNoRow);
    assert_eq!(used, StoreError::Rejected(Rejection::AlreadyConsumed));
    assert_ne!(used, StoreError::Retryable);
    assert_ne!(used, StoreError::Unknown);
}

#[test]
fn classified_text_has_no_db_specific_words() {
    for f in every_fault() {
        let e = classify(&f);
        for s in [e.to_string(), format!("{e:?}")] {
            assert!(crate::contract_side::count_c1(&s).is_empty(), "{f:?}");
        }
    }
}
