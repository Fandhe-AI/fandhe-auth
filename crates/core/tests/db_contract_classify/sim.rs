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
    /// 消費の操作での一意違反（消費済み）の写しは #711。
    UniqueViolationOnCredentialId,
}

// TODO(TASK-586): 消費済みの再消費を拒否へ写す形と、再試行しない試験は #711 で足す

/// 生の失敗を 3 分類へ写す。`_` を使わず、列挙子が増えたらコンパイルを止める。
/// 分類できない失敗は成功・拒否と読まず成否不明に倒す。
/// 一意制約の違反は契約の結果（AUDB-30）で、再試行の対象にしない。
pub fn classify(fault: &SimFault) -> StoreError {
    match fault {
        SimFault::SerializationConflict => StoreError::Retryable,
        SimFault::UniqueViolationOnCredentialId => {
            StoreError::Rejected(Rejection::AlreadyRegistered)
        }
        SimFault::CommitOutcomeLost | SimFault::Unrecognized => StoreError::Unknown,
    }
}

pub fn every_fault() -> [SimFault; 4] {
    let probe = |f: SimFault| match f {
        SimFault::SerializationConflict
        | SimFault::CommitOutcomeLost
        | SimFault::Unrecognized
        | SimFault::UniqueViolationOnCredentialId => f,
    };
    [
        probe(SimFault::SerializationConflict),
        probe(SimFault::CommitOutcomeLost),
        probe(SimFault::Unrecognized),
        probe(SimFault::UniqueViolationOnCredentialId),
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
