//! 模擬の DB 実装。生の失敗を `StoreError` へ写すのは [`classify`] の 1 か所だけ。

use fandhe_auth_core::db_contract::StoreError;

/// 模擬の DB が返す生の失敗（試験の中だけ。契約側へ出さない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimFault {
    /// 直列化の衝突。
    SerializationConflict,
    /// 確定の要求を送った後に応答が失われた（AUDB-28 の向き）。
    CommitOutcomeLost,
    /// 分類できない失敗。
    Unrecognized,
}

// TODO(TASK-586): 一意制約の違反（23505 相当）を登録済みへ写す列挙子は #709 で足す
// TODO(TASK-586): 消費済みの再消費を拒否へ写す形と、再試行しない試験は #711 で足す

/// 生の失敗を 3 分類へ写す。`_` を使わず、列挙子が増えたらコンパイルを止める。
/// 分類できない失敗は成功・拒否と読まず成否不明に倒す。
pub fn classify(fault: &SimFault) -> StoreError {
    match fault {
        SimFault::SerializationConflict => StoreError::Retryable,
        SimFault::CommitOutcomeLost | SimFault::Unrecognized => StoreError::Unknown,
    }
}

pub fn every_fault() -> [SimFault; 3] {
    let probe = |f: SimFault| match f {
        SimFault::SerializationConflict | SimFault::CommitOutcomeLost | SimFault::Unrecognized => f,
    };
    [
        probe(SimFault::SerializationConflict),
        probe(SimFault::CommitOutcomeLost),
        probe(SimFault::Unrecognized),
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
