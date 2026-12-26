//! 変異（仮称 m74-*）: 連結を重ねる壊れた実装（TASK-751 7/8。AUDB-74 の操作 (5)・AUDB-4）。
//!
//! 5 種を足す。読んでから書く 2 往復、別の本人への付け替え、鍵の一意の欠け、（本人, 接続 ID）の一意の欠け、再連結の重複行。
//! 模擬の保存は往復ごとに順を譲り、結果は毎回同じになる（AUDB-15）。
//! 〔モック〕の検知で、IDLK-2・AUDB-74 の充足・確定の根拠にしない（ACPT-7）。不合格の理由に値を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::yield_once;
use fandhe_auth_core::db_contract::{
    ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink, IdentityLinkOutcome,
    IdentityLinkStore, IdentityUnlinkOutcome, PrincipalId, Recorded, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract::identity_link::{cases, summary::summary_cases};
use fandhe_auth_db_tests::runner::run_cases;
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    SplitReadThenWrite,
    Reassigns,
    DropsKeyUniqueness,
    DropsConnectionUniqueness,
    RelinkAppends,
}

type Rows = Vec<(PrincipalId, ExternalIdentityKey)>;

/// 対照と変異の差は `mode` だけ。ロックは `await` の向こうへ持ち越さない。
struct Links {
    rows: Mutex<Rows>,
    mode: Mode,
}

impl std::fmt::Debug for Links {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Links(..)")
    }
}

enum Decision {
    Append,
    Replace,
    Unchanged,
    Rejected,
}

impl Links {
    /// 行を変えずに結果を決める。
    fn decide(&self, rows: &Rows, link: &ExternalIdentityLink) -> Decision {
        let owner = rows.iter().find(|(_, k)| k == link.key()).map(|(p, _)| p);
        match owner {
            Some(p) if p == link.principal() => {
                if self.mode == Mode::RelinkAppends {
                    Decision::Append
                } else {
                    Decision::Unchanged
                }
            }
            Some(_) => match self.mode {
                Mode::Reassigns => Decision::Replace,
                Mode::DropsKeyUniqueness => Decision::Append,
                _ => Decision::Rejected,
            },
            None => {
                let same_conn = rows.iter().any(|(p, k)| {
                    p == link.principal()
                        && k.connection_id().as_str() == link.key().connection_id().as_str()
                });
                if same_conn && self.mode != Mode::DropsConnectionUniqueness {
                    Decision::Rejected
                } else {
                    Decision::Append
                }
            }
        }
    }

    fn apply(
        rows: &mut Rows,
        link: &ExternalIdentityLink,
        d: &Decision,
    ) -> Result<IdentityLinkOutcome, StoreError> {
        match d {
            Decision::Append => {
                rows.push((link.principal().clone(), link.key().clone()));
                Ok(IdentityLinkOutcome::Linked)
            }
            Decision::Replace => {
                rows.retain(|(_, k)| k != link.key());
                rows.push((link.principal().clone(), link.key().clone()));
                Ok(IdentityLinkOutcome::Linked)
            }
            Decision::Unchanged => Ok(IdentityLinkOutcome::Unchanged),
            Decision::Rejected => Err(StoreError::Rejected(Rejection::AlreadyLinked)),
        }
    }
}

impl IdentityLinkStore for Links {
    async fn unlink_external_identity(
        &self,
        _unlink: Recorded<ExternalIdentityUnlink>,
    ) -> Result<IdentityUnlinkOutcome, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn link_external_identity(
        &self,
        link: Recorded<ExternalIdentityLink>,
    ) -> Result<IdentityLinkOutcome, StoreError> {
        let (link, _records) = link.into_parts();
        yield_once().await;
        if self.mode == Mode::SplitReadThenWrite {
            // 変異: 往復 1 で結果を決め、往復 2 で再確認せずに書く。
            let d = self.decide(&self.rows.lock().unwrap(), &link);
            yield_once().await;
            return Self::apply(&mut self.rows.lock().unwrap(), &link, &d);
        }
        // 対照と一意性の変異: 1 往復の中で判定と書き込みを行う。
        let mut g = self.rows.lock().unwrap();
        let d = self.decide(&g, &link);
        Self::apply(&mut g, &link, &d)
    }

    async fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> Result<Option<PrincipalId>, StoreError> {
        yield_once().await;
        let g = self.rows.lock().unwrap();
        Ok(g.iter().find(|(_, k)| k == key).map(|(p, _)| p.clone()))
    }

    async fn list_external_identities(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<ExternalIdentityKey>, StoreError> {
        yield_once().await;
        let g = self.rows.lock().unwrap();
        Ok(g.iter()
            .filter(|(p, _)| p == principal)
            .map(|(_, k)| k.clone())
            .collect())
    }
}

fn store(mode: Mode) -> Links {
    Links {
        rows: Mutex::new(Vec::new()),
        mode,
    }
}

fn control() -> Links {
    store(Mode::Control)
}

const SPLIT_LINK: Mutant = Mutant {
    id: "m74-split-link",
    shape: Shape::SplitReadThenWrite,
    targets: &["AUDB-74/concurrent-other-principals"],
};
const REASSIGN: Mutant = Mutant {
    id: "m74-reassign",
    shape: Shape::ReassignsLink,
    targets: &["AUDB-74/other-principal-no-reassign"],
};
const DROP_KEY_UNIQUE: Mutant = Mutant {
    id: "m74-drop-key-unique",
    shape: Shape::DropsLinkUniqueness,
    targets: &["AUDB-74/other-principal-no-reassign"],
};
const DROP_CONNECTION_UNIQUE: Mutant = Mutant {
    id: "m74-drop-connection-unique",
    shape: Shape::DropsLinkUniqueness,
    targets: &["AUDB-74/same-connection-second-key"],
};
const RELINK_APPENDS: Mutant = Mutant {
    id: "m74-relink-appends",
    shape: Shape::DropsLinkUniqueness,
    targets: &["AUDB-74/relink-idempotent"],
};

fn mode_of(m: &Mutant) -> Mode {
    match m.id {
        "m74-split-link" => Mode::SplitReadThenWrite,
        "m74-reassign" => Mode::Reassigns,
        "m74-drop-key-unique" => Mode::DropsKeyUniqueness,
        "m74-drop-connection-unique" => Mode::DropsConnectionUniqueness,
        "m74-relink-appends" => Mode::RelinkAppends,
        other => unreachable!("未知の変異 ID: {other}"),
    }
}

fn detect(m: &Mutant) -> Detection {
    let mode = mode_of(m);
    block_on(run_mutant(
        ("control", control, &cases()),
        (m, move || store(mode), &cases()),
    ))
}

const ALL: [&Mutant; 5] = [
    &SPLIT_LINK,
    &REASSIGN,
    &DROP_KEY_UNIQUE,
    &DROP_CONNECTION_UNIQUE,
    &RELINK_APPENDS,
];

#[test]
fn control_passes_contract_table() {
    let r = block_on(run_cases("control", control, &cases()));
    assert_eq!((r.executed(), r.failed()), (7, 0), "{:?}", r.outcomes());
}

#[test]
fn control_passes_summary_table_by_default_impl() {
    let r = block_on(run_cases("control", control, &summary_cases()));
    assert_eq!((r.executed(), r.failed()), (3, 0), "{:?}", r.outcomes());
}

#[test]
fn control_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        ("control", control, &cases()),
        (&SPLIT_LINK, control, &cases()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

fn assert_detected(m: &Mutant) {
    match detect(m) {
        Detection::Detected { failed } => {
            for t in m.targets {
                assert!(
                    failed.contains(t),
                    "{}: target {t} not failed: {failed:?}",
                    m.id
                );
            }
        }
        other => panic!("{}: {other:?}", m.id),
    }
}

#[test]
fn split_link_is_detected() {
    assert_detected(&SPLIT_LINK);
}

#[test]
fn reassign_is_detected() {
    assert_detected(&REASSIGN);
}

#[test]
fn drop_key_unique_is_detected() {
    assert_detected(&DROP_KEY_UNIQUE);
}

#[test]
fn drop_connection_unique_is_detected() {
    assert_detected(&DROP_CONNECTION_UNIQUE);
}

#[test]
fn relink_appends_is_detected() {
    assert_detected(&RELINK_APPENDS);
}

#[test]
fn summary_records_identity_link_m74() {
    let mut summary = MutationSummary::default();
    for m in ALL {
        summary.push(m, detect(m));
    }
    assert_eq!(summary.executed(), 5);
    assert_eq!(summary.undetected(), 0);
}
