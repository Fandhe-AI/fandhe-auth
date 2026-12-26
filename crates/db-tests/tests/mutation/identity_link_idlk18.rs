//! 変異（仮称 idlk18-*）: 連結済みの外部 Identity の一覧（要約）を壊した実装（TASK-757 5/6。`IDLK-18`・AUDB-4）。
//!
//! 5 種を足す。絞り込みを外す・共有の接続の他人の行を足す・0 件で全行へ戻る・1 件を落とす・subject を接続 ID の欄に載せる。
//! 連結と鍵の一覧は正しく、要約だけを壊す。対照との差は `mode` だけ。
//! 〔モック〕の検知で、`IDLK-18` の充足・確定の根拠にしない（ACPT-7）。不合格の理由に値を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use fandhe_auth_core::db_contract::{
    ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink, IdentityLinkOutcome,
    IdentityLinkStore, IdentityUnlinkOutcome, LinkedIdentitySummary, PrincipalId, Recorded,
    Rejection, StoreError,
};
use fandhe_auth_core::external_assertion::ConnectionId;
use fandhe_auth_db_tests::contract::identity_link::summary::summary_cases;
use fandhe_auth_db_tests::runner::run_cases;
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    DropsPrincipalFilter,
    LeaksSharedConnection,
    EmptyFallsBack,
    DropsEntry,
    SubjectAsConnection,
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

fn summary_of(k: &ExternalIdentityKey) -> LinkedIdentitySummary {
    LinkedIdentitySummary::new(k.connection_id().clone())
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
        let mut g = self.rows.lock().unwrap();
        if let Some((p, _)) = g.iter().find(|(_, k)| k == link.key()) {
            return if p == link.principal() {
                Ok(IdentityLinkOutcome::Unchanged)
            } else {
                Err(StoreError::Rejected(Rejection::AlreadyLinked))
            };
        }
        let same_conn = g.iter().any(|(p, k)| {
            p == link.principal()
                && k.connection_id().as_str() == link.key().connection_id().as_str()
        });
        if same_conn {
            return Err(StoreError::Rejected(Rejection::AlreadyLinked));
        }
        g.push((link.principal().clone(), link.key().clone()));
        Ok(IdentityLinkOutcome::Linked)
    }

    async fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> Result<Option<PrincipalId>, StoreError> {
        let g = self.rows.lock().unwrap();
        Ok(g.iter().find(|(_, k)| k == key).map(|(p, _)| p.clone()))
    }

    async fn list_external_identities(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<ExternalIdentityKey>, StoreError> {
        let g = self.rows.lock().unwrap();
        Ok(g.iter()
            .filter(|(p, _)| p == principal)
            .map(|(_, k)| k.clone())
            .collect())
    }

    async fn list_linked_identity_summaries(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<LinkedIdentitySummary>, StoreError> {
        let g = self.rows.lock().unwrap();
        let own: Vec<&ExternalIdentityKey> = g
            .iter()
            .filter(|(p, _)| p == principal)
            .map(|(_, k)| k)
            .collect();
        Ok(match self.mode {
            Mode::Control => own.into_iter().map(summary_of).collect(),
            Mode::DropsPrincipalFilter => g.iter().map(|(_, k)| summary_of(k)).collect(),
            Mode::LeaksSharedConnection => g
                .iter()
                .filter(|(p, k)| {
                    p == principal
                        || own
                            .iter()
                            .any(|o| o.connection_id().as_str() == k.connection_id().as_str())
                })
                .map(|(_, k)| summary_of(k))
                .collect(),
            Mode::EmptyFallsBack if own.is_empty() => {
                g.iter().map(|(_, k)| summary_of(k)).collect()
            }
            Mode::EmptyFallsBack => own.into_iter().map(summary_of).collect(),
            Mode::DropsEntry => own.into_iter().take(1).map(summary_of).collect(),
            Mode::SubjectAsConnection => own
                .into_iter()
                .map(|k| {
                    ConnectionId::new(k.subject().as_str())
                        .map(LinkedIdentitySummary::new)
                        .map_err(|_| StoreError::Unknown)
                })
                .collect::<Result<_, _>>()?,
        })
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

const DROP_FILTER: Mutant = Mutant {
    id: "idlk18-drop-principal-filter",
    shape: Shape::ListsOtherPrincipals,
    targets: &["IDLK-18/summaries-only-own"],
};
const LEAK_SHARED: Mutant = Mutant {
    id: "idlk18-leak-shared-connection",
    shape: Shape::ListsOtherPrincipals,
    targets: &["IDLK-18/summaries-only-own"],
};
const EMPTY_FALLS_BACK: Mutant = Mutant {
    id: "idlk18-empty-falls-back",
    shape: Shape::ListsOtherPrincipals,
    targets: &["IDLK-18/unlinked-principal-empty"],
};
const DROPS_ENTRY: Mutant = Mutant {
    id: "idlk18-drops-entry",
    shape: Shape::DropsListedEntries,
    targets: &["IDLK-18/summaries-match-key-list"],
};
const SUBJECT_AS_CONNECTION: Mutant = Mutant {
    id: "idlk18-subject-as-connection",
    shape: Shape::ExposesSubjectInList,
    targets: &["IDLK-18/summaries-only-own"],
};

const ALL: [&Mutant; 5] = [
    &DROP_FILTER,
    &LEAK_SHARED,
    &EMPTY_FALLS_BACK,
    &DROPS_ENTRY,
    &SUBJECT_AS_CONNECTION,
];

fn mode_of(m: &Mutant) -> Mode {
    match m.id {
        "idlk18-drop-principal-filter" => Mode::DropsPrincipalFilter,
        "idlk18-leak-shared-connection" => Mode::LeaksSharedConnection,
        "idlk18-empty-falls-back" => Mode::EmptyFallsBack,
        "idlk18-drops-entry" => Mode::DropsEntry,
        "idlk18-subject-as-connection" => Mode::SubjectAsConnection,
        other => unreachable!("未知の変異 ID: {other}"),
    }
}

fn detect(m: &Mutant) -> Detection {
    let mode = mode_of(m);
    block_on(run_mutant(
        ("control", control, &summary_cases()),
        (m, move || store(mode), &summary_cases()),
    ))
}

fn failed_of(m: &Mutant) -> Vec<&'static str> {
    match detect(m) {
        Detection::Detected { failed } => failed,
        other => panic!("{}: {other:?}", m.id),
    }
}

#[test]
fn control_passes_summary_table() {
    let r = block_on(run_cases("control", control, &summary_cases()));
    assert_eq!((r.executed(), r.failed()), (3, 0), "{:?}", r.outcomes());
}

#[test]
fn control_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        ("control", control, &summary_cases()),
        (&DROP_FILTER, control, &summary_cases()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn every_mutant_fails_its_target_case() {
    for m in ALL {
        let failed = failed_of(m);
        for t in m.targets {
            assert!(
                failed.contains(t),
                "{}: target {t} not failed: {failed:?}",
                m.id
            );
        }
    }
}

#[test]
fn shared_connection_leak_is_seen_only_by_the_mixed_case() {
    assert_eq!(failed_of(&LEAK_SHARED), vec!["IDLK-18/summaries-only-own"]);
}

#[test]
fn empty_fallback_is_seen_only_by_the_unlinked_case() {
    assert_eq!(
        failed_of(&EMPTY_FALLS_BACK),
        vec!["IDLK-18/unlinked-principal-empty"]
    );
}

/// 要約が常に成否不明の実装は、3 件とも不合格になる（空の一覧と読まない。AUDB-28）。
#[test]
fn unknown_summaries_fail_every_case() {
    struct Unknown(Links);
    impl std::fmt::Debug for Unknown {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Unknown(..)")
        }
    }
    impl IdentityLinkStore for Unknown {
        async fn unlink_external_identity(
            &self,
            unlink: Recorded<ExternalIdentityUnlink>,
        ) -> Result<IdentityUnlinkOutcome, StoreError> {
            self.0.unlink_external_identity(unlink).await
        }
        async fn link_external_identity(
            &self,
            link: Recorded<ExternalIdentityLink>,
        ) -> Result<IdentityLinkOutcome, StoreError> {
            self.0.link_external_identity(link).await
        }
        async fn find_linked_principal(
            &self,
            key: &ExternalIdentityKey,
        ) -> Result<Option<PrincipalId>, StoreError> {
            self.0.find_linked_principal(key).await
        }
        async fn list_external_identities(
            &self,
            principal: &PrincipalId,
        ) -> Result<Vec<ExternalIdentityKey>, StoreError> {
            self.0.list_external_identities(principal).await
        }
        async fn list_linked_identity_summaries(
            &self,
            _principal: &PrincipalId,
        ) -> Result<Vec<LinkedIdentitySummary>, StoreError> {
            Err(StoreError::Unknown)
        }
    }
    let r = block_on(run_cases(
        "unknown",
        || Unknown(control()),
        &summary_cases(),
    ));
    assert_eq!((r.executed(), r.failed()), (3, 3), "{:?}", r.outcomes());
}

#[test]
fn summary_records_identity_link_idlk18() {
    let mut summary = MutationSummary::default();
    for m in ALL {
        summary.push(m, detect(m));
    }
    assert_eq!(summary.executed(), 5);
    assert_eq!(summary.undetected(), 0);
}
