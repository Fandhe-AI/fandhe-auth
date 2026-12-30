//! 変異（仮称 m74u-*）: 連結の解除を壊した実装（TASK-794 5/6。AUDB-74・IDLK-8・IDLK-10・THRT-25・AUDB-4）。
//!
//! 13 種を足す。読んでから書く 2 往復、同時の解除の再判定の欠け、残る認証手段の判定の欠け、無効な接続・未確認の接続・失効した passkey・
//! 別の本人の手段を数える、鍵だけで消す、行の削除だけ先に確定する、無効な本人への連結、無効な本人の連結を引き当てで隠す・引いた後に消す。
//! TASK-735 で、解除だけが鍵の表記を畳む 8 種と、表記だけ違う行も一緒に消す 1 種を足す。
//! TASK-718 6/10 で、変更の記録を別の単位で書く 2 種（連結・解除の `record-same-unit`）も足す。
//! 重複を許す変異（鍵・（本人, 接続 ID）の一意・再連結の重なり）は `identity_link_m74`（TASK-751 7/8）が持つ。
//! 模擬の保存は往復ごとに順を譲り、結果は毎回同じになる（AUDB-15）。
//! 〔モック〕の検知で、AUDB-74・IDLK-8 の充足・確定の根拠にしない（ACPT-7）。不合格の理由に値を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, SharedDetections, run_mutant};
use super::identity_link_form_m74::{Form, fold, fold_all, parts};
use super::yield_once;
use fandhe_auth_core::db_contract::{
    ChangeKind, ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink,
    IdentityLinkOutcome, IdentityLinkStore, IdentityUnlinkOutcome, PrincipalId, Recorded,
    Rejection, StoreError,
};
use fandhe_auth_core::external_assertion::ConnectionId;
use fandhe_auth_db_tests::contract::identity_link::boundary::{
    IdentityLinkInjection, IdentityLinkInterrupted, IdentityLinkReadBack, IdentityLinkRecordCounts,
    boundary_cases, unlink_boundary_cases,
};
use fandhe_auth_db_tests::contract::identity_link::unlink::{
    IdentityLinkConditionSeed, IdentityLinkPasskeyRevocationSeed, unlink_cases,
    unlink_revoked_passkey_cases,
};
use fandhe_auth_db_tests::runner::run_cases;
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    SplitUnlink,
    SkipsLastMethod,
    CountsInactiveConnection,
    CountsRevokedPasskey,
    CountsOtherPrincipals,
    CountsUnconfirmedConnection,
    UnlinksByKeyOnly,
    SeparateUnlinkCommit,
    LinksInactivePrincipal,
    HidesInactivePrincipal,
    DropsAfterLookup,
    RecheckCountsInactive,
    RejectsOnConflict,
    LinkRecordBeforeDecision,
    UnlinkRecordBeforeDecision,
    UnlinkFolds(Form),
    RemovesFoldedSiblings,
    /// 変異の一覧に数えない確かめ用。行を確定してから、記録を別の単位で書く。
    RecordsAfterCommit,
}

#[derive(Default)]
struct State {
    rows: Vec<(PrincipalId, ExternalIdentityKey)>,
    records: Vec<ChangeKind>,
    passkeys: Vec<PrincipalId>,
    revoked_passkeys: Vec<PrincipalId>,
    active: Vec<ConnectionId>,
    inactive: Vec<ConnectionId>,
    inactive_principals: Vec<PrincipalId>,
}

/// 対照と変異の差は `mode` だけ。ロックは `await` の向こうへ持ち越さない。
struct Links {
    state: Mutex<State>,
    mode: Mode,
}

impl std::fmt::Debug for Links {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Links(..)")
    }
}

enum Decision {
    NotLinked,
    Last,
    Remove,
}

impl Links {
    /// 解除する行の鍵の照合。
    fn unlinks(&self, row: &ExternalIdentityKey, asked: &ExternalIdentityKey) -> bool {
        match self.mode {
            Mode::UnlinkFolds(form) => {
                parts(row).map(|v| fold(form, &v)) == parts(asked).map(|v| fold(form, &v))
            }
            _ => row == asked,
        }
    }

    /// 状態を変えずに解除の結果を決める。
    fn decide(&self, g: &State, u: &ExternalIdentityUnlink) -> Decision {
        let by_key = self.mode == Mode::UnlinksByKeyOnly;
        let Some((owner, _)) = g
            .rows
            .iter()
            .find(|(p, k)| self.unlinks(k, u.key()) && (by_key || p == u.principal()))
        else {
            return Decision::NotLinked;
        };
        let counts_inactive = self.mode == Mode::CountsInactiveConnection;
        let counts_revoked = self.mode == Mode::CountsRevokedPasskey;
        let counts_others = self.mode == Mode::CountsOtherPrincipals;
        let counts_unconfirmed = self.mode == Mode::CountsUnconfirmedConnection;
        let revoked = g.revoked_passkeys.iter().filter(|_| counts_revoked);
        let passkeys = g
            .passkeys
            .iter()
            .chain(revoked)
            .filter(|p| counts_others || *p == owner)
            .count();
        let links = g
            .rows
            .iter()
            .filter(|(p, k)| {
                (counts_others || p == owner)
                    && k != u.key()
                    && (counts_unconfirmed || g.active.contains(k.connection_id()))
                    && (counts_inactive || !g.inactive.contains(k.connection_id()))
            })
            .count();
        if self.mode != Mode::SkipsLastMethod && passkeys + links == 0 {
            return Decision::Last;
        }
        Decision::Remove
    }

    fn remove(&self, g: &mut State, u: &ExternalIdentityUnlink) -> bool {
        let by_key = self.mode == Mode::UnlinksByKeyOnly;
        let Some(i) = g
            .rows
            .iter()
            .position(|(p, k)| self.unlinks(k, u.key()) && (by_key || p == u.principal()))
        else {
            return false;
        };
        g.rows.remove(i);
        if self.mode == Mode::RemovesFoldedSiblings {
            // 変異: 表記を畳むと同じになる、同じ本人の別の行も消す。
            g.rows
                .retain(|(p, k)| p != u.principal() || fold_all(k) != fold_all(u.key()));
        }
        true
    }

    fn finish(
        d: Decision,
        removed: bool,
        g: &mut State,
        kinds: Vec<ChangeKind>,
    ) -> Result<IdentityUnlinkOutcome, StoreError> {
        match d {
            Decision::NotLinked => Ok(IdentityUnlinkOutcome::NotLinked),
            Decision::Last => Err(StoreError::Rejected(Rejection::LastLoginMethod)),
            Decision::Remove if removed => {
                g.records.extend(kinds);
                Ok(IdentityUnlinkOutcome::Unlinked)
            }
            Decision::Remove => Ok(IdentityUnlinkOutcome::NotLinked),
        }
    }
}

impl Links {
    /// 往復 1 は正しく判定し、往復 2 の再判定が壊れている 2 種の変異。往復 1 の拒否はそのまま返す。
    async fn unlink_in_two_rounds(
        &self,
        u: &ExternalIdentityUnlink,
        kinds: Vec<ChangeKind>,
    ) -> Result<IdentityUnlinkOutcome, StoreError> {
        let own_rows = |g: &State| g.rows.iter().filter(|(p, _)| p == u.principal()).count();
        let (d, before) = {
            let g = self.state.lock().unwrap();
            (self.decide(&g, u), own_rows(&g))
        };
        yield_once().await;
        let mut g = self.state.lock().unwrap();
        if !matches!(d, Decision::Remove) {
            return Self::finish(d, false, &mut g, kinds);
        }
        if !g
            .rows
            .iter()
            .any(|(p, k)| p == u.principal() && k == u.key())
        {
            return Ok(IdentityUnlinkOutcome::NotLinked);
        }
        let rejected = if self.mode == Mode::RejectsOnConflict {
            // 変異: 競合を検知したら、残る手段を数え直さずに拒否する。
            own_rows(&g) != before
        } else {
            // 変異: 再判定が接続の有効を見ず、行と passkey の数だけを数える。
            let passkeys = g.passkeys.iter().filter(|p| *p == u.principal()).count();
            own_rows(&g) - 1 + passkeys == 0
        };
        if rejected {
            return Self::finish(Decision::Last, false, &mut g, kinds);
        }
        let removed = self.remove(&mut g, u);
        Self::finish(d, removed, &mut g, kinds)
    }
}

impl IdentityLinkStore for Links {
    async fn unlink_external_identity(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
    ) -> Result<IdentityUnlinkOutcome, StoreError> {
        let (u, records) = unlink.into_parts();
        let mut kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        yield_once().await;
        if self.mode == Mode::UnlinkRecordBeforeDecision {
            // 変異: 成否を決める前に記録を確定し、成立のときは重ねて書かない。
            self.state.lock().unwrap().records.append(&mut kinds);
        }
        if self.mode == Mode::SplitUnlink {
            // 変異: 往復 1 で判定し、往復 2 で再確認せずに消す。
            let d = self.decide(&self.state.lock().unwrap(), &u);
            yield_once().await;
            let mut g = self.state.lock().unwrap();
            let removed = !matches!(d, Decision::Remove) || self.remove(&mut g, &u);
            return Self::finish(d, removed, &mut g, kinds);
        }
        if matches!(
            self.mode,
            Mode::RecheckCountsInactive | Mode::RejectsOnConflict
        ) {
            return self.unlink_in_two_rounds(&u, kinds).await;
        }
        let mut g = self.state.lock().unwrap();
        let d = self.decide(&g, &u);
        let removed = matches!(d, Decision::Remove) && self.remove(&mut g, &u);
        Self::finish(d, removed, &mut g, kinds)
    }

    async fn link_external_identity(
        &self,
        link: Recorded<ExternalIdentityLink>,
    ) -> Result<IdentityLinkOutcome, StoreError> {
        let (link, records) = link.into_parts();
        let mut kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        yield_once().await;
        let mut g = self.state.lock().unwrap();
        if self.mode == Mode::LinkRecordBeforeDecision {
            // 変異: 成否を決める前に記録を確定し、成立のときは重ねて書かない。
            g.records.append(&mut kinds);
        }
        if self.mode != Mode::LinksInactivePrincipal
            && g.inactive_principals.contains(link.principal())
        {
            return Err(StoreError::Rejected(Rejection::AlreadyLinked));
        }
        if let Some((owner, _)) = g.rows.iter().find(|(_, k)| k == link.key()) {
            return if owner == link.principal() {
                Ok(IdentityLinkOutcome::Unchanged)
            } else {
                Err(StoreError::Rejected(Rejection::AlreadyLinked))
            };
        }
        let same_conn = g.rows.iter().any(|(p, k)| {
            p == link.principal()
                && k.connection_id().as_str() == link.key().connection_id().as_str()
        });
        if same_conn {
            return Err(StoreError::Rejected(Rejection::AlreadyLinked));
        }
        g.rows.push((link.principal().clone(), link.key().clone()));
        g.records.extend(kinds);
        Ok(IdentityLinkOutcome::Linked)
    }

    async fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> Result<Option<PrincipalId>, StoreError> {
        yield_once().await;
        let mut g = self.state.lock().unwrap();
        let hides = self.mode == Mode::HidesInactivePrincipal;
        let found = g
            .rows
            .iter()
            .find(|(p, k)| k == key && !(hides && g.inactive_principals.contains(p)))
            .map(|(p, _)| p.clone());
        // 変異: 答えは正しいが、無効な本人の行を引いた後に消す。
        if self.mode == Mode::DropsAfterLookup
            && found
                .as_ref()
                .is_some_and(|p| g.inactive_principals.contains(p))
        {
            g.rows.retain(|(_, k)| k != key);
        }
        Ok(found)
    }

    async fn list_external_identities(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<ExternalIdentityKey>, StoreError> {
        yield_once().await;
        let g = self.state.lock().unwrap();
        Ok(g.rows
            .iter()
            .filter(|(p, _)| p == principal)
            .map(|(_, k)| k.clone())
            .collect())
    }
}

impl IdentityLinkConditionSeed for Links {
    async fn seed_passkey(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        yield_once().await;
        self.state.lock().unwrap().passkeys.push(principal.clone());
        Ok(())
    }
    async fn mark_connection_active(&self, connection: &ConnectionId) -> Result<(), StoreError> {
        yield_once().await;
        self.state.lock().unwrap().active.push(connection.clone());
        Ok(())
    }
    async fn mark_connection_inactive(&self, connection: &ConnectionId) -> Result<(), StoreError> {
        yield_once().await;
        self.state.lock().unwrap().inactive.push(connection.clone());
        Ok(())
    }
    async fn mark_principal_inactive(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        yield_once().await;
        self.state
            .lock()
            .unwrap()
            .inactive_principals
            .push(principal.clone());
        Ok(())
    }
}

impl IdentityLinkPasskeyRevocationSeed for Links {
    async fn revoke_seeded_passkeys(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        yield_once().await;
        let mut g = self.state.lock().unwrap();
        let (revoked, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut g.passkeys)
            .into_iter()
            .partition(|p| p == principal);
        g.passkeys = kept;
        g.revoked_passkeys.extend(revoked);
        Ok(())
    }
}

impl IdentityLinkReadBack for Links {
    async fn link_record_counts(&self) -> Result<IdentityLinkRecordCounts, StoreError> {
        yield_once().await;
        let g = self.state.lock().unwrap();
        let n = |k: ChangeKind| g.records.iter().filter(|r| **r == k).count();
        Ok(IdentityLinkRecordCounts {
            link: n(ChangeKind::Link),
            unlink: n(ChangeKind::Unlink),
        })
    }
}

impl IdentityLinkInterrupted for Links {
    async fn link_interrupted(
        &self,
        link: Recorded<ExternalIdentityLink>,
        _at: IdentityLinkInjection,
    ) -> Result<(), StoreError> {
        let (link, records) = link.into_parts();
        yield_once().await;
        let mut g = self.state.lock().unwrap();
        match self.mode {
            Mode::LinkRecordBeforeDecision => {
                g.records.extend(records.iter().map(|r| r.kind()));
            }
            Mode::RecordsAfterCommit => {
                g.rows.push((link.principal().clone(), link.key().clone()));
            }
            _ => {}
        }
        Err(StoreError::Unknown)
    }
    async fn unlink_interrupted(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
        _at: IdentityLinkInjection,
    ) -> Result<(), StoreError> {
        let (u, records) = unlink.into_parts();
        yield_once().await;
        if self.mode == Mode::UnlinkRecordBeforeDecision {
            let mut g = self.state.lock().unwrap();
            g.records.extend(records.iter().map(|r| r.kind()));
        }
        if matches!(
            self.mode,
            Mode::SeparateUnlinkCommit | Mode::RecordsAfterCommit
        ) {
            // 変異: 行の削除を別の commit で先に確定し、あとの失敗で巻き戻さない。
            let mut g = self.state.lock().unwrap();
            if matches!(self.decide(&g, &u), Decision::Remove) {
                self.remove(&mut g, &u);
            }
        }
        Err(StoreError::Unknown)
    }
}

fn store(mode: Mode) -> Links {
    Links {
        state: Mutex::new(State::default()),
        mode,
    }
}

fn control() -> Links {
    store(Mode::Control)
}

const SPLIT_UNLINK: Mutant = Mutant {
    id: "m74u-split-unlink",
    shape: Shape::SplitReadThenWrite,
    targets: &[
        "AUDB-74/unlink-concurrent-two-identities",
        "AUDB-74/unlink-concurrent-inactive-remains",
    ],
};
const SKIPS_LAST: Mutant = Mutant {
    id: "m74u-skips-last-method",
    shape: Shape::SkipsLastMethodCheck,
    targets: &["AUDB-74/unlink-last-method-rejected"],
};
const COUNTS_INACTIVE: Mutant = Mutant {
    id: "m74u-counts-inactive-connection",
    shape: Shape::CountsInactiveConnection,
    targets: &["AUDB-74/unlink-inactive-connection-not-counted"],
};
const COUNTS_REVOKED: Mutant = Mutant {
    id: "m74u-counts-revoked-passkey",
    shape: Shape::CountsRevokedPasskey,
    targets: &["AUDB-74/unlink-revoked-passkey-not-counted"],
};
const COUNTS_OTHERS: Mutant = Mutant {
    id: "m74u-counts-other-principals",
    shape: Shape::CountsOtherPrincipals,
    targets: &["AUDB-74/unlink-other-principal-methods-not-counted"],
};
const COUNTS_UNCONFIRMED: Mutant = Mutant {
    id: "m74u-counts-unconfirmed-connection",
    shape: Shape::CountsUnconfirmedConnection,
    targets: &["AUDB-74/unlink-unconfirmed-connection-not-counted"],
};
const BY_KEY_ONLY: Mutant = Mutant {
    id: "m74u-unlink-by-key-only",
    shape: Shape::UnlinksByKeyOnly,
    targets: &["AUDB-74/unlink-other-principal-not-linked"],
};
const SEPARATE_COMMIT: Mutant = Mutant {
    id: "m74u-unlink-separate-commit",
    shape: Shape::SeparateAutocommit,
    targets: &["AUDB-74/unlink-injection-no-partial"],
};
const LINKS_INACTIVE: Mutant = Mutant {
    id: "m74u-links-inactive-principal",
    shape: Shape::SkipsPrincipalCheck,
    targets: &["AUDB-74/link-inactive-principal-rejected"],
};
const HIDES_INACTIVE: Mutant = Mutant {
    id: "m74u-hides-inactive-principal",
    shape: Shape::HidesInactivePrincipalLink,
    targets: &["IDLK-11/find-inactive-principal-linked"],
};

const DROPS_AFTER_LOOKUP: Mutant = Mutant {
    id: "m74u-drops-link-after-lookup",
    shape: Shape::DropsLinkAfterLookup,
    targets: &["IDLK-11/find-inactive-principal-linked"],
};

const RECHECK_COUNTS_INACTIVE: Mutant = Mutant {
    id: "m74u-recheck-counts-inactive",
    shape: Shape::RecheckCountsInactive,
    targets: &["AUDB-74/unlink-concurrent-inactive-remains"],
};
const REJECTS_ON_CONFLICT: Mutant = Mutant {
    id: "m74u-rejects-on-conflict",
    shape: Shape::RejectsOnConflict,
    targets: &["AUDB-74/unlink-concurrent-with-passkey"],
};

const LINK_RECORD_FIRST: Mutant = Mutant {
    id: "m74u-link-record-before-decision",
    shape: Shape::RecordsOutsideUnit,
    targets: &["AUDB-74/link-record-same-unit"],
};
const UNLINK_RECORD_FIRST: Mutant = Mutant {
    id: "m74u-unlink-record-before-decision",
    shape: Shape::RecordsOutsideUnit,
    targets: &["AUDB-74/unlink-record-same-unit"],
};

const fn unlink_folding(id: &'static str) -> Mutant {
    Mutant {
        id,
        shape: Shape::FoldsUnlinkKey,
        targets: &["AUDB-74/unlink-exact-match"],
    }
}
const UNLINK_FOLDS: [(Mutant, Form); 8] = [
    (
        unlink_folding("m74u-fold-trailing-space"),
        Form::TrailingSpace,
    ),
    (
        unlink_folding("m74u-fold-leading-space"),
        Form::LeadingSpace,
    ),
    (unlink_folding("m74u-fold-composition"), Form::Composition),
    (
        unlink_folding("m74u-fold-precomposed-accent"),
        Form::PrecomposedAccent,
    ),
    (unlink_folding("m74u-fold-fullwidth"), Form::Fullwidth),
    (unlink_folding("m74u-fold-zero-width"), Form::ZeroWidth),
    (unlink_folding("m74u-fold-control"), Form::Control),
    (unlink_folding("m74u-fold-truncation"), Form::Truncation),
];
const REMOVES_SIBLINGS: Mutant = Mutant {
    id: "m74u-removes-folded-siblings",
    shape: Shape::UnlinkRemovesFoldedSiblings,
    targets: &["AUDB-74/unlink-exact-match"],
};

fn mode_of(m: &Mutant) -> Mode {
    if let Some((_, form)) = UNLINK_FOLDS.iter().find(|(f, _)| f.id == m.id) {
        return Mode::UnlinkFolds(*form);
    }
    match m.id {
        "m74u-removes-folded-siblings" => Mode::RemovesFoldedSiblings,
        "m74u-split-unlink" => Mode::SplitUnlink,
        "m74u-skips-last-method" => Mode::SkipsLastMethod,
        "m74u-counts-inactive-connection" => Mode::CountsInactiveConnection,
        "m74u-counts-revoked-passkey" => Mode::CountsRevokedPasskey,
        "m74u-counts-other-principals" => Mode::CountsOtherPrincipals,
        "m74u-counts-unconfirmed-connection" => Mode::CountsUnconfirmedConnection,
        "m74u-unlink-by-key-only" => Mode::UnlinksByKeyOnly,
        "m74u-unlink-separate-commit" => Mode::SeparateUnlinkCommit,
        "m74u-links-inactive-principal" => Mode::LinksInactivePrincipal,
        "m74u-hides-inactive-principal" => Mode::HidesInactivePrincipal,
        "m74u-drops-link-after-lookup" => Mode::DropsAfterLookup,
        "m74u-recheck-counts-inactive" => Mode::RecheckCountsInactive,
        "m74u-rejects-on-conflict" => Mode::RejectsOnConflict,
        "m74u-link-record-before-decision" => Mode::LinkRecordBeforeDecision,
        "m74u-unlink-record-before-decision" => Mode::UnlinkRecordBeforeDecision,
        other => unreachable!("未知の変異 ID: {other}"),
    }
}

/// 解除の境界の表で捕まえる変異。
fn on_boundary(m: &Mutant) -> bool {
    m.id == SEPARATE_COMMIT.id || m.id == UNLINK_RECORD_FIRST.id
}

/// 失効した passkey の表で捕まえる変異。
fn on_revoked_table(m: &Mutant) -> bool {
    m.id == COUNTS_REVOKED.id
}

/// 一覧の試験と個別の試験が同じ結果を見るので、変異ごとに 1 回だけ流す（#8260）。
fn detect(m: &Mutant) -> Detection {
    static RUNS: SharedDetections = SharedDetections::new();
    RUNS.get(m.id, || run_detect(m))
}

/// 変異ごとに、当てる表を選んで対照と流す。
fn run_detect(m: &Mutant) -> Detection {
    let mode = mode_of(m);
    if m.id == LINK_RECORD_FIRST.id {
        return block_on(run_mutant(
            ("control", control, &boundary_cases()),
            (m, move || store(mode), &boundary_cases()),
        ));
    }
    if on_boundary(m) {
        return block_on(run_mutant(
            ("control", control, &unlink_boundary_cases()),
            (m, move || store(mode), &unlink_boundary_cases()),
        ));
    }
    if on_revoked_table(m) {
        return block_on(run_mutant(
            ("control", control, &unlink_revoked_passkey_cases()),
            (m, move || store(mode), &unlink_revoked_passkey_cases()),
        ));
    }
    block_on(run_mutant(
        ("control", control, &unlink_cases()),
        (m, move || store(mode), &unlink_cases()),
    ))
}

const ALL: [&Mutant; 15] = [
    &SPLIT_UNLINK,
    &SKIPS_LAST,
    &COUNTS_INACTIVE,
    &BY_KEY_ONLY,
    &SEPARATE_COMMIT,
    &LINKS_INACTIVE,
    &COUNTS_REVOKED,
    &COUNTS_OTHERS,
    &COUNTS_UNCONFIRMED,
    &RECHECK_COUNTS_INACTIVE,
    &REJECTS_ON_CONFLICT,
    &HIDES_INACTIVE,
    &DROPS_AFTER_LOOKUP,
    &LINK_RECORD_FIRST,
    &UNLINK_RECORD_FIRST,
];

#[test]
fn control_passes_unlink_table() {
    let r = block_on(run_cases("control", control, &unlink_cases()));
    assert_eq!((r.executed(), r.failed()), (16, 0), "{:?}", r.outcomes());
}

#[test]
fn control_passes_unlink_revoked_passkey_table() {
    let r = block_on(run_cases(
        "control",
        control,
        &unlink_revoked_passkey_cases(),
    ));
    assert_eq!((r.executed(), r.failed()), (1, 0), "{:?}", r.outcomes());
}

#[test]
fn control_passes_unlink_boundary_table() {
    let r = block_on(run_cases("control", control, &unlink_boundary_cases()));
    assert_eq!((r.executed(), r.failed()), (2, 0), "{:?}", r.outcomes());
}

#[test]
fn control_passes_link_boundary_table() {
    let r = block_on(run_cases("control", control, &boundary_cases()));
    assert_eq!((r.executed(), r.failed()), (2, 0), "{:?}", r.outcomes());
}

#[test]
fn control_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        ("control", control, &unlink_cases()),
        (&SPLIT_UNLINK, control, &unlink_cases()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
    let d = block_on(run_mutant(
        ("control", control, &unlink_revoked_passkey_cases()),
        (&COUNTS_REVOKED, control, &unlink_revoked_passkey_cases()),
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
fn split_unlink_is_detected() {
    assert_detected(&SPLIT_UNLINK);
}

/// 狙いのケースだけが捕まえること。
fn assert_detected_only_by_target(m: &Mutant) {
    let failed = m.targets.to_vec();
    assert_eq!(detect(m), Detection::Detected { failed }, "{}", m.id);
}

#[test]
fn recheck_counts_inactive_is_detected() {
    assert_detected_only_by_target(&RECHECK_COUNTS_INACTIVE);
}

#[test]
fn rejects_on_conflict_is_detected() {
    assert_detected_only_by_target(&REJECTS_ON_CONFLICT);
}

#[test]
fn skips_last_method_is_detected() {
    assert_detected(&SKIPS_LAST);
}

#[test]
fn counts_inactive_connection_is_detected() {
    assert_detected(&COUNTS_INACTIVE);
}

#[test]
fn counts_revoked_passkey_is_detected() {
    assert_detected(&COUNTS_REVOKED);
}

#[test]
fn counts_other_principals_is_detected() {
    assert_detected(&COUNTS_OTHERS);
}

#[test]
fn counts_unconfirmed_connection_is_detected() {
    assert_detected(&COUNTS_UNCONFIRMED);
}

#[test]
fn unlink_by_key_only_is_detected() {
    assert_detected(&BY_KEY_ONLY);
}

#[test]
fn unlink_separate_commit_is_detected() {
    assert_detected(&SEPARATE_COMMIT);
}

#[test]
fn links_inactive_principal_is_detected() {
    assert_detected(&LINKS_INACTIVE);
}

/// 狙いのケースと、注入の表の両方が落ちる。
#[test]
fn record_before_decision_is_detected() {
    for (m, injection) in [
        (&LINK_RECORD_FIRST, "AUDB-74/link-injection-no-partial"),
        (&UNLINK_RECORD_FIRST, "AUDB-74/unlink-injection-no-partial"),
    ] {
        let failed = vec![injection, m.targets[0]];
        assert_eq!(detect(m), Detection::Detected { failed }, "{}", m.id);
    }
}

/// 行を確定してから記録を書く形は、直列の件数を見る `record-same-unit` では落ちず、注入の表で落ちる。
#[test]
fn record_after_commit_passes_record_same_unit_cases() {
    let after = || store(Mode::RecordsAfterCommit);
    let link = block_on(run_cases("after-commit", after, &boundary_cases()));
    let unlink = block_on(run_cases("after-commit", after, &unlink_boundary_cases()));
    for (run, injection) in [
        (&link, "AUDB-74/link-injection-no-partial"),
        (&unlink, "AUDB-74/unlink-injection-no-partial"),
    ] {
        let failed: Vec<_> = run
            .outcomes()
            .iter()
            .filter(|o| o.failure().is_some())
            .map(|o| o.id())
            .collect();
        assert_eq!((run.executed(), failed), (2, vec![injection]));
    }
}

#[test]
fn hides_inactive_principal_is_detected() {
    assert_detected_only_by_target(&HIDES_INACTIVE);
}

#[test]
fn drops_link_after_lookup_is_detected() {
    assert_detected_only_by_target(&DROPS_AFTER_LOOKUP);
}

#[test]
fn summary_records_identity_link_unlink_m74() {
    let mut summary = MutationSummary::default();
    let folds = UNLINK_FOLDS.iter().map(|(m, _)| m);
    for m in ALL.iter().copied().chain(folds).chain([&REMOVES_SIBLINGS]) {
        summary.push(m, detect(m));
    }
    assert_eq!(summary.executed(), 24);
    assert_eq!(summary.undetected(), 0);
}

#[test]
fn unlink_form_mutants_are_detected() {
    let folds = UNLINK_FOLDS.iter().map(|(m, _)| m);
    for m in folds.chain([&REMOVES_SIBLINGS]) {
        assert_detected_only_by_target(m);
    }
}
