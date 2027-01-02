//! 失効の確定と通知の記録の原子性の契約テスト（TASK-602 3/6。AUDB-62）。
//!
//! 失効 4 種 × 注入点 3 を各 100 回流し、「失効だけ」「通知だけ」の状態が 0 件であることを戻り値と読み返しで判定する。
//! 注入点は `02-poc-plan.md` の PoC-15 手順 15 (b) による。正常系（`AUDB-62`）も同じ表で流す。
//! 系列（refresh の系列と `jti`）の失効は契約の義務だが、この表は系列を置かず読まない。変異 M13-1 は `tests/mutation/revocation_notice_m13_1.rs`、対応表は #804。
//! 失効から通知までの送信・再送は `RVPG-1`〜`RVPG-6`・`RVPG-28`〜`RVPG-37` が持ち、このケース表は見ない。
//! 名前・型はすべて仮称で人の確認待ち。試験の数値は要件の値ではない（AUDB-23）。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-62` の確定にも数えない（ACPT-7）。
//! 失敗の理由は種別・注入点・試行の番号・件数だけで、ID・セッション値・`jti` を出さない（SECR-23〜27）。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationId, AgentRegistrationRevocation,
    AuthenticatedSession, ChangeKind, CredentialId, CredentialRevocation, PrincipalId,
    PrincipalRevocation, Recorded, Rejection, RevocationStore, SessionId, SessionRevocation,
    StoreError,
};
use std::fmt;
use std::future::Future;

/// 繰り返す試行の回数（種別ごと・注入点ごと。試験の値で要件の値ではない）。
const ATTEMPTS: usize = 100;
/// 時刻の基準（試験の値。時計は読まない。AUDB-16）。ケースごとに離す。
const BASE_INJECT: i64 = 1_700_000_000_000;
const BASE_NORMAL: i64 = 1_800_000_000_000;
const TAG_INJECT: u8 = 0xB3;
const TAG_NORMAL: u8 = 0xB4;

/// 失効の種別（4 種。`AUDB-62`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationTargetKind {
    /// 認証セッション 1 件。
    Session,
    /// 本人単位。
    Principal,
    /// 認証手段（1 つのセッションを残す）。
    Credential,
    /// エージェントの登録。
    AgentRegistration,
}

const KINDS: [RevocationTargetKind; 4] = [
    RevocationTargetKind::Session,
    RevocationTargetKind::Principal,
    RevocationTargetKind::Credential,
    RevocationTargetKind::AgentRegistration,
];

/// 失敗を注入する位置（仮称。出典は PoC-15 手順 15 (b)）。位置は文の番号でなく契約の意味で決める。
///
/// 注入点を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeInjection {
    /// 失効の確定の後（記録・通知の前）。系列の失効と `jti` の記録も失効の確定に含み、それらの書き込みより後。
    AfterRevoke,
    /// 通知の記録の後。
    AfterNotice,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

pub(crate) const POINTS: [RevokeInjection; 3] = [
    RevokeInjection::AfterRevoke,
    RevokeInjection::AfterNotice,
    RevokeInjection::BeforeCommit,
];

/// 試験の準備で置く対象の束。欄は private で、取り出しは参照のメソッド。`Debug` は固定の文字列（SECR-11）。
///
/// 本人 1・認証セッション 2（各 1 クライアント）・認証手段 1・エージェントの登録 1（1 クライアント）。
pub struct NoticeFixture {
    principal: PrincipalId,
    sessions: [SessionId; 2],
    credential: CredentialId,
    agent: AgentRegistrationId,
    client_ids: [Vec<u8>; 3],
    at_ms: i64,
}

impl NoticeFixture {
    /// 本人。
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }
    /// 認証セッション（0 番と 1 番）。
    pub fn sessions(&self) -> &[SessionId; 2] {
        &self.sessions
    }
    /// 認証手段。
    pub fn credential(&self) -> &CredentialId {
        &self.credential
    }
    /// エージェントの登録。
    pub fn agent(&self) -> &AgentRegistrationId {
        &self.agent
    }
    /// トークンを交換したクライアント（セッション 0・1、エージェントの登録の順）。
    pub fn client_ids(&self) -> &[Vec<u8>; 3] {
        &self.client_ids
    }
    /// 失効の時刻（試行ごとに一意。記録の件数を数える鍵）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

impl fmt::Debug for NoticeFixture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoticeFixture(..)")
    }
}

/// 失効の影響の件数（観測用）。ID を持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationEffects {
    /// 失効した認証セッションの数。
    pub sessions_revoked: usize,
    /// 失効した認証手段の数。
    pub credentials_revoked: usize,
    /// 失効したエージェントの登録の数。
    pub agents_revoked: usize,
    /// 束の宛先（セッション・登録）向けの通知の数。
    pub notices: usize,
    /// 束の時刻の失効の記録の数。
    pub records: usize,
}

const ZERO: RevocationEffects = RevocationEffects {
    sessions_revoked: 0,
    credentials_revoked: 0,
    agents_revoked: 0,
    notices: 0,
    records: 0,
};

/// 種別ごとの期待。失効の対象と通知の宛先は各口の doc の契約に従う（本人の失効が登録を含めるのは仮置き）。
fn expected(kind: RevocationTargetKind) -> RevocationEffects {
    let (s, c, a, n) = match kind {
        RevocationTargetKind::Session => (1, 0, 0, 1),
        RevocationTargetKind::Principal => (2, 0, 1, 3),
        RevocationTargetKind::Credential => (1, 1, 0, 1),
        RevocationTargetKind::AgentRegistration => (0, 0, 1, 1),
    };
    RevocationEffects {
        sessions_revoked: s,
        credentials_revoked: c,
        agents_revoked: a,
        notices: n,
        records: 1,
    }
}

/// 試験の準備専用（仮称）。束を置く。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait RevocationNoticeSeed: Send + Sync {
    /// 束の対象を保存する。成否不明（`Unknown`）も `Err` で、成功に数えない（AUDB-28）。
    /// セッションは本人の通常のスコープで、`at_ms` の時点で有効にする（認証手段の失効の操作中に使う）。
    fn seed_notice_fixture(
        &self,
        fixture: &NoticeFixture,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の注入つきの失効（仮称）。
///
/// 契約の操作と同じ文の並びを同じトランザクションで流し、`at` の位置で失敗させて commit しない。
/// 文を写した別の経路で代えない。成功も拒否も返さない。既定の実装は置かない（HOST-23）。
pub trait RevocationInterruptedRevoke: Send + Sync {
    /// セッション 1 件の失効。
    fn revoke_session_with_notice_interrupted(
        &self,
        revocation: Recorded<SessionRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// 本人単位の失効。
    fn revoke_principal_with_notice_interrupted(
        &self,
        revocation: Recorded<PrincipalRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// 認証手段の失効。
    fn revoke_credential_with_notice_interrupted(
        &self,
        revocation: Recorded<CredentialRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// エージェントの登録の失効。
    fn revoke_agent_registration_with_notice_interrupted(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
pub trait RevocationNoticeReadBack: Send + Sync {
    /// 束に関わる失効・通知・記録の件数。
    fn count_revocation_effects(
        &self,
        fixture: &NoticeFixture,
    ) -> impl Future<Output = Result<RevocationEffects, StoreError>> + Send;
}

/// 失効と通知の原子性のケース表。[0] 失敗の注入、[1] 正常系（どちらも `AUDB-62`）。
///
/// 空の `cases()` とは別の表で、`cases()` は空のまま残す（理由は `revocation.rs`）。
pub fn notice_cases<
    S: RevocationStore + RevocationNoticeSeed + RevocationInterruptedRevoke + RevocationNoticeReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-13/injection",
            run: failure_injection::<S>,
        },
        Case {
            id: "ADB-13/normal",
            run: normal_paths::<S>,
        },
    ]
}

/// 実行時に作るセッション値（SECR-23・SECR-26）。リテラルを書かない。
fn runtime_session(tag: u8, seq: usize, which: u8) -> Option<SessionId> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_u8(which);
        h.write_usize(seq);
        h.write_u64(salt);
        h.finish()
    };
    SessionId::new(format!("{:016x}{:016x}", part(1), part(2)))
}

fn id16(tag: u8, seq: usize, role: u8) -> Vec<u8> {
    let mut v = vec![tag, role, 0, 0];
    v.extend_from_slice(&(seq as u32).to_be_bytes());
    v.extend_from_slice(&[0; 8]);
    v
}

/// 試行の通し番号 `seq`（ケース・種別・注入点・試行から作る）から束を作る。
fn fixture(tag: u8, base: i64, seq: usize) -> Option<NoticeFixture> {
    Some(NoticeFixture {
        principal: PrincipalId::new(id16(tag, seq, 1))?,
        sessions: [runtime_session(tag, seq, 0)?, runtime_session(tag, seq, 1)?],
        credential: CredentialId::new(id16(tag, seq, 2))?,
        agent: AgentRegistrationId::new(id16(tag, seq, 3))?,
        client_ids: [id16(tag, seq, 4), id16(tag, seq, 5), id16(tag, seq, 6)],
        at_ms: base.checked_add(i64::try_from(seq).ok()?)?,
    })
}

fn rec<C>(c: C) -> Recorded<C> {
    Recorded::new(c, ChangeKind::Revocation)
}

/// 0 番のセッションを操作中にして残す認証手段の失効。
fn keeping_credential(fx: &NoticeFixture) -> CredentialRevocation {
    let session = AuthenticatedSession::new(fx.sessions[0].clone(), fx.principal.clone());
    CredentialRevocation::new(
        ActingSessionCondition::new(session, fx.at_ms),
        fx.credential.clone(),
        ActingSessionAfter::Keep,
    )
}

async fn revoke<S: RevocationStore>(
    store: &S,
    fx: &NoticeFixture,
    kind: RevocationTargetKind,
) -> Result<(), StoreError> {
    match kind {
        RevocationTargetKind::Session => {
            let r = SessionRevocation::new(fx.sessions[0].clone(), fx.at_ms);
            store.revoke_session_with_notice(rec(r)).await
        }
        RevocationTargetKind::Principal => {
            let r = PrincipalRevocation::new(fx.principal.clone(), fx.at_ms);
            store.revoke_principal_with_notice(rec(r)).await
        }
        RevocationTargetKind::Credential => {
            let r = keeping_credential(fx);
            store.revoke_credential_with_notice(rec(r)).await
        }
        RevocationTargetKind::AgentRegistration => {
            let r = AgentRegistrationRevocation::new(fx.agent.clone(), fx.at_ms);
            store.revoke_agent_registration_with_notice(rec(r)).await
        }
    }
}

async fn interrupted<S: RevocationInterruptedRevoke>(
    store: &S,
    fx: &NoticeFixture,
    kind: RevocationTargetKind,
    at: RevokeInjection,
) -> Result<(), StoreError> {
    match kind {
        RevocationTargetKind::Session => {
            let r = SessionRevocation::new(fx.sessions[0].clone(), fx.at_ms);
            store
                .revoke_session_with_notice_interrupted(rec(r), at)
                .await
        }
        RevocationTargetKind::Principal => {
            let r = PrincipalRevocation::new(fx.principal.clone(), fx.at_ms);
            store
                .revoke_principal_with_notice_interrupted(rec(r), at)
                .await
        }
        RevocationTargetKind::Credential => {
            let r = keeping_credential(fx);
            store
                .revoke_credential_with_notice_interrupted(rec(r), at)
                .await
        }
        RevocationTargetKind::AgentRegistration => {
            let r = AgentRegistrationRevocation::new(fx.agent.clone(), fx.at_ms);
            store
                .revoke_agent_registration_with_notice_interrupted(rec(r), at)
                .await
        }
    }
}

/// 件数の食い違いを、失効だけ・通知だけのどちらかが分かる文にする（値は出さない）。
fn describe(got: RevocationEffects, want: RevocationEffects) -> String {
    let revoked =
        |e: RevocationEffects| e.sessions_revoked + e.credentials_revoked + e.agents_revoked;
    let shape = if revoked(got) > revoked(want) || (revoked(got) > 0 && got.notices < want.notices)
    {
        "revoked without notice"
    } else if got.notices > want.notices {
        "notice without revoke"
    } else {
        "unexpected rows"
    };
    format!(
        "{shape}: sessions={} credentials={} agents={} notices={} records={}",
        got.sessions_revoked, got.credentials_revoked, got.agents_revoked, got.notices, got.records
    )
}

/// ADB-13（AUDB-62）: 種別 4 × 注入点 3 を各 100 回。注入つきの失効が成功も拒否も返さず、
/// 失効も通知も記録も 0 件のまま残り、続く契約の操作で全部が期待どおり残ること。
fn failure_injection<
    S: RevocationStore + RevocationNoticeSeed + RevocationInterruptedRevoke + RevocationNoticeReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut seq = 0usize;
        for kind in KINDS {
            for at in POINTS {
                for attempt in 0..ATTEMPTS {
                    seq += 1;
                    let label = format!("{kind:?} {at:?} attempt {attempt}");
                    let fx = fixture(TAG_INJECT, BASE_INJECT, seq).ok_or("fixture")?;
                    if store.seed_notice_fixture(&fx).await.is_err() {
                        return Err(format!("{label}: seed failed"));
                    }
                    let read = |what: &'static str| format!("{label}: read back failed ({what})");
                    let before = store
                        .count_revocation_effects(&fx)
                        .await
                        .map_err(|_| read("before"))?;
                    if before != ZERO {
                        return Err(format!("{label}: fixture not clean"));
                    }

                    let r = interrupted(store, &fx, kind, at).await;
                    if r.is_ok() || matches!(r, Err(StoreError::Rejected(_))) {
                        return Err(format!("{label}: injection not effective"));
                    }
                    let left = store
                        .count_revocation_effects(&fx)
                        .await
                        .map_err(|_| read("after injection"))?;
                    if left != ZERO {
                        return Err(format!("{label}: {}", describe(left, ZERO)));
                    }

                    if revoke(store, &fx, kind).await != Ok(()) {
                        return Err(format!("{label}: retry after injection failed"));
                    }
                    let done = store
                        .count_revocation_effects(&fx)
                        .await
                        .map_err(|_| read("after retry"))?;
                    if done != expected(kind) {
                        return Err(format!(
                            "{label}: after retry {}",
                            describe(done, expected(kind))
                        ));
                    }
                }
            }
        }
        Ok(())
    })
}

/// ADB-13（AUDB-62 の正常系）: 種別ごとに 100 回、失効と通知と記録が期待どおり残り、
/// 同じ失効の 2 回目で通知・失効を二重にしないこと（拒否の種別は仮置き。THRT-25）。
fn normal_paths<
    S: RevocationStore + RevocationNoticeSeed + RevocationInterruptedRevoke + RevocationNoticeReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut seq = 0usize;
        for kind in KINDS {
            for attempt in 0..ATTEMPTS {
                seq += 1;
                let label = format!("{kind:?} attempt {attempt}");
                let fx = fixture(TAG_NORMAL, BASE_NORMAL, seq).ok_or("fixture")?;
                if store.seed_notice_fixture(&fx).await.is_err() {
                    return Err(format!("{label}: seed failed"));
                }
                if revoke(store, &fx, kind).await != Ok(()) {
                    return Err(format!("{label}: revoke failed"));
                }
                let read = || format!("{label}: read back failed");
                let first = store
                    .count_revocation_effects(&fx)
                    .await
                    .map_err(|_| read())?;
                if first != expected(kind) {
                    return Err(format!("{label}: {}", describe(first, expected(kind))));
                }

                let again = revoke(store, &fx, kind).await;
                let ok_again = match kind {
                    RevocationTargetKind::Principal => again == Ok(()),
                    _ => again == Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                };
                if !ok_again {
                    return Err(format!("{label}: second revoke result"));
                }
                let second = store
                    .count_revocation_effects(&fx)
                    .await
                    .map_err(|_| read())?;
                // 本人の 2 回目だけ記録の件数が増えてよい（参照実装の現在の振る舞い。AUDB-6）。
                // 拒否の 3 種別は記録も含めて不変（THRT-25・AUDB-62）。
                let unchanged = match kind {
                    RevocationTargetKind::Principal => {
                        RevocationEffects {
                            records: first.records,
                            ..second
                        } == first
                            && second.records >= first.records
                    }
                    _ => second == first,
                };
                if !unchanged {
                    return Err(format!("{label}: second revoke changed rows"));
                }
            }
        }
        Ok(())
    })
}
