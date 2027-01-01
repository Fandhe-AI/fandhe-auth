//! 本人単位の失効が refresh の系列とエージェントの登録を含み、他の本人に及ばないことの契約テスト（TASK-608 3/8。AUDB-47）。
//!
//! 系列と本人の結び付きの持ち方は未決（決める人は利用者）で、公開の型には入れない。結び付けは準備用の trait（[`PrincipalScopeSeed`]）の
//! 実装が持ち、ここは「本人に属する系列の全件が失効し、他の本人の資格情報は 1 件も変わらない」という観測できる結果だけを見る。
//! ケースの id・型の名前はすべて仮称で人の確認待ち。試験の回数は要件の値ではない（AUDB-23）。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-47` の確定にも数えない（ACPT-7）。
//! 失敗の理由は段の名前・本人の番号・件数だけで、ID・セッション値・`jti` を出さない（SECR-23〜27）。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationId, AgentRegistrationRevocation,
    AuthenticatedSession, ChangeKind, CredentialId, CredentialRevocation, NewRefresh, PrincipalId,
    PrincipalRevocation, PrincipalSessionsRevocation, Recorded, RefreshJti, Rejection,
    RevocationStore, SessionId, SessionRevocation, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::fmt;
use std::future::Future;

/// 繰り返す回数（試験の値で要件の値ではない）。
const ATTEMPTS: usize = 20;
const TAG: u8 = 0xB5;
const BASE_MS: i64 = 1_900_000_000_000;
/// 試験の refresh の期限（回転の試験が `now` を置ける十分先）。
const REFRESH_EXP_MS: i64 = 4_000_000_000_000;

/// 本人 2 人（0 = 失効の対象 A、1 = 他の本人 B）の束。欄は private。`Debug` は固定の文字列（SECR-11）。
///
/// 各本人: セッション 2 件・エージェントの登録 1 件・認証手段 1 件。系列はセッション 0・1 と登録に 1 本ずつ（準備用の実装が置く）。
pub struct PrincipalScopeFixture {
    principals: [PrincipalId; 2],
    sessions: [[SessionId; 2]; 2],
    agents: [AgentRegistrationId; 2],
    credentials: [CredentialId; 2],
    client_ids: [Vec<u8>; 2],
    session_clients: [[Vec<u8>; 2]; 2],
    refresh: [[SecretString; 3]; 2],
    at_ms: i64,
}

impl PrincipalScopeFixture {
    /// 本人（0 = A、1 = B）。
    pub fn principal(&self, who: usize) -> &PrincipalId {
        &self.principals[who]
    }
    /// 本人のセッション（0 番と 1 番）。
    pub fn sessions(&self, who: usize) -> &[SessionId; 2] {
        &self.sessions[who]
    }
    /// 本人のエージェントの登録。
    pub fn agent(&self, who: usize) -> &AgentRegistrationId {
        &self.agents[who]
    }
    /// 本人の認証手段。
    pub fn credential(&self, who: usize) -> &CredentialId {
        &self.credentials[who]
    }
    /// 本人の登録のクライアント。
    pub fn client_id(&self, who: usize) -> &[u8] {
        &self.client_ids[who]
    }
    /// 本人のセッション `slot`（0・1）でトークンを交換したクライアント（通知の宛先の準備用）。
    pub fn session_client_id(&self, who: usize, slot: usize) -> &[u8] {
        &self.session_clients[who][slot]
    }
    /// 失効の時刻。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
    /// 本人の系列 `slot`（0・1 = セッション 0・1、2 = 登録）の最初の refresh。呼ぶたびに同じ値の新しい `NewRefresh`。
    pub fn new_refresh(&self, who: usize, slot: usize) -> Option<NewRefresh> {
        let mut jti = vec![TAG, who as u8, slot as u8];
        jti.extend_from_slice(&self.at_ms.to_be_bytes());
        NewRefresh::new(
            RefreshJti::new(jti)?,
            self.refresh[who][slot].clone(),
            REFRESH_EXP_MS,
        )
    }
    /// 提示用に、本人の系列 `slot` の refresh の値の写しを返す（回転の試験用。`expose` は呼び出し側が提示の直前だけ）。
    pub fn refresh_secret(&self, who: usize, slot: usize) -> SecretString {
        self.refresh[who][slot].clone()
    }
}

impl fmt::Debug for PrincipalScopeFixture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrincipalScopeFixture(..)")
    }
}

/// 本人 1 人分の失効の印。`true` が失効済み。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PrincipalScopeMarks {
    /// セッション 0・1。
    pub sessions: [bool; 2],
    /// エージェントの登録。
    pub agent: bool,
    /// 系列 0・1（セッション 0・1 に属する）。系列そのものの失効の印で、セッションの状態から導かない。
    pub session_lineages: [bool; 2],
    /// 登録に属する系列。
    pub agent_lineage: bool,
}

/// 本人 A・B の印（観測用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PrincipalScopeState {
    /// 0 = A、1 = B。
    pub who: [PrincipalScopeMarks; 2],
}

/// 試験の準備専用（仮称）。束と系列を置く。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait PrincipalScopeSeed: Send + Sync {
    /// 束の本人・セッション・登録・認証手段・系列を保存する。系列の持ち主の結び付けは実装が持つ（未決）。
    ///
    /// セッションは `at_ms` とその直後の時刻に、絶対期限と無操作の期限の内に置く。他の端末の失効は残すセッションの
    /// 無操作の期限を見る（`SESS-19`）。
    /// 最後の操作の時刻は `at_ms` 以前に置く。先の時刻に置くと、`SESS-19/expired-keep-lineages` が使う
    /// `at_ms` の 2 時間後でも期限が切れず、正しい実装が不合格になる。
    fn seed_principal_scope(
        &self,
        fixture: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// セッション `slot`（0・1）の失効の印だけを立て、系列は変えない（契約の操作では作れない「持ち主だけ失効済み」の準備。AUDB-47）。
    fn revoke_session_mark_only(
        &self,
        fixture: &PrincipalScopeFixture,
        who: usize,
        slot: usize,
        at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
pub trait PrincipalScopeReadBack: Send + Sync {
    /// 束の失効の印。系列の印は系列そのものの失効を読む（セッションや登録の状態から導かない）。
    fn read_principal_scope(
        &self,
        fixture: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<PrincipalScopeState, StoreError>> + Send;
}

/// 本人単位の失効の系列・登録の範囲のケース表（`AUDB-47`）。
pub fn principal_scope_cases<S: RevocationStore + PrincipalScopeSeed + PrincipalScopeReadBack>()
-> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-47/principal-lineages",
            run: principal_lineages::<S>,
        },
        Case {
            id: "AUDB-47/principal-sessions-lineages",
            run: principal_sessions_lineages::<S>,
        },
        Case {
            id: "AUDB-47/revoked-owner-lineage",
            run: revoked_owner_lineage::<S>,
        },
        Case {
            id: "AUDB-47/revoked-keep-lineage",
            run: revoked_keep_lineage::<S>,
        },
        Case {
            id: "AUDB-47/agent-lineage",
            run: agent_lineage::<S>,
        },
        Case {
            id: "AUDB-47/session-lineage",
            run: session_lineage::<S>,
        },
        Case {
            id: "AUDB-47/credential-lineages",
            run: credential_lineages::<S>,
        },
        Case {
            id: "SESS-19/expired-keep-lineages",
            run: expired_keep_lineages::<S>,
        },
    ]
}

/// 残す行の無操作の期限が切れた呼び出しは、系列も変えずに拒否する。残す行が無い・失効済み・他の本人のものなら、
/// 期限切れでも全件を失効させる（`SESS-19`）。
fn expired_keep_lineages<S: RevocationStore + PrincipalScopeSeed + PrincipalScopeReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    /// 無操作の期限の上限（1 時間）を必ず過ぎる長さ。
    const LATE_MS: i64 = 7_200_000;
    Box::pin(async move {
        for (n, stage) in ["live", "none", "revoked", "other"].into_iter().enumerate() {
            let label = format!("expired-keep-lineages {stage}");
            // 番号は、同じ DB に流す他の表（`principal_notice` の 7001〜 など）と重ねない。
            let fx = setup(store, 11001 + n, &label).await?;
            let late = fx.at_ms() + LATE_MS;
            if stage == "revoked" {
                store
                    .revoke_session_mark_only(&fx, 0, 0, fx.at_ms())
                    .await
                    .map_err(|_| format!("{label}: prepare failed"))?;
            }
            let keep = match stage {
                "none" => None,
                "other" => Some(fx.sessions(1)[0].clone()),
                _ => Some(fx.sessions(0)[0].clone()),
            };
            let r = PrincipalSessionsRevocation::new(fx.principal(0).clone(), keep, late);
            let got = store.revoke_principal_sessions_with_notice(rec(r)).await;
            let (want, marks) = if stage == "live" {
                let refused = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
                (refused, all(false))
            } else {
                let marks = PrincipalScopeMarks {
                    agent: false,
                    agent_lineage: false,
                    ..all(true)
                };
                (Ok(()), marks)
            };
            if got != want {
                return Err(format!("{label}: unexpected result"));
            }
            expect_state(store, &fx, &label, only_a(marks)).await?;
        }
        Ok(())
    })
}

/// 実行時に作るセッション値（SECR-23・SECR-26）。リテラルを書かない。
fn runtime_secret(salt: u64, seq: usize, which: u8) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |s: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(which);
        h.write_usize(seq);
        h.write_u64(salt ^ s);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

fn id16(seq: usize, role: u8, who: u8) -> Vec<u8> {
    let mut v = vec![TAG, role, who, 0];
    v.extend_from_slice(&(seq as u32).to_be_bytes());
    v.extend_from_slice(&[0; 8]);
    v
}

/// 通し番号 `seq` から束を作る（実装固有の確かめが同じ束を使うための口）。
pub fn principal_scope_fixture(seq: usize) -> Option<PrincipalScopeFixture> {
    let sid = |who: u8, n: u8| SessionId::new(runtime_secret(1, seq, who * 4 + n));
    let rf = |who: u8, n: u8| SecretString::new(runtime_secret(2, seq, who * 4 + n));
    Some(PrincipalScopeFixture {
        principals: [
            PrincipalId::new(id16(seq, 1, 0))?,
            PrincipalId::new(id16(seq, 1, 1))?,
        ],
        sessions: [[sid(0, 0)?, sid(0, 1)?], [sid(1, 0)?, sid(1, 1)?]],
        agents: [
            AgentRegistrationId::new(id16(seq, 3, 0))?,
            AgentRegistrationId::new(id16(seq, 3, 1))?,
        ],
        credentials: [
            CredentialId::new(id16(seq, 5, 0))?,
            CredentialId::new(id16(seq, 5, 1))?,
        ],
        client_ids: [id16(seq, 4, 0), id16(seq, 4, 1)],
        session_clients: [
            [id16(seq, 6, 0), id16(seq, 7, 0)],
            [id16(seq, 6, 1), id16(seq, 7, 1)],
        ],
        refresh: [
            [rf(0, 0), rf(0, 1), rf(0, 2)],
            [rf(1, 0), rf(1, 1), rf(1, 2)],
        ],
        at_ms: BASE_MS.checked_add(i64::try_from(seq).ok()?)?,
    })
}

fn rec<C>(c: C) -> Recorded<C> {
    Recorded::new(c, ChangeKind::Revocation)
}

fn all(v: bool) -> PrincipalScopeMarks {
    PrincipalScopeMarks {
        sessions: [v; 2],
        agent: v,
        session_lineages: [v; 2],
        agent_lineage: v,
    }
}

/// 状態の食い違いを、段・本人の番号・欄の名前だけで書く。
fn diff(label: &str, got: PrincipalScopeState, want: PrincipalScopeState) -> Option<String> {
    for who in 0..2 {
        let (g, w) = (got.who[who], want.who[who]);
        if g != w {
            let mut parts = Vec::new();
            if g.sessions != w.sessions {
                parts.push("sessions");
            }
            if g.agent != w.agent {
                parts.push("agent");
            }
            if g.session_lineages != w.session_lineages {
                parts.push("session_lineages");
            }
            if g.agent_lineage != w.agent_lineage {
                parts.push("agent_lineage");
            }
            return Some(format!(
                "{label}: principal {who} differs in {}",
                parts.join(",")
            ));
        }
    }
    None
}

async fn setup<S: PrincipalScopeSeed + PrincipalScopeReadBack>(
    store: &S,
    seq: usize,
    label: &str,
) -> Result<PrincipalScopeFixture, String> {
    let fx = principal_scope_fixture(seq).ok_or("fixture")?;
    store
        .seed_principal_scope(&fx)
        .await
        .map_err(|_| format!("{label}: seed failed"))?;
    let s = store
        .read_principal_scope(&fx)
        .await
        .map_err(|_| format!("{label}: read back failed (before)"))?;
    if let Some(d) = diff(
        &format!("{label}: fixture not clean"),
        s,
        PrincipalScopeState::default(),
    ) {
        return Err(d);
    }
    Ok(fx)
}

async fn expect_state<S: PrincipalScopeReadBack>(
    store: &S,
    fx: &PrincipalScopeFixture,
    label: &str,
    want: PrincipalScopeState,
) -> Result<(), String> {
    let got = store
        .read_principal_scope(fx)
        .await
        .map_err(|_| format!("{label}: read back failed"))?;
    match diff(label, got, want) {
        Some(d) => Err(d),
        None => Ok(()),
    }
}

fn only_a(a: PrincipalScopeMarks) -> PrincipalScopeState {
    PrincipalScopeState {
        who: [a, all(false)],
    }
}

/// 本人単位の失効で、A のセッション・登録・系列の全部が失効し、B は変わらない。2 回目も `Ok` で状態は変わらない。
fn principal_lineages<S: RevocationStore + PrincipalScopeSeed + PrincipalScopeReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("principal-lineages attempt {n}");
            let fx = setup(store, 1 + n, &label).await?;
            let r = PrincipalRevocation::new(fx.principal(0).clone(), fx.at_ms());
            if store.revoke_principal_with_notice(rec(r)).await != Ok(()) {
                return Err(format!("{label}: revoke failed"));
            }
            expect_state(store, &fx, &format!("{label} first"), only_a(all(true))).await?;
            let r = PrincipalRevocation::new(fx.principal(0).clone(), fx.at_ms() + 1);
            if store.revoke_principal_with_notice(rec(r)).await != Ok(()) {
                return Err(format!("{label}: second revoke failed"));
            }
            expect_state(store, &fx, &format!("{label} second"), only_a(all(true))).await?;
        }
        Ok(())
    })
}

/// 全セッションの失効（操作中の 1 件を残す）で、残すセッションの系列と登録の系列は変わらず、ほかのセッションの系列は失効する。
fn principal_sessions_lineages<S: RevocationStore + PrincipalScopeSeed + PrincipalScopeReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("principal-sessions-lineages attempt {n}");
            let fx = setup(store, 1001 + n, &label).await?;
            let r = PrincipalSessionsRevocation::new(
                fx.principal(0).clone(),
                Some(fx.sessions(0)[0].clone()),
                fx.at_ms(),
            );
            if store.revoke_principal_sessions_with_notice(rec(r)).await != Ok(()) {
                return Err(format!("{label}: revoke failed"));
            }
            let a = PrincipalScopeMarks {
                sessions: [false, true],
                agent: false,
                session_lineages: [false, true],
                agent_lineage: false,
            };
            expect_state(store, &fx, &label, only_a(a)).await?;
        }
        Ok(())
    })
}

/// 持ち主のセッションだけが先に失効していて系列が未失効でも、本人単位の失効が系列を取りこぼさない。
fn revoked_owner_lineage<S: RevocationStore + PrincipalScopeSeed + PrincipalScopeReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("revoked-owner-lineage attempt {n}");
            let fx = setup(store, 2001 + n, &label).await?;
            store
                .revoke_session_mark_only(&fx, 0, 1, fx.at_ms())
                .await
                .map_err(|_| format!("{label}: prepare failed"))?;
            let pre = PrincipalScopeMarks {
                sessions: [false, true],
                ..PrincipalScopeMarks::default()
            };
            expect_state(store, &fx, &format!("{label} pre"), only_a(pre)).await?;
            let r = PrincipalRevocation::new(fx.principal(0).clone(), fx.at_ms() + 1);
            if store.revoke_principal_with_notice(rec(r)).await != Ok(()) {
                return Err(format!("{label}: revoke failed"));
            }
            expect_state(store, &fx, &label, only_a(all(true))).await?;
        }
        Ok(())
    })
}

/// 残すセッションだけが先に失効していて系列が未失効なら、それは残す対象にならず、その系列も失効する。
fn revoked_keep_lineage<S: RevocationStore + PrincipalScopeSeed + PrincipalScopeReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("revoked-keep-lineage attempt {n}");
            let fx = setup(store, 3001 + n, &label).await?;
            store
                .revoke_session_mark_only(&fx, 0, 0, fx.at_ms())
                .await
                .map_err(|_| format!("{label}: prepare failed"))?;
            let pre = PrincipalScopeMarks {
                sessions: [true, false],
                ..PrincipalScopeMarks::default()
            };
            expect_state(store, &fx, &format!("{label} pre"), only_a(pre)).await?;
            let r = PrincipalSessionsRevocation::new(
                fx.principal(0).clone(),
                Some(fx.sessions(0)[0].clone()),
                fx.at_ms() + 1,
            );
            if store.revoke_principal_sessions_with_notice(rec(r)).await != Ok(()) {
                return Err(format!("{label}: revoke failed"));
            }
            let a = PrincipalScopeMarks {
                sessions: [true, true],
                agent: false,
                session_lineages: [true, true],
                agent_lineage: false,
            };
            expect_state(store, &fx, &label, only_a(a)).await?;
        }
        Ok(())
    })
}

/// 登録 1 件の失効で、その登録の系列も失効し、本人のセッション・その系列と他の本人は変わらない。
fn agent_lineage<S: RevocationStore + PrincipalScopeSeed + PrincipalScopeReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("agent-lineage attempt {n}");
            let fx = setup(store, 4001 + n, &label).await?;
            let r = AgentRegistrationRevocation::new(fx.agent(0).clone(), fx.at_ms());
            if store.revoke_agent_registration_with_notice(rec(r)).await != Ok(()) {
                return Err(format!("{label}: revoke failed"));
            }
            let a = PrincipalScopeMarks {
                sessions: [false, false],
                agent: true,
                session_lineages: [false, false],
                agent_lineage: true,
            };
            expect_state(store, &fx, &label, only_a(a)).await?;
        }
        Ok(())
    })
}

/// セッション 1 件の失効で、そのセッションの系列も失効し、同じ本人のほかのセッション・登録・他の本人は変わらない。
fn session_lineage<S: RevocationStore + PrincipalScopeSeed + PrincipalScopeReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("session-lineage attempt {n}");
            let fx = setup(store, 5001 + n, &label).await?;
            let s = SessionRevocation::new(fx.sessions(0)[1].clone(), fx.at_ms());
            if store.revoke_session_with_notice(rec(s)).await != Ok(()) {
                return Err(format!("{label}: revoke failed"));
            }
            let a = PrincipalScopeMarks {
                sessions: [false, true],
                agent: false,
                session_lineages: [false, true],
                agent_lineage: false,
            };
            expect_state(store, &fx, &label, only_a(a)).await?;
        }
        Ok(())
    })
}

/// 認証手段の失効で、`keep_session` 以外のセッションとその系列が失効し、`keep_session` の系列・登録・他の本人は変わらない。
fn credential_lineages<S: RevocationStore + PrincipalScopeSeed + PrincipalScopeReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("credential-lineages attempt {n}");
            let fx = setup(store, 6001 + n, &label).await?;
            let session =
                AuthenticatedSession::new(fx.sessions(0)[0].clone(), fx.principal(0).clone());
            let r = CredentialRevocation::new(
                ActingSessionCondition::new(session, fx.at_ms()),
                fx.credential(0).clone(),
                ActingSessionAfter::Keep,
            );
            if store.revoke_credential_with_notice(rec(r)).await != Ok(()) {
                return Err(format!("{label}: revoke failed"));
            }
            let a = PrincipalScopeMarks {
                sessions: [false, true],
                agent: false,
                session_lineages: [false, true],
                agent_lineage: false,
            };
            expect_state(store, &fx, &label, only_a(a)).await?;
        }
        Ok(())
    })
}
