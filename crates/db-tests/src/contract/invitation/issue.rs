//! 招待の発行の契約ケース（TASK-245 1/8。LIFE-7・SESS-38・IDLK-26）。
//!
//! 発行は操作中のセッションの条件と登録済みの連絡先との重複（`LIFE-18`）を書き込みの中で確かめる。
//! 連絡先の無い発行は型で作れないのでケースを持たない。
//! 保存の形（ハッシュだけ）は読み返しの口では見えないので、DB ごとのダンプの走査が見る。
//! 同じ値の同時発行、記録の書き込みの失敗の注入、発行の途中の失効の割り込みは見る（AUDB-2・HOST-11・SESS-38）。
//! 見ないもの: 口の実装が失効を正しい位置に挟まない実装（口が契約の操作を呼ばずに拒否を返す形を含む）は検知しない。
//! 確認のロックを書き込みの前に手放す保存先で、失効を確認より前に始める口も、確認と書き込みの分割を見逃す。
//! 接続が 1 本の保存先では同時発行が直列になり、重複の確認と書き込みを分けた実装を検知しない。
//! 注入の口が何もせず `Unknown` を返しても、失敗の注入のケースは通る。
//! 発行の記録の件数の読み返しは種別を分けないので、件数が同じままの種別の取り違えは、role の表（[`issue_role_cases`]。
//! 本人の読み返しで role と 2 つの発行の種別を見る）の外では検知しない。
//! 作成時刻が発行の時刻より後のセッションは、操作中の条件が見ないので確かめない。
//! このケースの合格で原子性を確かめたと読まない。
//! 発行の表と連絡先の表は、どのケースも一般と管理者の両方の役割で流す（失敗の理由の先頭が役割の名前）。
//! 消費の途中の失敗は、発行で両方の役割の招待を置いて注入する（`AUDB-2/redeem-injection`）。親の module の表の
//! 準備は役割を指定できないので、再招待・再送の表は管理者の招待では流れない。
//! 参照実装・偽の実装の合格は、組込み先の合格にも `LIFE-7`・`SESS-38` の確定にも数えない（ACPT-7）。
//! 失敗の理由は段の名前だけで、ID・招待の値・連絡先を出さない（SECR-23〜27）。

use super::issuer::InvitationIssuerSeed;
use super::{
    InvitationInterruptedRedeem, InvitationReadBack, NONE, ONE, POINTS_ALL, RedemptionEffects,
};
use crate::contract::acting_idle::{acting_in_scene, idle_scenes};
use crate::contract::principal::PrincipalSeed;
use crate::contract::principal::profile::PrincipalProfileReadBack;
use crate::contract::session::{
    SessionRecoveryScopeSeed, SessionValueHashSource, assign_standard_scope, seed_recovery_scope,
};
use crate::contract::{StoreFuture, join_all, save_retrying};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, Contact, ContactRegistration,
    CredentialId, InvitationHandle, InvitationIssuance, InvitationRedemption, InvitationStore,
    PhoneOnlyInvitation, PresentedInvitation, PresentedSession, PrincipalId, PrincipalRole,
    PrincipalStore, Recorded, RegistrationBinding, Rejection, SessionId, SessionLineageId,
    SessionRecord, SessionRenewal, SessionRevocation, SessionStore, StoreError, WebauthnStateId,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;

/// このケース表の ID の先頭の印。
const TAG: u8 = 0xBE;
/// セッションの作成時刻・発行の時刻・セッションの絶対期限・招待の期限。
pub(super) const CREATED: i64 = 1_000;
pub(super) const NOW: i64 = 2_000;
pub(super) const SESSION_EXPIRES: i64 = 10_000;
pub(super) const EXPIRES: i64 = 1_000_000;
/// 同じ値を同時に出す本数と、繰り返す試行の回数。
const PARALLEL: usize = 64;
pub(super) const ATTEMPTS: usize = 20;

/// 発行のケースを流す役割。失敗の理由の先頭に名前を付ける。
/// `bit` は本人・credential の番号に立てて、役割の間で識別子を分ける。
#[derive(Clone, Copy)]
struct Role {
    role: PrincipalRole,
    name: &'static str,
    bit: u8,
}

/// どの条件も役割によらないので、発行の 2 表は両方の役割で流す（`LIFE-10`）。
const ROLES: [Role; 2] = [
    Role {
        role: PrincipalRole::Member,
        name: "member",
        bit: 0,
    },
    Role {
        role: PrincipalRole::Administrator,
        name: "administrator",
        bit: 0x80,
    },
];

impl Role {
    fn kind(self) -> ChangeKind {
        match self.role {
            PrincipalRole::Administrator => ChangeKind::AdministratorInvitationIssuance,
            _ => ChangeKind::Issuance,
        }
    }

    /// 入力にこの役割を指定する。一般は指定せず既定を使う。
    fn assign(self, one: InvitationIssuance) -> InvitationIssuance {
        match self.role {
            PrincipalRole::Member => one,
            role => one.with_role(role),
        }
    }

    /// この役割の入力に、役割に対応する記録の種別を添える。
    fn recorded(self, one: InvitationIssuance) -> Recorded<InvitationIssuance> {
        Recorded::new(self.assign(one), self.kind())
    }

    fn principal(self, case: u8, who: u8) -> Result<PrincipalId, String> {
        principal(case, who | self.bit)
    }
}

/// `$run` を両方の役割で順に流すケースの入口を作る。
macro_rules! for_roles {
    ($(#[$doc:meta])* $name:ident, $run:ident, [$($bound:path),+]) => {
        $(#[$doc])*
        fn $name<S>(store: &S) -> CaseFuture<'_>
        where
            S: $($bound +)+,
        {
            Box::pin(async move {
                for role in ROLES {
                    $run(store, role)
                        .await
                        .map_err(|e| format!("{}: {e}", role.name))?;
                }
                Ok(())
            })
        }
    };
}

/// 発行の観測専用の読み返し（仮称）。既定の実装は置かない（HOST-23）。
pub trait InvitationIssueReadBack: Send + Sync {
    /// 招待の操作の記録のうち、指定した本人を対象にする件数。
    fn count_issuer_records(
        &self,
        issuer: &PrincipalId,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;

    /// 指定した値の招待の行の件数。消費済みの行も数える（消費で行を消す保存先では 0 件）。
    fn count_invitation_rows(
        &self,
        invitation: &PresentedInvitation,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// 試験専用の、記録の書き込みで失敗させる発行（仮称）。既定の実装は置かない（HOST-23）。
pub trait InvitationInterruptedIssue: Send + Sync {
    /// 契約の操作と同じ原子的な単位で招待の行を書き、記録の書き込みで失敗させる。成功を返さない。
    fn issue_invitation_interrupted(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 割り込ませた失効と書き込みの順と、書き込みの結果（仮称）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterleavedWrite {
    /// 失効が書き込みの確定より前に確定した。`false` は割り込ませられなかったことで、ケースは不合格にする
    /// （発行者の変化を割り込ませる発行だけは、書いた招待が使えないことを見て判定する）。
    pub revocation_committed_first: bool,
    /// 書き込みの操作の結果。
    pub outcome: Result<(), StoreError>,
}

/// 試験専用の、書き込みの途中に操作中のセッションの失効を割り込ませる口（仮称）。既定の実装は置かない（HOST-23）。
pub trait InvitationInterleavedRevocation: Send + Sync {
    /// 契約の書き込みの操作を呼び、呼び出しの後・書き込みの確定の前に、操作中のセッションの失効を確定させる。
    ///
    /// 保存先が許す限り遅い位置（条件を確認した後、書き込みの前）に挟む。確認の時点で行をロックする保存先では、
    /// 失効を先に始め、書き込みが待ちに入ったことを確かめてから確定する（時間の当て推量にしない）。
    /// ただし、確認で取ったロックを書き込みの確定まで持たない保存先では、ロックを手放した後・書き込みの前に挟む
    /// （先に始めた失効では、待った後の確認が拒否するので、確認と書き込みの分割が見えない）。
    /// 失効が書き込みの後に並んだときは `revocation_committed_first` を `false` にする。準備の失敗は外側の `Err`。
    fn issue_invitation_with_interleaved_revocation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send;
}

/// 発行のケース表。
pub fn issue_cases<
    S: InvitationStore
        + InvitationIssueReadBack
        + InvitationInterruptedIssue
        + InvitationInterleavedRevocation
        + InvitationInterruptedRedeem
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed
        + SessionRecoveryScopeSeed,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-7/issue-then-redeem",
            run: issue_then_redeem::<S>,
        },
        Case {
            id: "SESS-38/issue-condition",
            run: condition_refused::<S>,
        },
        Case {
            id: "SESS-38/issue-condition-before-duplicate",
            run: condition_before_duplicate::<S>,
        },
        Case {
            id: "LIFE-7/issue-no-overwrite",
            run: no_overwrite::<S>,
        },
        Case {
            id: "SESS-38/issue-after-session-renewal",
            run: after_renewal::<S>,
        },
        Case {
            id: "HOST-12/issue-bad-kinds",
            run: bad_kinds_leave_nothing::<S>,
        },
        Case {
            id: "HOST-11/issue-two-records",
            run: two_records::<S>,
        },
        Case {
            id: "AUDB-2/issue-injection",
            run: interrupted_leaves_nothing::<S>,
        },
        Case {
            id: "AUDB-2/redeem-injection",
            run: redeem_injection::<S>,
        },
        Case {
            id: "AUDB-2/issue-concurrent",
            run: concurrent_same_value::<S>,
        },
        Case {
            id: "SESS-38/issue-interleaved-revocation",
            run: interleaved_revocation::<S>,
        },
        Case {
            id: "SESS-19/issue-acting-idle",
            run: acting_idle::<S>,
        },
    ]
}

/// 発行の連絡先のケース表（`LIFE-18`）。
///
/// 重複の相手の本人は、招待の「発行 → 消費」で作る形と、招待を経ずに連絡先を保存する形
/// （[`PrincipalSeed`] と [`PrincipalStore::register_principal_contact`]）の両方を置く。
/// 未消費の招待どうしの重複をどう扱うかは見ない（未決。決める人は利用者）。
pub fn issue_contact_cases<
    S: InvitationStore
        + InvitationIssueReadBack
        + InvitationReadBack
        + PrincipalStore
        + PrincipalSeed
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-18/issue-registered-contact",
            run: registered_contact::<S>,
        },
        Case {
            id: "LIFE-18/issue-condition-before-contact",
            run: condition_before_contact::<S>,
        },
        Case {
            id: "LIFE-18/issue-registered-without-invitation",
            run: registered_without_invitation::<S>,
        },
        Case {
            id: "LIFE-18/issue-registered-phone",
            run: registered_phone::<S>,
        },
    ]
}

/// 招待の role のケース表（`LIFE-10`・`HOST-12`。ID は仮称）。
///
/// 完了の後の本人の role と、発行者を対象にした 2 つの発行の種別の件数を、本人の読み返しで見る。
/// 認可に問う操作は見ない（本体の発行の入口の担当）。
pub fn issue_role_cases<
    S: InvitationStore
        + InvitationIssueReadBack
        + PrincipalProfileReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-10/issue-default-role-is-member",
            run: default_role_is_member::<S>,
        },
        Case {
            id: "LIFE-10/issue-administrator-role",
            run: administrator_role::<S>,
        },
        Case {
            id: "LIFE-10/roles-do-not-mix",
            run: roles_do_not_mix::<S>,
        },
        Case {
            id: "HOST-12/issue-role-kind-mismatch",
            run: role_kind_mismatch::<S>,
        },
    ]
}

fn issuance_kind(role: PrincipalRole) -> Result<ChangeKind, String> {
    match role {
        PrincipalRole::Member => Ok(ChangeKind::Issuance),
        PrincipalRole::Administrator => Ok(ChangeKind::AdministratorInvitationIssuance),
        _ => Err("unknown role".to_owned()),
    }
}

/// `role` の招待を、`kinds` の記録を添えて 1 回発行する。`Member` は指定せず既定を使う。
async fn issue_role<S: InvitationStore>(
    store: &S,
    admin: &IssuerSession,
    value: &SecretString,
    role: PrincipalRole,
    kinds: &[ChangeKind],
) -> Result<Result<(), StoreError>, String> {
    let address = contact()?;
    let mut one = issuance(&admin.id, &admin.who, NOW, value, &address, EXPIRES)?;
    if role != PrincipalRole::Member {
        one = one.with_role(role);
    }
    let (first, rest) = kinds.split_first().ok_or("kinds")?;
    let recorded = rest
        .iter()
        .fold(Recorded::new(one, *first), |r, k| r.with_kind(*k));
    Ok(store.issue_invitation(recorded).await)
}

/// 発行者を対象にした（一般の発行, 管理者の発行）の記録の件数。
async fn issuance_kind_counts<S: PrincipalProfileReadBack>(
    store: &S,
    who: &PrincipalId,
) -> Result<(usize, usize), String> {
    let rows = store
        .principal_profile(who)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    let count = |kind| rows.records.iter().filter(|k| **k == kind).count();
    Ok((
        count(ChangeKind::Issuance),
        count(ChangeKind::AdministratorInvitationIssuance),
    ))
}

/// 正しい組で発行し、役割に対応する種別だけが 1 件増えたことを確かめて、招待の値を返す。
async fn issued<S: InvitationStore + PrincipalProfileReadBack>(
    store: &S,
    admin: &IssuerSession,
    role: PrincipalRole,
) -> Result<SecretString, String> {
    let value = secret();
    let before = issuance_kind_counts(store, &admin.who).await?;
    let kind = issuance_kind(role)?;
    if issue_role(store, admin, &value, role, &[kind]).await? != Ok(()) {
        return Err("issue: not ok".to_owned());
    }
    let want = match role {
        PrincipalRole::Member => (before.0 + 1, before.1),
        _ => (before.0, before.1 + 1),
    };
    if issuance_kind_counts(store, &admin.who).await? != want {
        return Err("issue: record kind".to_owned());
    }
    Ok(value)
}

/// 消費して、作られた本人の role が `want` だけであることを確かめる。
async fn redeemed_as<S: InvitationStore + PrincipalProfileReadBack>(
    store: &S,
    case: u8,
    n: u8,
    value: &SecretString,
    want: PrincipalRole,
) -> Result<(), String> {
    if redeem(store, case, n, value, NOW).await? != Ok(()) {
        return Err("redeem: not ok".to_owned());
    }
    let created = PrincipalId::new(vec![TAG, case, n, 1]).ok_or("principal")?;
    let rows = store
        .principal_profile(&created)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    if rows.roles != [want] {
        return Err("redeem: role".to_owned());
    }
    if rows.records != [ChangeKind::PrincipalCreation] {
        return Err("redeem: creation record".to_owned());
    }
    Ok(())
}

fn default_role_is_member<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + PrincipalProfileReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    Box::pin(async move {
        let admin = login(store, principal(20, 1)?).await?;
        let value = issued(store, &admin, PrincipalRole::Member).await?;
        redeemed_as(store, 20, 1, &value, PrincipalRole::Member).await
    })
}

fn administrator_role<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + PrincipalProfileReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    Box::pin(async move {
        let admin = login(store, principal(21, 1)?).await?;
        let value = issued(store, &admin, PrincipalRole::Administrator).await?;
        redeemed_as(store, 21, 1, &value, PrincipalRole::Administrator).await
    })
}

/// 発行と逆の順に消費する。両方の並びで行い、直前の発行の role を使う実装を落とす。
fn roles_do_not_mix<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + PrincipalProfileReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    Box::pin(async move {
        use PrincipalRole::{Administrator, Member};
        let admin = login(store, principal(22, 1)?).await?;
        for (n, first, second) in [(1u8, Administrator, Member), (3, Member, Administrator)] {
            let a = issued(store, &admin, first).await?;
            let b = issued(store, &admin, second).await?;
            redeemed_as(store, 22, n + 1, &b, second).await?;
            redeemed_as(store, 22, n, &a, first).await?;
        }
        Ok(())
    })
}

/// role と記録の種別が合わない発行は、行も記録も残さない。
fn role_kind_mismatch<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + PrincipalProfileReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    Box::pin(async move {
        use ChangeKind::{AdministratorInvitationIssuance as Admin, Issuance};
        use PrincipalRole::{Administrator, Member};
        let admin = login(store, principal(23, 1)?).await?;
        for (stage, role, kinds) in [
            ("member as administrator", Member, &[Admin][..]),
            ("administrator as member", Administrator, &[Issuance][..]),
            ("member with both", Member, &[Issuance, Admin][..]),
            (
                "administrator with both",
                Administrator,
                &[Admin, Issuance][..],
            ),
        ] {
            let value = secret();
            let before = counts(store, &admin.who, &value).await?;
            let got = issue_role(store, &admin, &value, role, kinds).await?;
            if got != Err(StoreError::Unknown) {
                return Err(format!("{stage}: not unknown"));
            }
            if counts(store, &admin.who, &value).await? != (before.0, 0) {
                return Err(format!("{stage}: something written"));
            }
        }
        // 陽性対照: 正しい組は通る。
        issued(store, &admin, Member).await?;
        issued(store, &admin, Administrator).await?;
        Ok(())
    })
}

/// 実行ごとに変わる値（SECR-23・SECR-26）。リテラルを書かない。
pub(in crate::contract) fn random_hex() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(salt);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

/// 招待の値の形（43 文字）の値。末尾の `A` は余りのビットが 0 の正準な形。
pub(in crate::contract) fn secret() -> SecretString {
    SecretString::new(format!("{}{}A", random_hex(), &random_hex()[..10]))
}

pub(in crate::contract) fn presented(value: &SecretString) -> Result<PresentedInvitation, String> {
    PresentedInvitation::new(value.clone()).ok_or_else(|| "invitation".to_owned())
}

/// 予約済みの無効なドメインの、実行ごとに変わる連絡先。
pub(in crate::contract) fn contact() -> Result<Contact, String> {
    Contact::new(format!("u{}@example.invalid", random_hex())).ok_or_else(|| "contact".to_owned())
}

pub(super) fn principal(case: u8, who: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![TAG, case, who]).ok_or_else(|| "principal".to_owned())
}

/// ログインした本人の行。
pub(super) struct IssuerSession {
    pub(super) value: PresentedSession,
    pub(super) id: SessionId,
    pub(super) who: PrincipalId,
}

pub(super) async fn insert<S: SessionStore + SessionValueHashSource + InvitationIssuerSeed>(
    store: &S,
    who: PrincipalId,
    expires_at_ms: i64,
) -> Result<IssuerSession, String> {
    let value = PresentedSession::new(secret()).ok_or("presented")?;
    let lineage = SessionLineageId::new(random_hex().into_bytes()).ok_or("lineage")?;
    let record = SessionRecord::at_login(
        lineage,
        who.clone(),
        store.session_value_hash(&value),
        CREATED,
        expires_at_ms,
        crate::contract::SEED_IDLE_TIMEOUT,
        CREATED,
    )
    .map_err(|_| "session record".to_string())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup: insert not ok".to_owned())?;
    let id = match store.authenticate_session(&value, CREATED).await {
        Ok(Some(a)) => a.session().clone(),
        _ => return Err("setup: authenticate not ok".to_owned()),
    };
    Ok(IssuerSession { value, id, who })
}

/// 招待を指す識別子。16 進の文字は base64url の字種で、末尾の `A` は余りのビットが 0 の正準な形。
pub(super) fn handle() -> Result<InvitationHandle, String> {
    InvitationHandle::new(format!("{}A", &random_hex()[..21])).ok_or_else(|| "handle".to_owned())
}

/// 通常のスコープの行を作る。本人は有効な管理者にする（発行した招待を消費できる）。
async fn login<S: SessionStore + SessionValueHashSource + InvitationIssuerSeed>(
    store: &S,
    who: PrincipalId,
) -> Result<IssuerSession, String> {
    login_until(store, who, SESSION_EXPIRES).await
}

pub(super) async fn login_until<S: SessionStore + SessionValueHashSource + InvitationIssuerSeed>(
    store: &S,
    who: PrincipalId,
    expires_at_ms: i64,
) -> Result<IssuerSession, String> {
    store
        .seed_issuer(&who)
        .await
        .map_err(|_| "setup: issuer not ok".to_owned())?;
    let login = insert(store, who, expires_at_ms).await?;
    assign_standard_scope(store, &login.value, CREATED).await?;
    Ok(login)
}

/// ほかの表が使う、ログイン済みの発行者を用意する口。
pub(super) async fn prepare_admin<S>(store: &S, who: PrincipalId) -> Result<IssuerSession, String>
where
    S: SessionStore + SessionValueHashSource + InvitationIssuerSeed,
{
    login(store, who).await
}

pub(super) fn issuance(
    session: &SessionId,
    who: &PrincipalId,
    at_ms: i64,
    value: &SecretString,
    contact: &Contact,
    expires_at_ms: i64,
) -> Result<InvitationIssuance, String> {
    let acting = ActingSessionCondition::new(
        AuthenticatedSession::new(session.clone(), who.clone()),
        at_ms,
    );
    Ok(
        InvitationIssuance::new(acting, presented(value)?, contact.clone(), expires_at_ms)
            .ok_or("issuance")?
            .with_handle(handle()?),
    )
}

/// 発行を 1 回呼ぶ。外側の `Err` は準備の失敗。
#[allow(clippy::too_many_arguments)]
async fn issue<S: InvitationStore>(
    store: &S,
    role: Role,
    session: &SessionId,
    who: &PrincipalId,
    at_ms: i64,
    value: &SecretString,
    contact: &Contact,
    expires_at_ms: i64,
) -> Result<Result<(), StoreError>, String> {
    let issuance = issuance(session, who, at_ms, value, contact, expires_at_ms)?;
    Ok(store.issue_invitation(role.recorded(issuance)).await)
}

pub(super) async fn counts<S: InvitationIssueReadBack>(
    store: &S,
    who: &PrincipalId,
    value: &SecretString,
) -> Result<(usize, usize), String> {
    let records = store
        .count_issuer_records(who)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    let rows = store
        .count_invitation_rows(&presented(value)?)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    Ok((records, rows))
}

/// 消費で作る本人。
pub(super) fn redeemed_principal(case: u8, n: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![TAG, case, n, 1]).ok_or_else(|| "principal".to_owned())
}

pub(super) async fn effects_of<S: InvitationReadBack>(
    store: &S,
    principals: &[PrincipalId],
) -> Result<RedemptionEffects, String> {
    store
        .count_redemption_effects(principals)
        .await
        .map_err(|_| "read back failed".to_owned())
}

/// 理由に出す件数だけの要約。
fn summary(e: RedemptionEffects) -> String {
    format!(
        "principals={} credentials={} records={} contacts={} roles={} attempts={}",
        e.principals, e.credentials, e.records, e.contacts, e.roles, e.attempts
    )
}

/// 成立しなかった消費の本人に、何も残っていないこと。
pub(super) async fn nothing_created<S: InvitationReadBack>(
    store: &S,
    case: u8,
    n: u8,
    stage: &str,
) -> Result<(), String> {
    let left = effects_of(store, &[redeemed_principal(case, n)?]).await?;
    if left != NONE {
        return Err(format!("{stage}: {}", summary(left)));
    }
    Ok(())
}

/// 消費の入力。結び付けの値は呼ぶたびに変わる。
pub(super) fn redemption(
    case: u8,
    n: u8,
    value: &SecretString,
) -> Result<InvitationRedemption, String> {
    let id = |kind: u8| vec![TAG, case, n, kind];
    Ok(InvitationRedemption::new(
        presented(value)?,
        redeemed_principal(case, n)?,
        CredentialId::new(id(2)).ok_or("credential")?,
        WebauthnStateId::new(id(3)).ok_or("state")?,
        RegistrationBinding::new(secret()).ok_or("binding")?,
    ))
}

/// 発行した招待を消費する。`n` は作る本人を分ける番号。
pub(super) async fn redeem<S: InvitationStore>(
    store: &S,
    case: u8,
    n: u8,
    value: &SecretString,
    now_ms: i64,
) -> Result<Result<(), StoreError>, String> {
    let redemption = redemption(case, n, value)?;
    Ok(store
        .redeem_invitation(
            Recorded::new(redemption, ChangeKind::PrincipalCreation),
            now_ms,
        )
        .await)
}

pub(super) fn refused(kind: Rejection) -> Result<(), StoreError> {
    Err(StoreError::Rejected(kind))
}

for_roles!(
    issue_then_redeem,
    issue_then_redeem_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        InvitationReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn issue_then_redeem_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(0, 1)?).await?;
    let (value, address) = (secret(), contact()?);
    let before = counts(store, &admin.who, &value).await?;
    if issue(
        store, role, &admin.id, &admin.who, NOW, &value, &address, EXPIRES,
    )
    .await?
        != Ok(())
    {
        return Err("issue: not ok".to_owned());
    }
    let after = counts(store, &admin.who, &value).await?;
    if after != (before.0 + 1, 1) {
        return Err(format!("issue: records={} rows={}", after.0, after.1));
    }
    if redeem(store, 0, 1 | role.bit, &value, EXPIRES - 1).await? != Ok(()) {
        return Err("redeem: not ok".to_owned());
    }
    let created = PrincipalId::new(vec![TAG, 0, 1 | role.bit, 1]).ok_or("principal")?;
    let effects = effects_of(store, std::slice::from_ref(&created)).await?;
    if effects != ONE {
        return Err(format!("redeem: {}", summary(effects)));
    }
    if redeem(store, 0, 2 | role.bit, &value, NOW).await? != refused(Rejection::AlreadyConsumed) {
        return Err("replay: not refused".to_owned());
    }
    nothing_created(store, 0, 2 | role.bit, "replay").await?;
    let late = secret();
    if issue(
        store,
        role,
        &admin.id,
        &admin.who,
        NOW,
        &late,
        &contact()?,
        EXPIRES,
    )
    .await?
        != Ok(())
    {
        return Err("second issue: not ok".to_owned());
    }
    if redeem(store, 0, 3 | role.bit, &late, EXPIRES).await? != refused(Rejection::Expired) {
        return Err("at expiry: not expired".to_owned());
    }
    nothing_created(store, 0, 3 | role.bit, "at expiry").await?;
    // 同じ招待の同時の消費は、成功がちょうど 1 件（LIFE-7・AUDB-15）。
    let raced = secret();
    if issue(
        store,
        role,
        &admin.id,
        &admin.who,
        NOW,
        &raced,
        &contact()?,
        EXPIRES,
    )
    .await?
        != Ok(())
    {
        return Err("third issue: not ok".to_owned());
    }
    type Redeemed<'a> =
        std::pin::Pin<Box<dyn Future<Output = Result<Result<(), StoreError>, String>> + Send + 'a>>;
    let mut futs: Vec<Redeemed<'_>> = Vec::with_capacity(PARALLEL);
    let mut all = Vec::with_capacity(PARALLEL);
    for n in 0..PARALLEL {
        let n = u8::try_from(n).map_err(|_| "worker")?;
        all.push(redeemed_principal(14, n | role.bit)?);
        futs.push(Box::pin(redeem(store, 14, n | role.bit, &raced, NOW)));
    }
    let results = join_all(futs).await;
    let mut ok = 0;
    let mut consumed = 0;
    for result in results {
        match result? {
            Ok(()) => ok += 1,
            got if got == refused(Rejection::AlreadyConsumed) => consumed += 1,
            _ => {}
        }
    }
    if (ok, consumed) != (1, PARALLEL - 1) {
        return Err(format!(
            "concurrent redeem: ok={ok} already_consumed={consumed} of {PARALLEL}"
        ));
    }
    let made = effects_of(store, &all).await?;
    if made != ONE {
        return Err(format!("concurrent redeem: {}", summary(made)));
    }
    Ok(())
}

for_roles!(
    condition_refused,
    condition_refused_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed,
        SessionRecoveryScopeSeed
    ]
);

async fn condition_refused_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed
        + SessionRecoveryScopeSeed,
{
    // 失効・期限切れ・復旧・スコープ無しの各本人は、別の有効なセッションも持つ（本人と ID を別々に見る実装を落とす）。
    let revoked = login(store, role.principal(1, 1)?).await?;
    login(store, revoked.who.clone()).await?;
    let revocation = SessionRevocation::new(revoked.id.clone(), CREATED);
    store
        .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
        .await
        .map_err(|_| "setup: revoke not ok".to_owned())?;
    // 絶対期限が発行の時刻と同じ行は、期限切れ。
    let expired = login_until(store, role.principal(1, 2)?, NOW).await?;
    login(store, expired.who.clone()).await?;
    let recovery = insert(store, role.principal(1, 3)?, SESSION_EXPIRES).await?;
    login(store, recovery.who.clone()).await?;
    seed_recovery_scope(store, &recovery.id, CREATED).await?;
    let unscoped = insert(store, role.principal(1, 4)?, SESSION_EXPIRES).await?;
    login(store, unscoped.who.clone()).await?;
    let valid = login(store, role.principal(1, 5)?).await?;
    let other = login(store, role.principal(1, 6)?).await?.who;
    let unknown = SessionId::new(random_hex()).ok_or("session")?;

    let cases = [
        ("revoked", &revoked.id, &revoked.who),
        ("expired", &expired.id, &expired.who),
        ("recovery scope", &recovery.id, &recovery.who),
        ("no scope", &unscoped.id, &unscoped.who),
        ("other principal", &valid.id, &other),
        ("unknown session", &unknown, &valid.who),
    ];
    for (stage, id, who) in cases {
        let value = secret();
        let before = counts(store, who, &value).await?;
        let got = issue(store, role, id, who, NOW, &value, &contact()?, EXPIRES).await?;
        if got != refused(Rejection::AlreadyConsumed) {
            return Err(format!("{stage}: not refused uniformly"));
        }
        if counts(store, who, &value).await? != (before.0, 0) {
            return Err(format!("{stage}: something changed"));
        }
    }
    // 陽性対照: 有効なセッションなら通る。
    let value = secret();
    let got = issue(
        store,
        role,
        &valid.id,
        &valid.who,
        NOW,
        &value,
        &contact()?,
        EXPIRES,
    )
    .await?;
    if got != Ok(()) {
        return Err("control: not ok".to_owned());
    }
    Ok(())
}

for_roles!(
    condition_before_duplicate,
    condition_before_duplicate_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn condition_before_duplicate_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(2, 1)?).await?;
    let value = secret();
    if issue(
        store,
        role,
        &admin.id,
        &admin.who,
        NOW,
        &value,
        &contact()?,
        EXPIRES,
    )
    .await?
        != Ok(())
    {
        return Err("issue: not ok".to_owned());
    }
    let revocation = SessionRevocation::new(admin.id.clone(), NOW);
    store
        .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
        .await
        .map_err(|_| "setup: revoke not ok".to_owned())?;
    let got = issue(
        store,
        role,
        &admin.id,
        &admin.who,
        NOW,
        &value,
        &contact()?,
        EXPIRES,
    )
    .await?;
    if got != refused(Rejection::AlreadyConsumed) {
        return Err("revoked and duplicate: condition not judged first".to_owned());
    }
    Ok(())
}

for_roles!(
    /// 同じ値の再発行は拒否され、元の招待（期限・連絡先・消費の状態）も、同じ発行者の別の招待も変えない。
    no_overwrite,
    no_overwrite_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        InvitationReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn no_overwrite_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(3, 1)?).await?;
    // 元の値だけの書き換えも分かるよう、大文字小文字が混ざった形にする。
    let (value, address) = (secret(), mixed_case_contact()?);
    let before = counts(store, &admin.who, &value).await?;
    if issue(
        store, role, &admin.id, &admin.who, NOW, &value, &address, EXPIRES,
    )
    .await?
        != Ok(())
    {
        return Err("issue: not ok".to_owned());
    }
    // 別の連絡先の 2 件目。1 件目が残ることを見る。
    let second = secret();
    if issue(
        store,
        role,
        &admin.id,
        &admin.who,
        NOW,
        &second,
        &contact()?,
        EXPIRES,
    )
    .await?
        != Ok(())
    {
        return Err("second issue: not ok".to_owned());
    }
    let after = counts(store, &admin.who, &value).await?;
    if after != (before.0 + 2, 1) {
        return Err(format!(
            "second issue: records={} rows={}",
            after.0, after.1
        ));
    }
    let got = issue(
        store,
        role,
        &admin.id,
        &admin.who,
        NOW,
        &value,
        &contact()?,
        EXPIRES * 2,
    )
    .await?;
    if got != refused(Rejection::AlreadyRegistered) {
        return Err("duplicate: not already_registered".to_owned());
    }
    let after = counts(store, &admin.who, &value).await?;
    if after != (before.0 + 2, 1) {
        return Err(format!("duplicate: records={} rows={}", after.0, after.1));
    }
    if redeem(store, 3, 1 | role.bit, &value, EXPIRES).await? != refused(Rejection::Expired) {
        return Err("duplicate: expiry overwritten".to_owned());
    }
    nothing_created(store, 3, 1 | role.bit, "duplicate at expiry").await?;
    if redeem(store, 3, 2 | role.bit, &value, EXPIRES - 1).await? != Ok(()) {
        return Err("duplicate: original not usable".to_owned());
    }
    let created = PrincipalId::new(vec![TAG, 3, 2 | role.bit, 1]).ok_or("principal")?;
    let stored = store
        .read_redeemed_contact(&created)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    if stored.as_deref() != Some(address.as_str()) {
        return Err("duplicate: stored contact changed".to_owned());
    }
    // 元の連絡先で登録されたことを、同じ連絡先への発行の拒否でも見る（`LIFE-18`）。
    if issue_contact(store, role, &admin, &secret(), &address).await?
        != refused(Rejection::AlreadyRegistered)
    {
        return Err("duplicate: contact overwritten".to_owned());
    }
    // 消費済みの招待と同じ値の再発行は、招待を未消費に戻さない。
    // 消費で行を消す保存先だけは、新しい招待としての成功も許す。
    let kept = counts(store, &admin.who, &value).await?;
    let got = issue(
        store,
        role,
        &admin.id,
        &admin.who,
        NOW,
        &value,
        &contact()?,
        EXPIRES,
    )
    .await?;
    let issued_anew = got == Ok(()) && kept.1 == 0;
    if !issued_anew {
        if got != refused(Rejection::AlreadyRegistered) {
            return Err("consumed duplicate: not already_registered".to_owned());
        }
        if counts(store, &admin.who, &value).await? != kept {
            return Err("consumed duplicate: something changed".to_owned());
        }
        if redeem(store, 3, 3 | role.bit, &value, NOW).await? != refused(Rejection::AlreadyConsumed)
        {
            return Err("consumed duplicate: no longer consumed".to_owned());
        }
        nothing_created(store, 3, 3 | role.bit, "consumed duplicate").await?;
    }
    if redeem(store, 3, 4 | role.bit, &second, EXPIRES - 1).await? != Ok(()) {
        return Err("second invitation: not usable".to_owned());
    }
    Ok(())
}

for_roles!(
    after_renewal,
    after_renewal_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn after_renewal_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(4, 1)?).await?;
    let next = PresentedSession::new(secret()).ok_or("presented")?;
    let renewal = SessionRenewal::new(store.session_value_hash(&next), CREATED);
    store
        .renew_session_value(
            &admin.value,
            Recorded::new(renewal, ChangeKind::Reauthentication),
        )
        .await
        .map_err(|_| "setup: renew not ok".to_owned())?;
    let value = secret();
    let before = counts(store, &admin.who, &value).await?;
    let got = issue(
        store,
        role,
        &admin.id,
        &admin.who,
        NOW,
        &value,
        &contact()?,
        EXPIRES,
    )
    .await?;
    // 入れ替えで `SessionId` が変わるかは未決。旧い ID が同じ行を指し続ける実装だけは成功を許す。
    if got == Ok(()) {
        let revocation = SessionRevocation::new(admin.id.clone(), NOW);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "stable id: revoke not ok".to_owned())?;
        return match store.authenticate_session(&next, NOW).await {
            Ok(None) => Ok(()),
            _ => Err("replaced id: issued".to_owned()),
        };
    }
    if got != refused(Rejection::AlreadyConsumed) {
        return Err("old id: not refused".to_owned());
    }
    if counts(store, &admin.who, &value).await? != (before.0, 0) {
        return Err("old id: something changed".to_owned());
    }
    let id = match store.authenticate_session(&next, NOW).await {
        Ok(Some(a)) => a.session().clone(),
        _ => return Err("setup: new value not accepted".to_owned()),
    };
    if issue(
        store,
        role,
        &id,
        &admin.who,
        NOW,
        &value,
        &contact()?,
        EXPIRES,
    )
    .await?
        != Ok(())
    {
        return Err("new id: not ok".to_owned());
    }
    Ok(())
}

for_roles!(
    /// 役割に対応する種別の無い記録は、条件と重複より先に失敗し、何も書かない（HOST-11・HOST-12）。
    /// 0 件の記録は型で作れず、未知の種別はこの表から作れないので見ない。
    bad_kinds_leave_nothing,
    bad_kinds_leave_nothing_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn bad_kinds_leave_nothing_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(5, 1)?).await?;
    let unknown = SessionId::new(random_hex()).ok_or("session")?;
    let value = secret();
    let before = counts(store, &admin.who, &value).await?;
    let cases = [
        ("revocation only", &admin.id, ChangeKind::Revocation),
        ("link only", &admin.id, ChangeKind::Link),
        ("before the condition", &unknown, ChangeKind::Revocation),
    ];
    for (stage, session, kind) in cases {
        let bad = issuance(session, &admin.who, NOW, &value, &contact()?, EXPIRES)?;
        if store
            .issue_invitation(Recorded::new(role.assign(bad), kind))
            .await
            != Err(StoreError::Unknown)
        {
            return Err(format!("{stage}: not unknown"));
        }
        if counts(store, &admin.who, &value).await? != (before.0, 0) {
            return Err(format!("{stage}: something changed"));
        }
    }
    // 陽性対照: 同じ値を、役割に対応する種別の記録で発行できる。
    if issue(
        store,
        role,
        &admin.id,
        &admin.who,
        NOW,
        &value,
        &contact()?,
        EXPIRES,
    )
    .await?
        != Ok(())
    {
        return Err("control: not ok".to_owned());
    }
    let after = counts(store, &admin.who, &value).await?;
    let bad = issuance(&admin.id, &admin.who, NOW, &value, &contact()?, EXPIRES)?;
    if store
        .issue_invitation(Recorded::new(role.assign(bad), ChangeKind::Revocation))
        .await
        != Err(StoreError::Unknown)
    {
        return Err("before the duplicate: not unknown".to_owned());
    }
    if counts(store, &admin.who, &value).await? != after {
        return Err("before the duplicate: something changed".to_owned());
    }
    Ok(())
}

for_roles!(
    /// 2 種別の記録は 2 件とも残る（HOST-11）。
    two_records,
    two_records_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn two_records_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(6, 1)?).await?;
    let value = secret();
    let before = counts(store, &admin.who, &value).await?;
    let two = issuance(&admin.id, &admin.who, NOW, &value, &contact()?, EXPIRES)?;
    let recorded = role.recorded(two).with_kind(ChangeKind::Link);
    if store.issue_invitation(recorded).await != Ok(()) {
        return Err("issue: not ok".to_owned());
    }
    let after = counts(store, &admin.who, &value).await?;
    if after != (before.0 + 2, 1) {
        return Err(format!("two records: records={} rows={}", after.0, after.1));
    }
    Ok(())
}

for_roles!(
    /// 記録の書き込みで失敗した発行は、招待の行も記録も残さない（AUDB-2・HOST-11）。
    interrupted_leaves_nothing,
    interrupted_leaves_nothing_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        InvitationInterruptedIssue,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn interrupted_leaves_nothing_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + InvitationInterruptedIssue
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(7, 1)?).await?;
    let (value, address) = (secret(), contact()?);
    let before = counts(store, &admin.who, &value).await?;
    let cut = issuance(&admin.id, &admin.who, NOW, &value, &address, EXPIRES)?;
    let got = store.issue_invitation_interrupted(role.recorded(cut)).await;
    if got.is_ok() || matches!(got, Err(StoreError::Rejected(_))) {
        return Err("injection not effective".to_owned());
    }
    let left = counts(store, &admin.who, &value).await?;
    if left != (before.0, 0) {
        return Err(format!("partial: records={} rows={}", left.0, left.1));
    }
    if issue(
        store, role, &admin.id, &admin.who, NOW, &value, &address, EXPIRES,
    )
    .await?
        != Ok(())
    {
        return Err("retry: not ok".to_owned());
    }
    if counts(store, &admin.who, &value).await? != (before.0 + 1, 1) {
        return Err("retry: not one each".to_owned());
    }
    Ok(())
}

for_roles!(
    /// 消費の途中で失敗した招待は、本人の行も記録も残さず未消費のままになる（`AUDB-2`・`AUDB-14`・`HOST-11`）。
    redeem_injection,
    redeem_injection_as,
    [
        InvitationStore,
        InvitationInterruptedRedeem,
        InvitationReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn redeem_injection_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationInterruptedRedeem
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(15, 1)?).await?;
    for (at, sub) in POINTS_ALL {
        let (n, value) = (sub | role.bit, secret());
        if issue(
            store,
            role,
            &admin.id,
            &admin.who,
            NOW,
            &value,
            &contact()?,
            EXPIRES,
        )
        .await?
            != Ok(())
        {
            return Err(format!("{at:?}: issue not ok"));
        }
        let cut = Recorded::new(redemption(15, n, &value)?, ChangeKind::PrincipalCreation);
        let got = store.redeem_invitation_interrupted(cut, NOW, at).await;
        if got.is_ok() || matches!(got, Err(StoreError::Rejected(_))) {
            return Err(format!("{at:?}: injection not effective"));
        }
        nothing_created(store, 15, n, &format!("{at:?}: partial")).await?;
        // 同じ招待と同じ本人で成功する（未消費のまま残った証拠）。
        if redeem(store, 15, n, &value, NOW).await? != Ok(()) {
            return Err(format!("{at:?}: retry not ok"));
        }
        let after = effects_of(store, &[redeemed_principal(15, n)?]).await?;
        if after != ONE {
            return Err(format!("{at:?}: retry: {}", summary(after)));
        }
    }
    Ok(())
}

for_roles!(
    /// 同じ値の同時発行は、成功 1 件・残りは重複・行 1 件・記録 1 件（AUDB-2）。
    concurrent_same_value,
    concurrent_same_value_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn concurrent_same_value_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(8, 1)?).await?;
    for attempt in 0..ATTEMPTS {
        let value = secret();
        let before = counts(store, &admin.who, &value).await?;
        let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL);
        for _ in 0..PARALLEL {
            let one = issuance(&admin.id, &admin.who, NOW, &value, &contact()?, EXPIRES)?;
            futs.push(Box::pin(store.issue_invitation(role.recorded(one))));
        }
        let results = join_all(futs).await;
        let ok = results.iter().filter(|r| r.is_ok()).count();
        let duplicate = results
            .iter()
            .filter(|r| **r == refused(Rejection::AlreadyRegistered))
            .count();
        if (ok, duplicate) != (1, PARALLEL - 1) {
            return Err(format!(
                "attempt {attempt}: ok={ok} duplicate={duplicate} of {PARALLEL}"
            ));
        }
        let after = counts(store, &admin.who, &value).await?;
        if after != (before.0 + 1, 1) {
            return Err(format!(
                "attempt {attempt}: records={} rows={}",
                after.0, after.1
            ));
        }
    }
    Ok(())
}

for_roles!(
    /// 発行の途中で失効が確定したら、その後に招待も記録も書かれない（SESS-38・AUDB-2）。
    interleaved_revocation,
    interleaved_revocation_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        InvitationInterleavedRevocation,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn interleaved_revocation_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + InvitationInterleavedRevocation
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(9, 1)?).await?;
    let value = secret();
    let before = counts(store, &admin.who, &value).await?;
    let address = contact()?;
    let cut = issuance(&admin.id, &admin.who, NOW, &value, &address, EXPIRES)?;
    let got = store
        .issue_invitation_with_interleaved_revocation(role.recorded(cut))
        .await
        .map_err(|_| "setup: interleave failed".to_owned())?;
    if !got.revocation_committed_first {
        return Err("injection not effective".to_owned());
    }
    let after = counts(store, &admin.who, &value).await?;
    if after != (before.0, 0) {
        return Err(format!(
            "written after revocation: records={} rows={}",
            after.0, after.1
        ));
    }
    let mut outcome = got.outcome;
    if outcome == Err(StoreError::Retryable) {
        // 何も反映しない直列化の失敗。同じ条件の普通の発行を上限つきで呼び直す。
        outcome = save_retrying(|| {
            let (admin, value, address) = (&admin, &value, &address);
            async move {
                issue(
                    store, role, &admin.id, &admin.who, NOW, value, address, EXPIRES,
                )
                .await
                .unwrap_or(Err(StoreError::Unknown))
            }
        })
        .await;
        if counts(store, &admin.who, &value).await? != (before.0, 0) {
            return Err("interleaved retry: written".to_owned());
        }
    }
    if outcome != refused(Rejection::AlreadyConsumed) {
        return Err("interleaved: not refused".to_owned());
    }
    // 失効が本当に確定したことの確認。
    let later = secret();
    let got = issue(
        store,
        role,
        &admin.id,
        &admin.who,
        NOW,
        &later,
        &contact()?,
        EXPIRES,
    )
    .await?;
    if got != refused(Rejection::AlreadyConsumed) {
        return Err("session not revoked".to_owned());
    }
    Ok(())
}

/// 連絡先の表の発行を呼ぶ。`Retryable` だけを上限つきでやり直し、同じ内容を組み直す。
/// 電話番号も型に入れるため、許す指定で作る。
async fn issue_contact<S: InvitationStore>(
    store: &S,
    role: Role,
    admin: &IssuerSession,
    value: &SecretString,
    address: &Contact,
) -> Result<Result<(), StoreError>, String> {
    let build = || {
        let acting = ActingSessionCondition::new(
            AuthenticatedSession::new(admin.id.clone(), admin.who.clone()),
            NOW,
        );
        InvitationIssuance::with_phone_policy(
            acting,
            presented(value)?,
            address.clone(),
            EXPIRES,
            PhoneOnlyInvitation::Allow,
        )
        .ok_or_else(|| "issuance".to_owned())
        .and_then(|one| Ok::<_, String>(one.with_handle(handle()?)))
    };
    build()?;
    Ok(save_retrying(|| {
        let one = build();
        async move {
            match one {
                Ok(one) => store.issue_invitation(role.recorded(one)).await,
                Err(_) => Err(StoreError::Unknown),
            }
        }
    })
    .await)
}

/// `who` の招待を発行して消費し、連絡先が `address` の本人を登録する。
async fn register<S: InvitationStore>(
    store: &S,
    role: Role,
    case: u8,
    admin: &IssuerSession,
    address: &Contact,
) -> Result<(), String> {
    let value = secret();
    if issue_contact(store, role, admin, &value, address).await? != Ok(()) {
        return Err("setup: issue not ok".to_owned());
    }
    if redeem(store, case, 1 | role.bit, &value, NOW).await? != Ok(()) {
        return Err("setup: redeem not ok".to_owned());
    }
    Ok(())
}

/// `address` への発行が重複として拒否され、行も記録も増えないこと。
async fn refused_as_registered<S: InvitationStore + InvitationIssueReadBack>(
    store: &S,
    role: Role,
    admin: &IssuerSession,
    address: &Contact,
    stage: &str,
) -> Result<(), String> {
    let value = secret();
    let before = counts(store, &admin.who, &value).await?;
    let got = issue_contact(store, role, admin, &value, address).await?;
    if got != refused(Rejection::AlreadyRegistered) {
        return Err(format!("{stage}: not already_registered"));
    }
    if counts(store, &admin.who, &value).await? != (before.0, 0) {
        return Err(format!("{stage}: something changed"));
    }
    Ok(())
}

/// 陽性対照: 登録の無い連絡先は通る。
async fn other_contact_passes<S: InvitationStore>(
    store: &S,
    role: Role,
    admin: &IssuerSession,
) -> Result<(), String> {
    if issue_contact(store, role, admin, &secret(), &contact()?).await? != Ok(()) {
        return Err("control: not ok".to_owned());
    }
    Ok(())
}

/// 大文字と小文字が混ざった連絡先。元の値と比較用キーが違う形にする。
fn mixed_case_contact() -> Result<Contact, String> {
    Contact::new(format!("U{}@Example.Invalid", random_hex())).ok_or_else(|| "contact".to_owned())
}

for_roles!(
    registered_contact,
    registered_contact_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn registered_contact_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(10, 1)?).await?;
    let address = mixed_case_contact()?;
    register(store, role, 10, &admin, &address).await?;
    refused_as_registered(store, role, &admin, &address, "same").await?;
    // 大文字小文字だけ違う値も比較用キーで一致する。
    for (stage, value) in [
        ("lower case", address.as_str().to_ascii_lowercase()),
        ("upper case", address.as_str().to_ascii_uppercase()),
    ] {
        let variant = Contact::new(value).ok_or("contact")?;
        refused_as_registered(store, role, &admin, &variant, stage).await?;
    }
    other_contact_passes(store, role, &admin).await
}

for_roles!(
    condition_before_contact,
    condition_before_contact_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn condition_before_contact_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(11, 1)?).await?;
    let address = contact()?;
    register(store, role, 11, &admin, &address).await?;
    let revocation = SessionRevocation::new(admin.id.clone(), NOW);
    store
        .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
        .await
        .map_err(|_| "setup: revoke not ok".to_owned())?;
    let value = secret();
    let before = counts(store, &admin.who, &value).await?;
    let got = issue_contact(store, role, &admin, &value, &address).await?;
    if got != refused(Rejection::AlreadyConsumed) {
        return Err("revoked and registered: condition not judged first".to_owned());
    }
    if counts(store, &admin.who, &value).await? != (before.0, 0) {
        return Err("revoked and registered: something changed".to_owned());
    }
    Ok(())
}

for_roles!(
    /// 招待を経ずに連絡先を保存した本人とも重複する（招待の行だけを見る実装を落とす）。
    registered_without_invitation,
    registered_without_invitation_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        InvitationReadBack,
        PrincipalStore,
        PrincipalSeed,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn registered_without_invitation_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + InvitationReadBack
        + PrincipalStore
        + PrincipalSeed
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(12, 1)?).await?;
    let holder = role.principal(12, 2)?;
    store
        .seed_principal(&holder)
        .await
        .map_err(|_| "setup: seed not ok".to_owned())?;
    let address = contact()?;
    let saved = save_retrying(|| {
        let registration = ContactRegistration::new(holder.clone(), address.clone(), CREATED);
        store.register_principal_contact(Recorded::new(registration, ChangeKind::Issuance))
    })
    .await;
    if saved != Ok(()) {
        return Err("setup: register not ok".to_owned());
    }
    refused_as_registered(store, role, &admin, &address, "without invitation").await?;
    other_contact_passes(store, role, &admin).await?;

    // 発行の後に別の本人が同じ連絡先を登録した招待は、消費で拒否し、未消費のまま残す（AUDB-15・LIFE-18）。
    let (value, later) = (secret(), contact()?);
    if issue_contact(store, role, &admin, &value, &later).await? != Ok(()) {
        return Err("late holder: issue not ok".to_owned());
    }
    let late = role.principal(12, 3)?;
    store
        .seed_principal(&late)
        .await
        .map_err(|_| "setup: seed not ok".to_owned())?;
    let saved = save_retrying(|| {
        let registration = ContactRegistration::new(late.clone(), later.clone(), CREATED);
        store.register_principal_contact(Recorded::new(registration, ChangeKind::Issuance))
    })
    .await;
    if saved != Ok(()) {
        return Err("setup: register not ok".to_owned());
    }
    for n in [2, 3] {
        if redeem(store, 12, n | role.bit, &value, NOW).await?
            != refused(Rejection::AlreadyRegistered)
        {
            return Err("late holder: redeem not refused".to_owned());
        }
        nothing_created(store, 12, n | role.bit, "late holder").await?;
    }
    Ok(())
}

for_roles!(
    registered_phone,
    registered_phone_as,
    [
        InvitationStore,
        InvitationIssueReadBack,
        SessionStore,
        SessionValueHashSource,
        InvitationIssuerSeed
    ]
);

async fn registered_phone_as<S>(store: &S, role: Role) -> Result<(), String>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    let admin = login(store, role.principal(13, 1)?).await?;
    let digits = u64::from_str_radix(&random_hex()[..12], 16).map_err(|_| "digits")?;
    // 実行ごとに変わる 11 桁（国番号 1 と 10 桁）。
    let phone = Contact::new(format!("+1{:010}", digits % 10_000_000_000)).ok_or("contact")?;
    register(store, role, 13, &admin, &phone).await?;
    refused_as_registered(store, role, &admin, &phone, "phone").await
}

/// 無操作の期限が切れた操作中のセッションでは、招待の行も記録も残さない（`SESS-19`。ちょうどは期限切れ）。
fn acting_idle<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + SessionStore
        + SessionValueHashSource
        + InvitationIssuerSeed,
{
    Box::pin(async move {
        // 別の本人の招待は、拒否でも成立でも変わらない。
        let other = principal(0xFD, 0x80)?;
        store
            .seed_issuer(&other)
            .await
            .map_err(|_| "setup: seed bystander".to_owned())?;
        let other_session = PresentedSession::new(secret()).ok_or("presented")?;
        let [scene, ..] = idle_scenes();
        let lineage = random_hex().into_bytes();
        let current =
            acting_in_scene(store, &other_session, lineage, other.clone(), &scene).await?;
        let other_value = secret();
        let one = issuance(
            current.session(),
            &other,
            scene.created,
            &other_value,
            &contact()?,
            scene.created + 60_000,
        )?;
        store
            .issue_invitation(Recorded::new(one, ChangeKind::Issuance))
            .await
            .map_err(|_| "setup: bystander issue not ok".to_owned())?;
        // 別の本人に登録済みの連絡先を作る（発行した招待を消費する）。
        let registered = contact()?;
        let consumed_value = secret();
        let consumed = issuance(
            current.session(),
            &other,
            scene.created,
            &consumed_value,
            &registered,
            scene.created + 60_000,
        )?;
        store
            .issue_invitation(Recorded::new(consumed, ChangeKind::Issuance))
            .await
            .map_err(|_| "setup: registered contact issue not ok".to_owned())?;
        redeem(store, 0xFD, 0x81, &consumed_value, scene.created)
            .await?
            .map_err(|_| "setup: registered contact redeem not ok".to_owned())?;
        let untouched = counts(store, &other, &other_value).await?;
        for scene in idle_scenes() {
            let stage = scene.name;
            let who = principal(0xFD, scene.n)?;
            store
                .seed_issuer(&who)
                .await
                .map_err(|_| "setup: seed issuer".to_owned())?;
            let session = PresentedSession::new(secret()).ok_or("presented")?;
            let lineage = random_hex().into_bytes();
            let current = acting_in_scene(store, &session, lineage, who.clone(), &scene).await?;
            let value = secret();
            let address = contact()?;
            let issue = |at_ms| {
                // 招待の期限は発行の時刻から短く取る（`i64` の端では上限で止める）。
                let expires = i64::saturating_add(at_ms, 60_000);
                let one = issuance(current.session(), &who, at_ms, &value, &address, expires)?;
                Ok::<_, String>(Recorded::new(one, ChangeKind::Issuance))
            };
            let before = counts(store, &who, &value).await?;
            for at in scene.refused_at {
                if store.issue_invitation(issue(at)?).await
                    != Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                {
                    return Err(format!("{stage}: not refused"));
                }
                // 保存済みの招待の値と重複しても、条件の不成立が先（`THRT-25`）。
                let duplicate = issuance(
                    current.session(),
                    &who,
                    at,
                    &other_value,
                    &contact()?,
                    i64::saturating_add(at, 60_000),
                )?;
                if store
                    .issue_invitation(Recorded::new(duplicate, ChangeKind::Issuance))
                    .await
                    != Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                {
                    return Err(format!("{stage}: duplicate seen before the condition"));
                }
                // 別の本人に登録済みの連絡先でも、条件の不成立が先（`THRT-25`）。
                let fresh = secret();
                let taken = issuance(
                    current.session(),
                    &who,
                    at,
                    &fresh,
                    &registered,
                    i64::saturating_add(at, 60_000),
                )?;
                if store
                    .issue_invitation(Recorded::new(taken, ChangeKind::Issuance))
                    .await
                    != Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                {
                    return Err(format!("{stage}: contact seen before the condition"));
                }
                if counts(store, &who, &value).await? != before {
                    return Err(format!("{stage}: refusal wrote something"));
                }
            }
            if let Some(at) = scene.accepted_at {
                if store.issue_invitation(issue(at)?).await != Ok(()) {
                    return Err(format!("{stage}: not ok before the deadline"));
                }
                if counts(store, &who, &value).await? != (before.0 + 1, 1) {
                    return Err(format!("{stage}: success without a write"));
                }
            }
            if counts(store, &other, &other_value).await? != untouched {
                return Err(format!("{stage}: another principal changed"));
            }
        }
        Ok(())
    })
}
