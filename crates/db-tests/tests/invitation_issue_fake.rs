//! 招待の発行のケース（`issue_cases`）を、試験専用の偽の実装で確かめる（TASK-245 1/8。LIFE-7・SESS-38）。
//! 陰性対照は、条件を見ない・重複を条件より先に判定する・記録を書かない・重複を上書きする・`Issuance` の無い記録を通す・セッションの本人・失効・期限・スコープを見ない・
//! ID の有無と本人のセッションを別々に見る（2 形）・置き換わった ID を受ける・2 件目の記録を捨てる・重複の確認と書き込みを分ける・
//! 記録の失敗で招待の行を残す・
//! 条件の確認の後に失効が確定しても書く実装。入れ替えで ID が変わらない実装は合格する。
//! 無操作の期限（`SESS-19`）は持たない。流す表は期限の中だけを照会し、期限の検知は `session_idle_fake.rs` が見る。
//! 連絡先の表（`issue_contact_cases`）は、登録済みを見ない・元の値で比べる・保存した元の値を比較用キーと比べる・
//! 消費済みの招待の連絡先だけを見る・条件より先に重複を見る・拒否でも記録や招待の行を残す実装を落とす。
//! 管理者の招待にだけ欠けを持つ実装（条件・期限・消費・登録済みの連絡先・割り込みの失効・消費の重複・作成の記録・途中の失敗の残り）は、
//! 理由の先頭が `administrator: ` で落ちる。役割で表を分ける正しい実装は合格する。
//! 偽の実装はメモリ実装でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

mod idle_fake;

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, ChangeRecord, ContactRegistration, InvitationIssuance,
    InvitationRedemption, InvitationStore, PresentedInvitation, PresentedSession, PrincipalId,
    PrincipalRole, PrincipalSessionSummary, PrincipalStore, Recorded, RegistrationAttempt,
    RegistrationReplay, ReinvitationRedemption, Rejection, RoleAssignment, SessionAuthentication,
    SessionId, SessionOriginRevocation, SessionReauthentication, SessionRecord, SessionRenewal,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract::invitation::issue::{
    InterleavedWrite, InvitationInterleavedRevocation, InvitationInterruptedIssue,
    InvitationIssueReadBack, issue_cases, issue_contact_cases, issue_role_cases,
};
use fandhe_auth_db_tests::contract::invitation::issuer::InvitationIssuerSeed;
use fandhe_auth_db_tests::contract::invitation::{
    InvitationInterruptedRedeem, InvitationReadBack, RedeemInjection, RedemptionEffects,
};
use fandhe_auth_db_tests::contract::principal::PrincipalSeed;
use fandhe_auth_db_tests::contract::principal::profile::{
    PrincipalProfileReadBack, PrincipalProfileRows,
};
use fandhe_auth_db_tests::contract::session::SessionRecoveryScopeSeed;
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_secret::SecretString;
use idle_fake::{IDLE_FAULTS, Idle, IdleClock};
use std::future::{Future, ready};
use std::hash::{BuildHasher, DefaultHasher, Hasher, RandomState};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

/// 偽の実装の future はすぐに終わるので、上限つきで回して無限待ちにしない。
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1_000 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future did not finish");
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    IgnoresCondition,
    DropsRecord,
    Overwrites,
    IgnoresOwner,
    IgnoresRevocation,
    IgnoresSessionExpiry,
    IgnoresScope,
    ChecksDuplicateFirst,
    IgnoresRecordKind,
    /// `$1` の行があることと、本人に有効なセッションがあることを別々に見る。
    SeparatesExistenceFromValidity,
    /// `$1` が有効なことと、本人のセッションの行があることを別々に見る。
    SeparatesValidityFromOwner,
    KeepsIdOnRenewal,
    AcceptsReplacedId,
    DropsSecondRecord,
    SplitsDuplicateCheck,
    LeavesRowOnRecordFailure,
    /// 条件を確認した後に失効が確定しても、そのまま書く。
    SplitsSessionCheck,
    /// 挟んだ発行は何も書かず `Retryable`（正しい実装の別の形）。
    RetryableAfterChange,
    /// 挟んだ発行が、書いてから `Retryable` を返す。
    RetryableAfterWrite,
    /// 登録済みの本人の連絡先を見ない。
    IgnoresRegisteredContact,
    /// 比較用キーでなく元の値で比べる。
    ComparesRawContact,
    /// 保存した元の値を、比較用キーへ変換せずに入力の比較用キーと比べる。
    ComparesStoredRawToKey,
    /// 本人の連絡先でなく、消費済みの招待の連絡先を見る。
    ChecksConsumedInvitationContacts,
    /// 重複で拒否しても招待の行を残す。
    LeavesRowOnRefusedContact,
    /// 条件より先に連絡先の重複を見る。
    ChecksContactFirst,
    /// 重複で拒否しても記録を残す。
    RecordsRefusedContact,
    /// 同じ値の再発行を拒否しつつ、招待の連絡先を新しいものに書き換え、元の連絡先も使用済みに残す。
    RewritesContactOnDuplicate,
    /// 同じ値の再発行を拒否しつつ、招待の連絡先の元の値だけを小文字に書き換える。
    LowercasesContactOnDuplicate,
    /// 同じ値の再発行を拒否しつつ、消費済みの招待を未消費に戻す。
    RevivesConsumedOnDuplicate,
    /// 同じ値の再発行を拒否しつつ、招待の期限だけを新しいものに書き換える。
    ExtendsExpiryOnDuplicate,
    /// `RevivesConsumedOnDuplicate` と同じ動きで、行の件数は未消費だけを数える。
    RevivesConsumedUncounted,
    /// 次の発行で、同じ発行者の未消費の招待を消す。
    DropsPreviousUnconsumed,
    /// 正しい別の実装: 同じ連絡先の未消費の招待があれば発行を拒否する。
    RefusesUnconsumedContact,
    /// 正しい別の実装: 消費で招待の行を消す。
    DeletesConsumedRow,
    /// 消費で常に一般を作る。
    AlwaysMember,
    /// 消費で常に管理者を作る。
    AlwaysAdministrator,
    /// 消費で直前の発行の role を使う。
    UsesLastIssuedRole,
    /// 役割と記録の種別の対応を見ない。
    IgnoresRoleKind,
    /// 管理者の発行を一般の種別として残す。
    RecordsAdministratorAsMember,
    /// 管理者の招待だけ、操作中のセッションの条件を見ない。
    AdminIgnoresCondition,
    /// 管理者の招待だけ、期限を限りなく先にして保存する。
    AdminKeepsExpiryForever,
    /// 管理者の招待だけ、消費済みにしない。
    AdminNeverConsumed,
    /// 管理者の招待だけ、発行で登録済みの連絡先を見ない。
    AdminIgnoresRegisteredContact,
    /// 管理者の招待だけ、条件の確認の後に失効が確定してもそのまま書く。
    AdminSplitsSessionCheck,
    /// 管理者の招待だけ、消費で連絡先の重複を見ない。
    AdminIgnoresContactAtRedemption,
    /// 管理者の招待だけ、消費で本人の作成の記録を残さない。
    AdminSkipsCreationRecord,
    /// 管理者の招待だけ、消費の途中の失敗で本人が残る。
    AdminLeavesPrincipalOnFailure,
    /// 正しい別の実装: 役割で招待の表を分ける（条件は同じで、値の重複は両方の表で見る）。
    SplitsTablesByRole,
    /// 発行の無操作の期限の条件を壊す。
    Idle(Idle),
    /// 無操作の期限より先に招待の値の重複を見る。
    DuplicateBeforeIdle,
    /// 無操作の期限より先に、別の本人に登録済みの連絡先を見る。
    RegisteredContactBeforeIdle,
}

struct Session {
    hash: SessionValueHash,
    id: SecretString,
    old_id: Option<SecretString>,
    principal: Vec<u8>,
    expires_at_ms: i64,
    revoked: bool,
    scope: Option<SessionScope>,
    idle: IdleClock,
}

struct Invitation {
    secret: SecretString,
    contact: String,
    expires_at_ms: i64,
    consumed: bool,
    issuer: Vec<u8>,
    role: PrincipalRole,
}

#[derive(Default)]
struct Tables {
    sessions: Vec<Session>,
    invitations: Vec<Invitation>,
    /// 表を分ける実装の、管理者の招待。
    administrator_invitations: Vec<Invitation>,
    /// 発行の記録の対象と種別。
    records: Vec<(Vec<u8>, ChangeKind)>,
    /// 消費で作った本人の role。
    roles: Vec<(Vec<u8>, PrincipalRole)>,
    last_role: Option<PrincipalRole>,
    /// 本人と連絡先（消費で作るか、準備で置く。連絡先が無ければ空）。
    principals: Vec<(Vec<u8>, String)>,
    ids: u64,
}

struct Fake {
    mode: Mode,
    tables: Mutex<Tables>,
}

fn unknown<T: Send>() -> impl Future<Output = Result<T, StoreError>> + Send {
    ready(Err(StoreError::Unknown))
}

fn rejected(kind: Rejection) -> StoreError {
    StoreError::Rejected(kind)
}

/// 試験専用のハッシュの代わりで、暗号用ではない。
fn fake_hash(presented: &PresentedSession) -> SessionValueHash {
    let mut out = [0u8; 32];
    for (salt, chunk) in (0u8..).zip(out.chunks_mut(8)) {
        let mut h = DefaultHasher::new();
        h.write_u8(salt);
        h.write(presented.secret().expose().as_bytes());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    SessionValueHash::new(out)
}

impl Fake {
    /// `role` の招待にだけ持たせる欠けが働くか。
    fn admin_only(&self, mode: Mode, role: PrincipalRole) -> bool {
        self.mode == mode && role == PrincipalRole::Administrator
    }

    fn issue(
        &self,
        issuance: &InvitationIssuance,
        records: &[ChangeRecord],
        read_before: Option<bool>,
        between: &dyn Fn(&mut Tables),
    ) -> Result<(), StoreError> {
        let (required, other) = match issuance.role() {
            PrincipalRole::Administrator => (
                ChangeKind::AdministratorInvitationIssuance,
                ChangeKind::Issuance,
            ),
            _ => (
                ChangeKind::Issuance,
                ChangeKind::AdministratorInvitationIssuance,
            ),
        };
        let has_required = records.iter().any(|r| r.kind() == required);
        let has_other = records.iter().any(|r| r.kind() == other);
        let kinds_ok = self.mode == Mode::IgnoresRoleKind || (has_required && !has_other);
        if !kinds_ok && self.mode != Mode::IgnoresRecordKind {
            return Err(StoreError::Unknown);
        }
        let acting = issuance.acting_session();
        let mut t = self.tables.lock().unwrap();
        let id_matches = |s: &Session| {
            s.id.expose() == acting.session().expose()
                || (self.mode == Mode::AcceptsReplacedId
                    && s.old_id
                        .as_ref()
                        .is_some_and(|o| o.expose() == acting.session().expose()))
        };
        let owned = |s: &Session| {
            self.mode == Mode::IgnoresOwner || s.principal == acting.principal().as_bytes()
        };
        let valid = |s: &Session| {
            (self.mode == Mode::IgnoresRevocation || !s.revoked)
                && (self.mode == Mode::IgnoresSessionExpiry || acting.at_ms() < s.expires_at_ms)
                && (self.mode == Mode::IgnoresScope || s.scope == Some(SessionScope::Standard))
        };
        let holds = match self.mode {
            Mode::SeparatesExistenceFromValidity => {
                t.sessions.iter().any(id_matches) && t.sessions.iter().any(|s| owned(s) && valid(s))
            }
            Mode::SeparatesValidityFromOwner => {
                t.sessions.iter().any(|s| id_matches(s) && valid(s)) && t.sessions.iter().any(owned)
            }
            _ => t
                .sessions
                .iter()
                .any(|s| id_matches(s) && owned(s) && valid(s)),
        };
        let idle = match self.mode {
            Mode::Idle(idle) => idle,
            _ => Idle::Checked,
        };
        let idle_expired = t
            .sessions
            .iter_mut()
            .any(|s| id_matches(s) && !s.idle.admits(Idle::Checked, acting.at_ms()));
        let holds = holds
            && t.sessions
                .iter_mut()
                .find(|s| id_matches(s) && owned(s))
                .is_none_or(|s| s.idle.admits(idle, acting.at_ms()));
        between(&mut t);
        let secret = issuance.invitation().secret();
        // 先に読んだ結果が「無い」なら、その後に書かれた行を見ない。
        let found = t
            .invitations
            .iter()
            .position(|i| i.secret.expose() == secret.expose())
            .filter(|_| read_before != Some(false));
        if self.mode == Mode::DuplicateBeforeIdle && idle_expired && found.is_some() {
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        if self.mode == Mode::ChecksDuplicateFirst && found.is_some() {
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        let address = issuance.contact();
        let same = |known: &str| match self.mode {
            Mode::ComparesRawContact => known == address.as_str(),
            Mode::ComparesStoredRawToKey => known == address.comparison_key(),
            _ => known.eq_ignore_ascii_case(address.comparison_key()),
        };
        let registered = match self.mode {
            Mode::IgnoresRegisteredContact => false,
            _ if self.admin_only(Mode::AdminIgnoresRegisteredContact, issuance.role()) => false,
            Mode::ChecksConsumedInvitationContacts => {
                t.invitations.iter().any(|i| i.consumed && same(&i.contact))
            }
            _ => t.principals.iter().any(|(_, known)| same(known)),
        };
        if self.mode == Mode::ChecksContactFirst && registered {
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        if self.mode == Mode::RegisteredContactBeforeIdle && idle_expired && registered {
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        let ignored = self.mode == Mode::IgnoresCondition
            || self.admin_only(Mode::AdminIgnoresCondition, issuance.role());
        if !holds && !ignored {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        if registered {
            if self.mode == Mode::RecordsRefusedContact {
                t.records
                    .push((acting.principal().as_bytes().to_vec(), required));
            }
            if self.mode == Mode::LeavesRowOnRefusedContact {
                t.invitations.push(Invitation {
                    secret: secret.clone(),
                    contact: address.as_str().to_owned(),
                    expires_at_ms: issuance.expires_at_ms(),
                    consumed: false,
                    issuer: acting.principal().as_bytes().to_vec(),
                    role: issuance.role(),
                });
            }
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        let separate = self.mode == Mode::SplitsTablesByRole;
        if separate
            && t.administrator_invitations
                .iter()
                .any(|i| i.secret.expose() == secret.expose())
        {
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        if self.mode == Mode::RefusesUnconsumedContact
            && t.invitations
                .iter()
                .any(|i| !i.consumed && same(&i.contact))
        {
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        if let Some(at) = found {
            match self.mode {
                Mode::Overwrites => {
                    t.invitations.remove(at);
                }
                Mode::RewritesContactOnDuplicate => {
                    let new = address.as_str().to_owned();
                    let old = std::mem::replace(&mut t.invitations[at].contact, new);
                    t.principals.push((Vec::new(), old));
                    return Err(rejected(Rejection::AlreadyRegistered));
                }
                Mode::LowercasesContactOnDuplicate => {
                    t.invitations[at].contact.make_ascii_lowercase();
                    return Err(rejected(Rejection::AlreadyRegistered));
                }
                Mode::ExtendsExpiryOnDuplicate => {
                    t.invitations[at].expires_at_ms = issuance.expires_at_ms();
                    return Err(rejected(Rejection::AlreadyRegistered));
                }
                Mode::RevivesConsumedOnDuplicate | Mode::RevivesConsumedUncounted => {
                    t.invitations[at].consumed = false;
                    return Err(rejected(Rejection::AlreadyRegistered));
                }
                _ => return Err(rejected(Rejection::AlreadyRegistered)),
            }
        }
        if self.mode == Mode::DropsPreviousUnconsumed {
            t.invitations
                .retain(|i| i.consumed || i.issuer != acting.principal().as_bytes());
        }
        let forever = self.admin_only(Mode::AdminKeepsExpiryForever, issuance.role());
        let row = Invitation {
            secret: secret.clone(),
            contact: issuance.contact().as_str().to_owned(),
            expires_at_ms: if forever {
                i64::MAX
            } else {
                issuance.expires_at_ms()
            },
            consumed: false,
            issuer: acting.principal().as_bytes().to_vec(),
            role: issuance.role(),
        };
        if separate && issuance.role() == PrincipalRole::Administrator {
            t.administrator_invitations.push(row);
        } else {
            t.invitations.push(row);
        }
        t.last_role = Some(issuance.role());
        let written = match self.mode {
            Mode::DropsRecord => 0,
            Mode::DropsSecondRecord => 1,
            _ => records.len(),
        };
        for record in records.iter().take(written) {
            let kind = match record.kind() {
                ChangeKind::AdministratorInvitationIssuance
                    if self.mode == Mode::RecordsAdministratorAsMember =>
                {
                    ChangeKind::Issuance
                }
                kind => kind,
            };
            t.records
                .push((acting.principal().as_bytes().to_vec(), kind));
        }
        Ok(())
    }

    fn redeem(&self, r: &InvitationRedemption, now_ms: i64) -> Result<(), StoreError> {
        let mut t = self.tables.lock().unwrap();
        let secret = r.invitation().secret();
        let separate = t
            .administrator_invitations
            .iter()
            .any(|i| i.secret.expose() == secret.expose());
        let mut rows = std::mem::take(if separate {
            &mut t.administrator_invitations
        } else {
            &mut t.invitations
        });
        let done = self.redeem_from(&mut t, &mut rows, r, now_ms);
        *if separate {
            &mut t.administrator_invitations
        } else {
            &mut t.invitations
        } = rows;
        done
    }

    fn redeem_from(
        &self,
        t: &mut Tables,
        rows: &mut Vec<Invitation>,
        r: &InvitationRedemption,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let secret = r.invitation().secret();
        let at = rows
            .iter()
            .position(|i| !i.consumed && i.secret.expose() == secret.expose())
            .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
        if now_ms >= rows[at].expires_at_ms {
            return Err(rejected(Rejection::Expired));
        }
        let contact = rows[at].contact.clone();
        let unchecked = self.admin_only(Mode::AdminIgnoresContactAtRedemption, rows[at].role);
        if !unchecked
            && t.principals
                .iter()
                .any(|p| p.1.eq_ignore_ascii_case(&contact))
        {
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        let role = match self.mode {
            Mode::AlwaysMember => PrincipalRole::Member,
            Mode::AlwaysAdministrator => PrincipalRole::Administrator,
            Mode::UsesLastIssuedRole => t.last_role.unwrap_or(rows[at].role),
            _ => rows[at].role,
        };
        t.roles.push((r.principal().as_bytes().to_vec(), role));
        if !self.admin_only(Mode::AdminSkipsCreationRecord, rows[at].role) {
            t.records.push((
                r.principal().as_bytes().to_vec(),
                ChangeKind::PrincipalCreation,
            ));
        }
        if self.mode == Mode::DeletesConsumedRow {
            rows.remove(at);
        } else if !self.admin_only(Mode::AdminNeverConsumed, rows[at].role) {
            rows[at].consumed = true;
        }
        t.principals
            .push((r.principal().as_bytes().to_vec(), contact));
        Ok(())
    }
}

/// この偽の実装は消費で発行者を見ないので、用意するものは無い（発行者の検査は `invitation_issuer_fake.rs`）。
impl InvitationIssuerSeed for Fake {
    fn seed_issuer(&self, _: &PrincipalId) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Ok(()))
    }
}

impl InvitationStore for Fake {
    fn find_invitation(
        &self,
        _: &fandhe_auth_core::db_contract::PresentedInvitation,
    ) -> impl std::future::Future<
        Output = Result<
            fandhe_auth_core::invitation::InviteRecord,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn issue_invitation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = issuance.into_parts();
        async move {
            if self.mode != Mode::SplitsDuplicateCheck {
                return self.issue(&change, &records, None, &|_| {});
            }
            // 先に重複を読み、一度譲ってから、重複を見ずに書く。
            let secret = change.invitation().secret();
            let taken = self
                .tables
                .lock()
                .unwrap()
                .invitations
                .iter()
                .any(|i| i.secret.expose() == secret.expose());
            let mut yielded = false;
            std::future::poll_fn(|cx| {
                if std::mem::replace(&mut yielded, true) {
                    Poll::Ready(())
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            self.issue(&change, &records, Some(taken), &|_| {})
        }
    }
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.redeem(&redemption.into_parts().0, now_ms))
    }
    fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send {
        unknown()
    }
    fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        unknown()
    }
}

impl InvitationInterruptedIssue for Fake {
    fn issue_invitation_interrupted(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        if self.mode == Mode::LeavesRowOnRecordFailure {
            let change = issuance.into_parts().0;
            self.tables.lock().unwrap().invitations.push(Invitation {
                secret: change.invitation().secret().clone(),
                contact: change.contact().as_str().to_owned(),
                expires_at_ms: change.expires_at_ms(),
                consumed: false,
                issuer: change.acting_session().principal().as_bytes().to_vec(),
                role: change.role(),
            });
        }
        unknown()
    }
}

/// 正しい実装は何も書かずに失敗する。
impl InvitationInterruptedRedeem for Fake {
    fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        _: i64,
        _: RedeemInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let change = redemption.into_parts().0;
        let secret = change.invitation().secret();
        let mut t = self.tables.lock().unwrap();
        let leaks = t
            .invitations
            .iter()
            .chain(&t.administrator_invitations)
            .any(|i| {
                i.secret.expose() == secret.expose()
                    && self.admin_only(Mode::AdminLeavesPrincipalOnFailure, i.role)
            });
        if leaks {
            t.principals
                .push((change.principal().as_bytes().to_vec(), String::new()));
        }
        unknown()
    }
}

impl InvitationInterleavedRevocation for Fake {
    fn issue_invitation_with_interleaved_revocation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send {
        let (change, records) = issuance.into_parts();
        let acting = change.acting_session();
        let revoke = |t: &mut Tables| {
            for s in &mut t.sessions {
                if s.id.expose() == acting.session().expose() {
                    s.revoked = true;
                }
            }
        };
        let split = self.mode == Mode::SplitsSessionCheck
            || self.admin_only(Mode::AdminSplitsSessionCheck, change.role());
        let outcome = if split {
            self.issue(&change, &records, None, &revoke)
        } else if self.mode == Mode::RetryableAfterWrite {
            self.issue(&change, &records, None, &revoke)
                .and(Err(StoreError::Retryable))
        } else {
            revoke(&mut self.tables.lock().unwrap());
            if self.mode == Mode::RetryableAfterChange {
                Err(StoreError::Retryable)
            } else {
                self.issue(&change, &records, None, &|_| {})
            }
        };
        ready(Ok(InterleavedWrite {
            revocation_committed_first: true,
            outcome,
        }))
    }
}

impl InvitationIssueReadBack for Fake {
    fn count_issuer_records(
        &self,
        issuer: &PrincipalId,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        ready(Ok(t
            .records
            .iter()
            .filter(|(p, _)| p.as_slice() == issuer.as_bytes())
            .count()))
    }
    fn count_invitation_rows(
        &self,
        invitation: &PresentedInvitation,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        ready(Ok(t
            .invitations
            .iter()
            .chain(&t.administrator_invitations)
            .filter(|i| i.secret.expose() == invitation.secret().expose())
            .filter(|i| self.mode != Mode::RevivesConsumedUncounted || !i.consumed)
            .count()))
    }
}

impl InvitationReadBack for Fake {
    async fn read_redeemed_contact(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<String>, StoreError> {
        let t = self.tables.lock().map_err(|_| StoreError::Unknown)?;
        Ok(t.principals
            .iter()
            .find(|(id, c)| id.as_slice() == principal.as_bytes() && !c.is_empty())
            .map(|(_, c)| c.clone()))
    }

    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        let n = t
            .principals
            .iter()
            .filter(|p| principals.iter().any(|x| x.as_bytes() == p.0))
            .count();
        ready(Ok(RedemptionEffects {
            principals: n,
            credentials: n,
            records: t
                .records
                .iter()
                .filter(|(p, kind)| {
                    *kind == ChangeKind::PrincipalCreation
                        && principals.iter().any(|x| x.as_bytes() == p.as_slice())
                })
                .count(),
            contacts: n,
            roles: n,
            attempts: n,
        }))
    }
}

impl PrincipalProfileReadBack for Fake {
    async fn principal_profile(
        &self,
        principal: &PrincipalId,
    ) -> Result<PrincipalProfileRows, StoreError> {
        let t = self.tables.lock().map_err(|_| StoreError::Unknown)?;
        let id = principal.as_bytes();
        let owned = || t.principals.iter().filter(|p| p.0 == id);
        Ok(PrincipalProfileRows {
            principals: owned().count(),
            contacts: owned().filter(|p| !p.1.is_empty()).count(),
            roles: t.roles.iter().filter(|r| r.0 == id).map(|r| r.1).collect(),
            records: t
                .records
                .iter()
                .filter(|r| r.0 == id)
                .map(|r| r.1)
                .collect(),
        })
    }
}

impl SessionRecoveryScopeSeed for Fake {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        let mut t = self.tables.lock().unwrap();
        let row = t
            .sessions
            .iter_mut()
            .find(|s| s.id.expose() == session.expose() && !s.revoked && s.scope.is_none())
            .ok_or(StoreError::Unknown)?;
        row.scope = Some(SessionScope::RecoveryPasskeyRegistration);
        Ok(())
    }
}

impl PrincipalSeed for Fake {
    fn seed_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let done = self
            .tables
            .lock()
            .map_err(|_| StoreError::Unknown)
            .map(|mut t| {
                t.principals
                    .push((principal.as_bytes().to_vec(), String::new()));
            });
        ready(done)
    }
}

impl PrincipalStore for Fake {
    fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = registration.into_parts();
        let done = self
            .tables
            .lock()
            .map_err(|_| StoreError::Unknown)
            .and_then(|mut t| {
                let row = t
                    .principals
                    .iter_mut()
                    .find(|(id, _)| id.as_slice() == change.principal().as_bytes())
                    .ok_or(rejected(Rejection::AlreadyConsumed))?;
                row.1 = change.contact().as_str().to_owned();
                Ok(())
            });
        ready(done)
    }

    fn assign_principal_role(
        &self,
        _: Recorded<RoleAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        fake_hash(presented)
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        let mut t = self.tables.lock().unwrap();
        t.ids += 1;
        // 値は実行ごとに変える（SECR-23）。
        let random = RandomState::new().build_hasher().finish();
        let id = SecretString::new(format!("{random:016x}-{}", t.ids));
        t.sessions.push(Session {
            hash: SessionValueHash::new(r.value_hash().expose()),
            id,
            old_id: None,
            principal: r.principal().as_bytes().to_vec(),
            expires_at_ms: r.expires_at_ms(),
            revoked: false,
            scope: None,
            idle: IdleClock::new(r.idle_timeout_ms(), r.last_active_at_ms()),
        });
        ready(Ok(()))
    }
    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let hash = fake_hash(presented).expose();
        let t = self.tables.lock().unwrap();
        let found = t
            .sessions
            .iter()
            .find(|s| s.hash.expose() == hash && !s.revoked && now_ms < s.expires_at_ms)
            .and_then(|s| {
                Some(AuthenticatedSession::new(
                    SessionId::new(s.id.expose().to_owned())?,
                    PrincipalId::new(s.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }
    /// 行は変えず値と ID を替える。旧い ID はどの行も指さない。
    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let old = fake_hash(presented).expose();
        let new = renewal.into_parts().0;
        let mut t = self.tables.lock().unwrap();
        t.ids += 1;
        // 値は実行ごとに変える（SECR-23）。
        let random = RandomState::new().build_hasher().finish();
        let id = SecretString::new(format!("{random:016x}-{}", t.ids));
        let got = match t.sessions.iter_mut().find(|s| s.hash.expose() == old) {
            Some(s) => {
                s.hash = SessionValueHash::new(new.value_hash().expose());
                if self.mode != Mode::KeepsIdOnRenewal {
                    s.old_id = Some(std::mem::replace(&mut s.id, id));
                }
                Ok(())
            }
            None => Err(rejected(Rejection::Expired)),
        };
        ready(got)
    }
    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let mut t = self.tables.lock().unwrap();
        for s in &mut t.sessions {
            if s.id.expose() == change.id().expose() {
                s.revoked = true;
            }
        }
        ready(Ok(()))
    }
    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = assignment.into_parts();
        let mut t = self.tables.lock().unwrap();
        for s in &mut t.sessions {
            if s.id.expose() == change.id().expose() {
                s.scope = Some(change.scope());
            }
        }
        ready(Ok(()))
    }
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let mut t = self.tables.lock().unwrap();
        let row = t
            .sessions
            .iter_mut()
            .find(|s| s.id.expose() == id.expose() && !s.revoked);
        let got = match row {
            Some(s) => Ok(if s.idle.touch(now_ms, interval.as_millis()) {
                SessionTouchOutcome::Recorded
            } else {
                SessionTouchOutcome::Thinned
            }),
            None => Err(StoreError::Unknown),
        };
        ready(got)
    }
    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        let found = t
            .sessions
            .iter()
            .find(|s| s.id.expose() == id.expose() && !s.revoked && now_ms < s.expires_at_ms)
            .map(|s| SessionAuthentication::new(None, s.scope));
        ready(Ok(found))
    }
    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        unknown()
    }
}

/// 不合格になったケースの ID。
fn failed(mode: Mode) -> Vec<&'static str> {
    let table = issue_cases::<Fake>();
    let run = block_on(run_cases(
        "fake",
        || Fake {
            mode,
            tables: Mutex::default(),
        },
        &table,
    ));
    assert_eq!(run.executed(), 12);
    run.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

/// 不合格になったケースの ID と理由。
fn reasons(mode: Mode) -> Vec<(&'static str, String)> {
    let table = issue_cases::<Fake>();
    let run = block_on(run_cases(
        "fake",
        || Fake {
            mode,
            tables: Mutex::default(),
        },
        &table,
    ));
    assert_eq!(run.executed(), 12);
    run.outcomes()
        .iter()
        .filter_map(|o| o.failure().map(|f| (o.id(), f.to_owned())))
        .collect()
}

fn no_overwrite_reason(reason: &str) -> Vec<(&'static str, String)> {
    vec![("LIFE-7/issue-no-overwrite", reason.to_owned())]
}

#[test]
fn rewriting_the_contact_on_a_duplicate_is_detected() {
    assert_eq!(
        reasons(Mode::RewritesContactOnDuplicate),
        no_overwrite_reason("member: duplicate: stored contact changed")
    );
}

#[test]
fn rewriting_only_the_stored_form_on_a_duplicate_is_detected() {
    assert_eq!(
        reasons(Mode::LowercasesContactOnDuplicate),
        no_overwrite_reason("member: duplicate: stored contact changed")
    );
}

#[test]
fn extending_only_the_expiry_on_a_duplicate_is_detected() {
    assert_eq!(
        reasons(Mode::ExtendsExpiryOnDuplicate),
        no_overwrite_reason("member: duplicate: expiry overwritten")
    );
}

#[test]
fn deleting_the_row_on_redemption_also_passes() {
    assert_eq!(failed(Mode::DeletesConsumedRow), Vec::<&str>::new());
    assert_eq!(failed_contact(Mode::DeletesConsumedRow), Vec::<&str>::new());
}

#[test]
fn reviving_a_consumed_invitation_on_a_duplicate_is_detected() {
    assert_eq!(
        reasons(Mode::RevivesConsumedOnDuplicate),
        no_overwrite_reason("member: consumed duplicate: no longer consumed")
    );
}

#[test]
fn reviving_a_consumed_invitation_without_counting_it_is_detected() {
    assert_eq!(
        reasons(Mode::RevivesConsumedUncounted),
        no_overwrite_reason("member: consumed duplicate: something changed")
    );
}

#[test]
fn dropping_the_previous_invitation_is_detected() {
    assert_eq!(
        reasons(Mode::DropsPreviousUnconsumed),
        no_overwrite_reason("member: second issue: records=2 rows=0")
    );
}

#[test]
fn refusing_an_unconsumed_duplicate_contact_also_passes() {
    assert_eq!(failed(Mode::RefusesUnconsumedContact), Vec::<&str>::new());
    assert_eq!(
        failed_contact(Mode::RefusesUnconsumedContact),
        Vec::<&str>::new()
    );
}

#[test]
fn correct_fake_passes_all() {
    assert_eq!(failed(Mode::Correct), Vec::<&str>::new());
}

#[test]
fn ignoring_the_condition_is_detected() {
    assert_eq!(
        failed(Mode::IgnoresCondition),
        [
            "SESS-38/issue-condition",
            "SESS-38/issue-condition-before-duplicate",
            "SESS-38/issue-after-session-renewal",
            "SESS-38/issue-interleaved-revocation",
            "SESS-19/issue-acting-idle",
        ]
    );
}

#[test]
fn checking_the_duplicate_first_is_detected() {
    assert_eq!(
        failed(Mode::ChecksDuplicateFirst),
        [
            "SESS-38/issue-condition-before-duplicate",
            "SESS-19/issue-acting-idle"
        ]
    );
}

#[test]
fn dropping_the_record_is_detected() {
    assert_eq!(
        failed(Mode::DropsRecord),
        [
            "LIFE-7/issue-then-redeem",
            "LIFE-7/issue-no-overwrite",
            "HOST-11/issue-two-records",
            "AUDB-2/issue-injection",
            "AUDB-2/issue-concurrent",
            "SESS-19/issue-acting-idle",
        ]
    );
}

#[test]
fn overwriting_a_duplicate_is_detected() {
    assert_eq!(
        failed(Mode::Overwrites),
        ["LIFE-7/issue-no-overwrite", "AUDB-2/issue-concurrent"]
    );
}

#[test]
fn ignoring_the_owner_is_detected() {
    assert_eq!(failed(Mode::IgnoresOwner), ["SESS-38/issue-condition"]);
}

#[test]
fn ignoring_the_revocation_is_detected() {
    assert_eq!(
        failed(Mode::IgnoresRevocation),
        [
            "SESS-38/issue-condition",
            "SESS-38/issue-condition-before-duplicate",
            "SESS-38/issue-interleaved-revocation",
        ]
    );
}

#[test]
fn ignoring_the_session_expiry_is_detected() {
    assert_eq!(
        failed(Mode::IgnoresSessionExpiry),
        ["SESS-38/issue-condition"]
    );
}

#[test]
fn ignoring_the_scope_is_detected() {
    assert_eq!(failed(Mode::IgnoresScope), ["SESS-38/issue-condition"]);
}

#[test]
fn ignoring_the_record_kind_is_detected() {
    assert_eq!(failed(Mode::IgnoresRecordKind), ["HOST-12/issue-bad-kinds"]);
}

#[test]
fn separating_existence_from_validity_is_detected() {
    assert_eq!(
        failed(Mode::SeparatesExistenceFromValidity),
        ["SESS-38/issue-condition"]
    );
}

#[test]
fn separating_validity_from_owner_is_detected() {
    assert_eq!(
        failed(Mode::SeparatesValidityFromOwner),
        ["SESS-38/issue-condition"]
    );
}

#[test]
fn keeping_the_id_on_renewal_passes_all() {
    assert_eq!(failed(Mode::KeepsIdOnRenewal), Vec::<&str>::new());
}

#[test]
fn accepting_a_replaced_id_is_detected() {
    assert_eq!(
        failed(Mode::AcceptsReplacedId),
        ["SESS-38/issue-after-session-renewal"]
    );
}

#[test]
fn dropping_the_second_record_is_detected() {
    assert_eq!(
        failed(Mode::DropsSecondRecord),
        ["HOST-11/issue-two-records"]
    );
}

#[test]
fn splitting_the_duplicate_check_is_detected() {
    assert_eq!(
        failed(Mode::SplitsDuplicateCheck),
        ["AUDB-2/issue-concurrent"]
    );
}

#[test]
fn leaving_the_row_on_record_failure_is_detected() {
    assert_eq!(
        failed(Mode::LeavesRowOnRecordFailure),
        ["AUDB-2/issue-injection"]
    );
}

#[test]
fn writing_after_an_interleaved_revocation_is_detected() {
    assert_eq!(
        failed(Mode::SplitsSessionCheck),
        ["SESS-38/issue-interleaved-revocation"]
    );
}

// 挟んだ発行の `Retryable` は、何も反映しなければ、呼び直した普通の発行の結果で判定する。
#[test]
fn a_retryable_interleaved_issue_that_writes_nothing_passes() {
    assert_eq!(failed(Mode::RetryableAfterChange), Vec::<&str>::new());
}

#[test]
fn a_retryable_that_writes_is_detected() {
    assert_eq!(
        failed(Mode::RetryableAfterWrite),
        ["SESS-38/issue-interleaved-revocation"]
    );
}

/// 連絡先の表で不合格になったケースの ID。
fn failed_contact(mode: Mode) -> Vec<&'static str> {
    let table = issue_contact_cases::<Fake>();
    let run = block_on(run_cases(
        "fake",
        || Fake {
            mode,
            tables: Mutex::default(),
        },
        &table,
    ));
    assert_eq!(run.executed(), 4);
    run.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

#[test]
fn correct_fake_passes_the_contact_cases() {
    assert_eq!(failed_contact(Mode::Correct), Vec::<&str>::new());
}

#[test]
fn ignoring_the_registered_contact_is_detected() {
    assert_eq!(
        failed_contact(Mode::IgnoresRegisteredContact),
        [
            "LIFE-18/issue-registered-contact",
            "LIFE-18/issue-registered-without-invitation",
            "LIFE-18/issue-registered-phone",
        ]
    );
}

#[test]
fn comparing_the_raw_contact_is_detected() {
    assert_eq!(
        failed_contact(Mode::ComparesRawContact),
        ["LIFE-18/issue-registered-contact"]
    );
}

#[test]
fn comparing_the_stored_raw_contact_with_the_key_is_detected() {
    assert_eq!(
        failed_contact(Mode::ComparesStoredRawToKey),
        ["LIFE-18/issue-registered-contact"]
    );
}

#[test]
fn checking_only_consumed_invitation_contacts_is_detected() {
    assert_eq!(
        failed_contact(Mode::ChecksConsumedInvitationContacts),
        ["LIFE-18/issue-registered-without-invitation"]
    );
}

#[test]
fn leaving_the_row_on_a_refused_contact_is_detected() {
    assert_eq!(
        failed_contact(Mode::LeavesRowOnRefusedContact),
        [
            "LIFE-18/issue-registered-contact",
            "LIFE-18/issue-registered-without-invitation",
            "LIFE-18/issue-registered-phone",
        ]
    );
}

#[test]
fn checking_the_contact_before_the_condition_is_detected() {
    assert_eq!(
        failed_contact(Mode::ChecksContactFirst),
        ["LIFE-18/issue-condition-before-contact"]
    );
}

#[test]
fn recording_a_refused_contact_is_detected() {
    assert_eq!(
        failed_contact(Mode::RecordsRefusedContact),
        [
            "LIFE-18/issue-registered-contact",
            "LIFE-18/issue-registered-without-invitation",
            "LIFE-18/issue-registered-phone",
        ]
    );
}

/// role の表で不合格になったケースの ID。
fn failed_role(mode: Mode) -> Vec<&'static str> {
    let table = issue_role_cases::<Fake>();
    let run = block_on(run_cases(
        "fake",
        || Fake {
            mode,
            tables: Mutex::default(),
        },
        &table,
    ));
    assert_eq!(run.executed(), 4);
    run.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

#[test]
fn correct_fake_passes_the_role_cases() {
    assert_eq!(failed_role(Mode::Correct), Vec::<&str>::new());
}

#[test]
fn creating_always_a_member_is_detected() {
    assert_eq!(
        failed_role(Mode::AlwaysMember),
        [
            "LIFE-10/issue-administrator-role",
            "LIFE-10/roles-do-not-mix",
        ]
    );
}

#[test]
fn creating_always_an_administrator_is_detected() {
    assert_eq!(
        failed_role(Mode::AlwaysAdministrator),
        [
            "LIFE-10/issue-default-role-is-member",
            "LIFE-10/roles-do-not-mix",
        ]
    );
}

#[test]
fn using_the_last_issued_role_is_detected() {
    assert_eq!(
        failed_role(Mode::UsesLastIssuedRole),
        ["LIFE-10/roles-do-not-mix"]
    );
}

#[test]
fn ignoring_the_role_and_kind_match_is_detected() {
    assert_eq!(
        failed_role(Mode::IgnoresRoleKind),
        ["HOST-12/issue-role-kind-mismatch"]
    );
}

#[test]
fn recording_an_administrator_issue_as_a_member_issue_is_detected() {
    assert_eq!(
        failed_role(Mode::RecordsAdministratorAsMember),
        [
            "LIFE-10/issue-administrator-role",
            "LIFE-10/roles-do-not-mix",
            "HOST-12/issue-role-kind-mismatch",
        ]
    );
}

/// 連絡先の表で不合格になったケースの ID と理由。
fn contact_reasons(mode: Mode) -> Vec<(&'static str, String)> {
    let table = issue_contact_cases::<Fake>();
    let run = block_on(run_cases(
        "fake",
        || Fake {
            mode,
            tables: Mutex::default(),
        },
        &table,
    ));
    assert_eq!(run.executed(), 4);
    run.outcomes()
        .iter()
        .filter_map(|o| o.failure().map(|f| (o.id(), f.to_owned())))
        .collect()
}

fn expected(all: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    all.iter()
        .map(|(id, reason)| (*id, (*reason).to_owned()))
        .collect()
}

#[test]
fn ignoring_the_condition_only_for_administrators_is_detected() {
    let got = reasons(Mode::AdminIgnoresCondition);
    assert_eq!(
        got.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        [
            "SESS-38/issue-condition",
            "SESS-38/issue-condition-before-duplicate",
            "SESS-38/issue-after-session-renewal",
            "SESS-38/issue-interleaved-revocation",
        ]
    );
    assert!(got.iter().all(|(_, r)| r.starts_with("administrator: ")));
}

#[test]
fn keeping_an_administrator_invitation_forever_is_detected() {
    assert_eq!(
        reasons(Mode::AdminKeepsExpiryForever),
        expected(&[
            (
                "LIFE-7/issue-then-redeem",
                "administrator: at expiry: not expired"
            ),
            (
                "LIFE-7/issue-no-overwrite",
                "administrator: duplicate: expiry overwritten"
            ),
        ])
    );
}

#[test]
fn never_consuming_an_administrator_invitation_is_detected() {
    assert_eq!(
        reasons(Mode::AdminNeverConsumed),
        expected(&[
            (
                "LIFE-7/issue-then-redeem",
                "administrator: replay: not refused"
            ),
            (
                "LIFE-7/issue-no-overwrite",
                "administrator: consumed duplicate: no longer consumed"
            ),
        ])
    );
}

#[test]
fn ignoring_the_registered_contact_only_for_administrators_is_detected() {
    assert_eq!(
        contact_reasons(Mode::AdminIgnoresRegisteredContact),
        expected(&[
            (
                "LIFE-18/issue-registered-contact",
                "administrator: same: not already_registered"
            ),
            (
                "LIFE-18/issue-registered-without-invitation",
                "administrator: without invitation: not already_registered"
            ),
            (
                "LIFE-18/issue-registered-phone",
                "administrator: phone: not already_registered"
            ),
        ])
    );
}

#[test]
fn writing_an_administrator_invitation_after_a_revocation_is_detected() {
    assert_eq!(
        reasons(Mode::AdminSplitsSessionCheck),
        expected(&[(
            "SESS-38/issue-interleaved-revocation",
            "administrator: written after revocation: records=1 rows=1"
        )])
    );
}

#[test]
fn skipping_the_contact_at_an_administrator_redemption_is_detected() {
    assert_eq!(
        contact_reasons(Mode::AdminIgnoresContactAtRedemption),
        expected(&[(
            "LIFE-18/issue-registered-without-invitation",
            "administrator: late holder: redeem not refused"
        )])
    );
}

#[test]
fn separate_tables_by_role_pass_all() {
    assert_eq!(failed(Mode::SplitsTablesByRole), Vec::<&str>::new());
    assert_eq!(failed_contact(Mode::SplitsTablesByRole), Vec::<&str>::new());
    assert_eq!(failed_role(Mode::SplitsTablesByRole), Vec::<&str>::new());
}

#[test]
fn skipping_the_creation_record_only_for_administrators_is_detected() {
    assert_eq!(
        reasons(Mode::AdminSkipsCreationRecord),
        expected(&[
            (
                "LIFE-7/issue-then-redeem",
                "administrator: redeem: principals=1 credentials=1 records=0 contacts=1 roles=1 \
                attempts=1"
            ),
            (
                "AUDB-2/redeem-injection",
                "administrator: AfterConsume: retry: principals=1 credentials=1 records=0 \
                contacts=1 roles=1 attempts=1"
            ),
        ])
    );
    let table = issue_role_cases::<Fake>();
    let run = block_on(run_cases(
        "fake",
        || Fake {
            mode: Mode::AdminSkipsCreationRecord,
            tables: Mutex::default(),
        },
        &table,
    ));
    let got: Vec<_> = run
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(|f| (o.id(), f.to_owned())))
        .collect();
    assert_eq!(
        got,
        expected(&[
            (
                "LIFE-10/issue-administrator-role",
                "redeem: creation record"
            ),
            ("LIFE-10/roles-do-not-mix", "redeem: creation record"),
        ])
    );
}

#[test]
fn leaving_an_administrator_principal_on_failure_is_detected() {
    assert_eq!(
        reasons(Mode::AdminLeavesPrincipalOnFailure),
        expected(&[(
            "AUDB-2/redeem-injection",
            "administrator: AfterConsume: partial: principals=1 credentials=1 records=0 \
                contacts=1 roles=1 attempts=1"
        )])
    );
}

// SESS-19: 無操作の期限の条件だけを壊した実装は、そのケースだけで落ちる。
#[test]
fn breaking_the_idle_condition_of_the_issue_is_detected() {
    for idle in IDLE_FAULTS {
        let got = failed(Mode::Idle(idle));
        println!("{idle:?}: {got:?}");
        assert_eq!(got, vec!["SESS-19/issue-acting-idle"], "{idle:?}");
    }
}

// THRT-25: 切れたセッションでは、登録済みの連絡先も条件の不成立より先に見ない。
#[test]
fn checking_the_registered_contact_before_the_idle_condition_is_detected() {
    assert_eq!(
        failed(Mode::RegisteredContactBeforeIdle),
        vec!["SESS-19/issue-acting-idle"]
    );
}

// THRT-25: 切れたセッションの重複は、条件の不成立より先に見ない。
#[test]
fn checking_the_duplicate_before_the_idle_condition_is_detected() {
    assert_eq!(
        failed(Mode::DuplicateBeforeIdle),
        vec!["SESS-19/issue-acting-idle"]
    );
}
