//! 領域「復旧の完了」の契約テストの本体（TASK-621 3/6。AUDB-54）。
//!
//! 完了の各段の後と commit の直前で失敗を注入し、全部が元に戻ることを戻り値と読み返しで判定する。
//! 型・trait・ケースの名前は仮称で、人の確認待ち。失敗の理由は点の名前・試行・項目名・件数だけ（SECR-23〜27）。
//! 4/6 は失敗の後の再試行（同じ復旧セッション）と、切れた後の残りのコードでの始め直し。
//! 6/6 は開始の失敗の注入（`start`）・同時実行（`race`）と、一式の対応表 `SUITE`。
//! 開始の拒否（秘密部の不一致・別の本人・存在しないコード）は [`rejection_cases`]（TASK-718。`SUITE` には含めない）。
//! スコープが未保存のセッションでの完了の拒否は [`unscoped_session_cases`]（TASK-753 6/6。`IDLK-16`。対応表 `SUITE` には含めず、入口の `suite::recovery_flow` で流す）。
//! 開始が作った復旧セッションを通常のスコープへ広げられないことは [`started_session_scope_cases`]（`IDLK-16`。対応表 `SUITE` には含めず、入口の `suite::recovery_flow` で流す）。
//! 開始と再発行・別の開始との競合は [`start_race_cases`]（`LIFE-24`・`LIFE-28`・`AUDB-2`。対応表 `SUITE` には含めず、入口の `suite::recovery_flow` で流す）。
//! 再発行と完了が復旧セッションを失効させることは [`reissue_revocation_cases`]・[`reissue_held_revocation_cases`]（`LIFE-28`・`AUDB-2`。対応表 `SUITE` には含めず、入口の `suite::recovery_flow` で流す）。
//! 5/6 は旧い passkey の全削除（失効の印）と失効の通知の記録が同じトランザクションで残る・戻ること。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-54` の確定にも数えない（ACPT-7）。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialId, LedgerRecord, NewCredential, NewRecoveryCode, PresentedRecoveryCode,
    PrincipalId, Recorded, RecoveryCodeId, RecoveryCompletion, RecoveryFlowStore, RecoveryStart,
    SessionId, StoreError,
};
use fandhe_auth_secret::SecretString;
use std::fmt;
use std::future::Future;

mod held;
mod race;
mod reissue_revokes;
mod rejection;
mod session_condition;
mod start;
mod start_race;
mod started_scope;
mod unscoped_session;

pub use race::race_cases;
pub use reissue_revokes::{
    RecoveryFlowReissueControl, ReissueInjectionPoint, reissue_held_revocation_cases,
    reissue_revocation_cases,
};
pub use rejection::rejection_cases;
pub use session_condition::session_condition_cases;
pub use start::{RecoveryFlowInterruptedStart, StartInjection, start_cases};
pub use start_race::{HeldOrder, HeldStartOutcome, RecoveryFlowInterleavedStart, start_race_cases};
pub use started_scope::started_session_scope_cases;
pub use unscoped_session::{RecoveryFlowUnscopedSessionSeed, unscoped_session_cases};

/// 点ごとの試行の回数（試験の値で要件の値ではない。AUDB-23）。
const ATTEMPTS: usize = 20;
/// 固定の時刻と期限。
const NOW: i64 = 1_000;
const EXPIRES: i64 = 1_000_000;
const COMPLETE_AT: i64 = NOW + 10;
/// 新しい復旧コードの本数と、旧いコードの本数。
pub(super) const NEW_CODES: usize = 8;
const OLD_CODES: usize = 3;
/// ケースごとの ID の先頭の印。
const CASE_CONTROL: u8 = 0xC1;
const CASE_INJECT: u8 = 0xC2;
const CASE_RETRY: u8 = 0xC3;
const CASE_RESTART: u8 = 0xC4;
const CASE_NOTICE: u8 = 0xC5;
/// 準備で入れる旧い passkey の本数（`RecoveryFlowFixture::plan` と同じ）。
const OLD_CREDENTIALS: usize = 2;
/// 注入なしの成功の識別部（注入点の番号と重ならない）。
const SUB_SUCCESS: u8 = 7;
/// 再試行の点ごとの回数（試験の値で要件の値ではない。AUDB-23）。
const RETRY_ATTEMPTS: usize = 5;
/// 短い期限と、それより後の時刻。
const SHORT_EXPIRES: i64 = NOW + 50;
const LATER: i64 = NOW + 100;

/// 完了で失敗を注入する位置（仮称・人の確認待ち）。位置は文の番号でなく契約の意味で決める。
///
/// 注入点を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompleteInjection {
    /// 復旧セッションの使用済み化の後。
    AfterMarkUsed,
    /// 旧い passkey の全削除の後。
    AfterRevokeCredentials,
    /// 新しい passkey の登録の後。
    AfterRegisterCredential,
    /// 残りのコードの失効の後、新しいコードの保存の前。
    AfterRevokeCodes,
    /// 新しいコードの保存の後。
    AfterReissueCodes,
    /// セッション等の失効と通知の記録の後。
    AfterRevocation,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

pub(super) const POINTS: [(CompleteInjection, u8); 7] = [
    (CompleteInjection::AfterMarkUsed, 0),
    (CompleteInjection::AfterRevokeCredentials, 1),
    (CompleteInjection::AfterRegisterCredential, 2),
    (CompleteInjection::AfterRevokeCodes, 3),
    (CompleteInjection::AfterReissueCodes, 4),
    (CompleteInjection::AfterRevocation, 5),
    (CompleteInjection::BeforeCommit, 6),
];

/// 準備の内容（仮称）。本人・旧い passkey・未使用のコード・本人に結び付く他セッションを 1 度に入れる。
pub struct RecoverySeedPlan {
    /// 本人。
    pub principal: PrincipalId,
    /// 旧い passkey。
    pub credentials: Vec<CredentialId>,
    /// 未使用のコード。
    pub codes: Vec<PresentedRecoveryCode>,
    /// 本人に結び付く他セッション。復旧用でない通常のスコープで置く（完了に使えないことを見る）。
    /// 開始との競合の表は、再発行の操作中のセッションにも使う。
    pub other_session: SessionId,
    /// 他セッションのクライアントの印。
    pub other_client: Vec<u8>,
}

/// 試験の準備専用（仮称）。契約の操作ではない。既定の実装は置かない（HOST-23）。
/// `other_session` は有効な通常のスコープのセッションとして保存する。
/// 同じ本人に 2 回目を呼んだときは、前の内容を置き換えずに足す（2 本目の通常のセッションを置くのに使う）。
/// `ledger_backed` の表を流す場合、入れた passkey は `RevocationStore` の失効からも見えるようにする。
pub trait RecoveryFlowSeed: Send + Sync {
    /// `plan` の内容を保存する。
    fn seed_recovery_flow(
        &self,
        plan: RecoverySeedPlan,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の注入つきの完了（仮称）。契約の `complete_recovery` と同じ文の並びを同じトランザクションで流し、
/// `at` の位置で失敗させて commit しない。文を写した別の経路で代えない。既定の実装は置かない（HOST-23）。
pub trait RecoveryFlowInterruptedComplete: Send + Sync {
    /// `at` で失敗させる完了。成功も拒否も返さず、全てを無かったことにする。
    fn complete_recovery_interrupted(
        &self,
        completion: Recorded<RecoveryCompletion>,
        at: CompleteInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 本人の復旧に関わる状態の件数（観測用）。ID・秘密部・セッション値を持たない。
///
/// 通知・記録の件数は表全体の数で、直列の前後比較でだけ意味を持つ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryObservation {
    /// 失効の印のない passkey。
    pub valid_credentials: usize,
    /// passkey の行の総数（失効の印のあるものを含む）。
    pub credential_rows: usize,
    /// 未使用で失効していないコード。
    pub unused_codes: usize,
    /// 使用済みのコード。
    pub consumed_codes: usize,
    /// 失効したコード。使用済みの行に失効の印があれば、それも数える。
    pub revoked_codes: usize,
    /// 失効していない復旧セッションでない本人のセッション。
    pub active_other_sessions: usize,
    /// 失効していない復旧セッション。
    pub active_recovery_sessions: usize,
    /// 失効の通知の件数。
    pub notices: usize,
    /// 変更の記録の件数。
    pub records: usize,
}

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
pub trait RecoveryFlowReadBack: Send + Sync {
    /// 本人の状態の件数。
    fn observe_recovery(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<RecoveryObservation, StoreError>> + Send;
}

/// 復旧の完了の契約のケース表。[0] 注入なしの対照、[1] 各段の後と commit 直前の失敗の注入、
/// [2] 失敗の後の同じ復旧セッションでの再試行、[3] 切れた後の残りのコードでの始め直し、
/// [4] 全削除の印と失効の通知の記録が同時にそろう・同時に無い（AUDB-54）。
pub fn cases<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowInterruptedComplete + RecoveryFlowReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-54/complete-control",
            run: complete_control::<S>,
        },
        Case {
            id: "AUDB-54/complete-injection",
            run: complete_injection::<S>,
        },
        Case {
            id: "AUDB-54/complete-retry-same-session",
            run: complete_retry::<S>,
        },
        Case {
            id: "AUDB-54/restart-after-session-expiry",
            run: restart_after_expiry::<S>,
        },
        Case {
            id: "AUDB-54/credential-revocation-and-notice-same-tx",
            run: revocation_and_notice::<S>,
        },
    ]
}

/// 一式（`cases`・`start_cases`・`race_cases`・`session_condition_cases`）の各ケースと、対応づける行の対応表（仮称）。
///
/// 対応づけは試験の読みで、行の充足を主張しない。`LIFE-32`（旧い refresh・資格情報・`jti` の失効）は契約のケースに無い。
/// `LIFE-33` は失効と通知の記録が同じトランザクションで残る部分だけで、通知の種別の一致は未決。
pub const SUITE: [(&str, &str); 12] = [
    ("AUDB-54/complete-control", "LIFE-31"),
    ("AUDB-54/complete-injection", "LIFE-30"),
    ("AUDB-54/complete-retry-same-session", "LIFE-30"),
    ("AUDB-54/restart-after-session-expiry", "LIFE-30"),
    (
        "AUDB-54/credential-revocation-and-notice-same-tx",
        "LIFE-33",
    ),
    ("AUDB-54/start-control", "AUDB-54"),
    ("AUDB-54/start-injection", "LIFE-30"),
    ("AUDB-54/race-complete-same-session", "AUDB-54"),
    ("AUDB-54/race-complete-two-sessions", "AUDB-54"),
    ("AUDB-54/race-start-same-code", "AUDB-54"),
    ("AUDB-54/complete-other-principal-session", "LIFE-24"),
    ("AUDB-54/complete-non-recovery-session", "LIFE-29"),
];

fn id16(case: u8, sub: u8, attempt: usize, kind: u8, n: u8) -> Vec<u8> {
    let mut v = vec![case, sub, kind, n];
    v.extend_from_slice(&(attempt as u32).to_be_bytes());
    v.extend_from_slice(&[0; 8]);
    v
}

/// 実行時に生成する値（SECR-23・SECR-26）。リテラルを書かない。
/// 呼ぶたびに違う値になる（同じ引数でも一致しない）。
fn runtime_hex(tag: u8, attempt: usize, n: u8) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_usize(attempt);
        h.write_u8(n);
        h.write_u64(salt);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

/// 呼ぶたびに違う値になる。
fn runtime_secret(tag: u8, attempt: usize, n: u8) -> SecretString {
    SecretString::new(runtime_hex(tag, attempt, n))
}

/// 試験の入れ物（仮称）。旧いコードの秘密部を実行時に作って持つ。`Debug` は固定の文字列（SECR-11・SECR-13）。
pub(super) struct RecoveryFlowFixture {
    case: u8,
    sub: u8,
    attempt: usize,
    secrets: Vec<SecretString>,
}

impl fmt::Debug for RecoveryFlowFixture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryFlowFixture(..)")
    }
}

impl RecoveryFlowFixture {
    pub(super) fn new(case: u8, sub: u8, attempt: usize) -> Self {
        let secrets = (0..OLD_CODES as u8)
            .map(|n| runtime_secret(case ^ sub, attempt, n))
            .collect();
        Self {
            case,
            sub,
            attempt,
            secrets,
        }
    }

    fn id(&self, kind: u8, n: u8) -> Vec<u8> {
        id16(self.case, self.sub, self.attempt, kind, n)
    }

    pub(super) fn principal(&self) -> Option<PrincipalId> {
        PrincipalId::new(self.id(1, 0))
    }

    /// 秘密部は複製できないので、値から入れ物を作り直す。`expose` は作り直しの直前だけ（SECR-16）。
    fn code(&self, n: usize) -> Option<PresentedRecoveryCode> {
        PresentedRecoveryCode::new(
            self.principal()?,
            RecoveryCodeId::new(self.id(3, n as u8))?,
            SecretString::new(self.secrets.get(n)?.expose().to_owned()),
        )
    }

    /// `other_session` は呼ぶたびに違う値になる。保存先に置いた値は呼び出し元が持つ。
    pub(super) fn plan(&self) -> Option<RecoverySeedPlan> {
        Some(RecoverySeedPlan {
            principal: self.principal()?,
            credentials: (0..OLD_CREDENTIALS as u8)
                .map(|n| CredentialId::new(self.id(2, n)))
                .collect::<Option<_>>()?,
            codes: (0..OLD_CODES)
                .map(|n| self.code(n))
                .collect::<Option<_>>()?,
            other_session: SessionId::new(runtime_hex(self.case, self.attempt, 0xA0))?,
            other_client: self.id(5, 0),
        })
    }

    pub(super) fn recovery_session(&self) -> Option<SessionId> {
        self.recovery_session_n(0xA1)
    }

    fn recovery_session_n(&self, n: u8) -> Option<SessionId> {
        SessionId::new(runtime_hex(self.case, self.attempt, n))
    }

    pub(super) fn start(&self, session: &SessionId) -> Option<Recorded<RecoveryStart>> {
        self.start_with(0, session, EXPIRES, NOW)
    }

    fn start_with(
        &self,
        code_index: usize,
        session: &SessionId,
        expires_at_ms: i64,
        at_ms: i64,
    ) -> Option<Recorded<RecoveryStart>> {
        Some(record(RecoveryStart::new(
            self.code(code_index)?,
            session.clone(),
            expires_at_ms,
            at_ms,
        )?))
    }

    /// 同時実行の競争者 `k` ごとに、新しい passkey・新しいコードの ID と秘密部を変えた完了の入力。
    /// ID が衝突して負け側が別の理由で拒否され、成功 1 件が偽の合格にならないようにする。
    fn completion_n(
        &self,
        session: &SessionId,
        at_ms: i64,
        k: u8,
    ) -> Option<Recorded<RecoveryCompletion>> {
        let credential =
            NewCredential::new(self.principal()?, CredentialId::new(self.id(0x60 + k, 0))?);
        let codes: Vec<NewRecoveryCode> = (0..NEW_CODES as u8)
            .map(|n| {
                NewRecoveryCode::new(
                    RecoveryCodeId::new(self.id(0x40 + k, n))?,
                    runtime_secret(self.case ^ k, self.attempt, 0xB0 + n),
                )
            })
            .collect::<Option<_>>()?;
        Some(record(RecoveryCompletion::new(
            session.clone(),
            credential,
            codes,
            at_ms,
        )?))
    }

    pub(super) fn completion(&self, session: &SessionId) -> Option<Recorded<RecoveryCompletion>> {
        self.completion_at(session, COMPLETE_AT)
    }

    /// 完了の入力は複製できないので、再試行のたびに同じ識別部で作り直す。
    fn completion_at(
        &self,
        session: &SessionId,
        at_ms: i64,
    ) -> Option<Recorded<RecoveryCompletion>> {
        Some(record(self.input_body(session, at_ms)?))
    }

    /// 旧い passkey ごとの台帳の記録を添えた完了の入力。
    pub(super) fn input_with_records(
        &self,
        session: &SessionId,
        records: Vec<LedgerRecord>,
    ) -> Option<Recorded<RecoveryCompletion>> {
        let body = self.input_body(session, COMPLETE_AT)?;
        Some(record(body.with_ledger_records(records)?))
    }

    fn input_body(&self, session: &SessionId, at_ms: i64) -> Option<RecoveryCompletion> {
        let credential = NewCredential::new(self.principal()?, CredentialId::new(self.id(4, 0))?);
        let codes: Vec<NewRecoveryCode> = (0..NEW_CODES as u8)
            .map(|n| {
                NewRecoveryCode::new(
                    RecoveryCodeId::new(self.id(6, n))?,
                    runtime_secret(self.case, self.attempt, 0xB0 + n),
                )
            })
            .collect::<Option<_>>()?;
        RecoveryCompletion::new(session.clone(), credential, codes, at_ms)
    }
}

/// 存在しないコードの開始の拒否。ほかの使えないコードと、競合で負けた開始の拒否の基準にする（THRT-25）。
async fn unknown_code_rejection<S: RecoveryFlowStore>(
    store: &S,
    fx: &RecoveryFlowFixture,
    label: &str,
) -> Result<Result<(), StoreError>, String> {
    let code = PresentedRecoveryCode::new(
        fx.principal().ok_or("principal")?,
        RecoveryCodeId::new(fx.id(7, 0)).ok_or("code")?,
        fx.secrets.first().ok_or("secret")?.clone(),
    )
    .ok_or("code")?;
    let session = fx.recovery_session_n(0x50).ok_or("session")?;
    let start = RecoveryStart::new(code, session, EXPIRES, NOW).ok_or("start")?;
    let got = store.start_recovery(record(start)).await;
    if !matches!(got, Err(StoreError::Rejected(_))) {
        return Err(format!("{label}: unknown code not rejected"));
    }
    Ok(got)
}

/// 前後で増えた（変更の記録, 失効の通知）の件数。
fn added(before: &RecoveryObservation, after: &RecoveryObservation) -> (usize, usize) {
    (
        after.records.saturating_sub(before.records),
        after.notices.saturating_sub(before.notices),
    )
}

fn record<C>(c: C) -> Recorded<C> {
    Recorded::new(c, ChangeKind::Revocation).with_kind(ChangeKind::Issuance)
}

/// 準備と開始までを済ませ、完了の入力と開始後の観測を返す。
async fn prepare<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
    fx: &RecoveryFlowFixture,
    session: &SessionId,
    label: &str,
) -> Result<(Recorded<RecoveryCompletion>, RecoveryObservation), String> {
    let plan = fx.plan().ok_or("plan")?;
    prepare_with(store, fx, plan, session, label).await
}

/// [`prepare`] と同じで、準備の内容を呼び出し側が渡す（置く値を控えるケース用）。
async fn prepare_with<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
    fx: &RecoveryFlowFixture,
    plan: RecoverySeedPlan,
    session: &SessionId,
    label: &str,
) -> Result<(Recorded<RecoveryCompletion>, RecoveryObservation), String> {
    let principal = fx.principal().ok_or("principal")?;
    store
        .seed_recovery_flow(plan)
        .await
        .map_err(|_| format!("{label}: seed failed"))?;
    store
        .start_recovery(fx.start(session).ok_or("start")?)
        .await
        .map_err(|_| format!("{label}: start failed"))?;
    let before = store
        .observe_recovery(&principal)
        .await
        .map_err(|_| format!("{label}: read back failed"))?;
    Ok((fx.completion(session).ok_or("completion")?, before))
}

/// 注入のケースの「事前と等しい」判定が空振りしない確認（再試行は [2]・[3]）:
/// 注入なしの完了が成功し、新しい passkey・新しいコードが入り、旧いものと復旧セッションが無効になること。
fn complete_control<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowInterruptedComplete + RecoveryFlowReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let fx = RecoveryFlowFixture::new(CASE_CONTROL, 0, 0);
        let principal = fx.principal().ok_or("principal")?;
        let session = fx.recovery_session().ok_or("session")?;
        let (completion, before) = prepare(store, &fx, &session, "control").await?;
        store
            .complete_recovery(completion)
            .await
            .map_err(|_| "control: complete failed".to_owned())?;
        let after = store
            .observe_recovery(&principal)
            .await
            .map_err(|_| "control: read back failed".to_owned())?;
        let mut bad: Vec<&str> = Vec::new();
        if after.valid_credentials != 1 {
            bad.push("valid_credentials");
        }
        if after.credential_rows != before.credential_rows + 1 {
            bad.push("credential_rows");
        }
        if after.unused_codes != NEW_CODES {
            bad.push("unused_codes");
        }
        if after.active_recovery_sessions != 0 {
            bad.push("active_recovery_sessions");
        }
        if after.active_other_sessions != 0 {
            bad.push("active_other_sessions");
        }
        if after == before {
            bad.push("unchanged");
        }
        if bad.is_empty() {
            Ok(())
        } else {
            Err(format!("control: unexpected state: {}", bad.join(",")))
        }
    })
}

/// AUDB-54: 点ごとに 20 回、注入つきの完了が成功も拒否も返さず、事後の観測が事前と完全に等しいこと。
/// 読み替えの要求（旧い passkey を消したのに新しい passkey が無い状態が 0 件、途中の失敗で旧い passkey と
/// 残りのコードが失われた件数 0 件）は、項目ごとに名前を付けて独立に確かめる。
fn complete_injection<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowInterruptedComplete + RecoveryFlowReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, sub) in POINTS {
            for attempt in 0..ATTEMPTS {
                let label = format!("{at:?} attempt {attempt}");
                let fx = RecoveryFlowFixture::new(CASE_INJECT, sub, attempt);
                let principal = fx.principal().ok_or("principal")?;
                let session = fx.recovery_session().ok_or("session")?;
                let (completion, before) = prepare(store, &fx, &session, &label).await?;

                let interrupted = store.complete_recovery_interrupted(completion, at).await;
                if interrupted.is_ok() || matches!(interrupted, Err(StoreError::Rejected(_))) {
                    return Err(format!("{label}: injection not effective"));
                }
                let after = store
                    .observe_recovery(&principal)
                    .await
                    .map_err(|_| format!("{label}: read back failed"))?;
                let mut bad: Vec<&str> = Vec::new();
                if after.valid_credentials == 0
                    || after.valid_credentials != before.valid_credentials
                {
                    bad.push("valid_credentials");
                }
                if after.unused_codes != before.unused_codes {
                    bad.push("unused_codes");
                }
                if after.active_recovery_sessions != before.active_recovery_sessions {
                    bad.push("recovery_session_used");
                }
                if after.credential_rows != before.credential_rows {
                    bad.push("new_credential_rows");
                }
                if after != before {
                    bad.push("state_changed");
                }
                if !bad.is_empty() {
                    return Err(format!("{label}: not rolled back: {}", bad.join(",")));
                }
            }
        }
        Ok(())
    })
}

/// 完了を失敗させた後、同じ復旧セッションで完了を出し直すと成功すること（AUDB-54。読み替えは `D-2026-12-12-13` の (3)(b)）。
/// 失敗を繰り返しても復旧セッションを使い切らず、成功は 1 回だけで、使ったコードは戻らない。
fn complete_retry<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowInterruptedComplete + RecoveryFlowReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for (i, (at, sub)) in POINTS.into_iter().enumerate() {
            let second = POINTS[(i + 1) % POINTS.len()].0;
            for attempt in 0..RETRY_ATTEMPTS {
                let label = format!("retry {at:?} attempt {attempt}");
                let fx = RecoveryFlowFixture::new(CASE_RETRY, sub, attempt);
                let principal = fx.principal().ok_or("principal")?;
                let session = fx.recovery_session().ok_or("session")?;
                let (first, before) = prepare(store, &fx, &session, &label).await?;
                let mut first = Some(first);

                for point in [at, second] {
                    let completion = match first.take() {
                        Some(c) => c,
                        None => fx.completion(&session).ok_or("completion")?,
                    };
                    let r = store.complete_recovery_interrupted(completion, point).await;
                    if r.is_ok() || matches!(r, Err(StoreError::Rejected(_))) {
                        return Err(format!("{label}: injection not effective"));
                    }
                    let now = observe(store, &principal, &label).await?;
                    if now != before {
                        return Err(format!("{label}: not rolled back: state_changed"));
                    }
                }

                store
                    .complete_recovery(fx.completion(&session).ok_or("completion")?)
                    .await
                    .map_err(|_| format!("{label}: retry failed"))?;
                let after = observe(store, &principal, &label).await?;
                let mut bad: Vec<&str> = Vec::new();
                if after.valid_credentials != 1 {
                    bad.push("valid_credentials");
                }
                if after.unused_codes != NEW_CODES {
                    bad.push("unused_codes");
                }
                if after.active_recovery_sessions != 0 {
                    bad.push("active_recovery_sessions");
                }
                if after.active_other_sessions != 0 {
                    bad.push("active_other_sessions");
                }
                if after.credential_rows != before.credential_rows + 1 {
                    bad.push("credential_rows");
                }
                if after.consumed_codes != before.consumed_codes {
                    bad.push("consumed_codes");
                }
                if !bad.is_empty() {
                    return Err(format!("{label}: unexpected state: {}", bad.join(",")));
                }

                let again = store
                    .complete_recovery(fx.completion(&session).ok_or("completion")?)
                    .await;
                if !matches!(again, Err(StoreError::Rejected(_))) {
                    return Err(format!("{label}: session reused"));
                }
                if observe(store, &principal, &label).await? != after {
                    return Err(format!("{label}: state_changed after reuse"));
                }
            }
        }
        Ok(())
    })
}

async fn observe<S: RecoveryFlowReadBack>(
    store: &S,
    principal: &PrincipalId,
    label: &str,
) -> Result<RecoveryObservation, String> {
    store
        .observe_recovery(principal)
        .await
        .map_err(|_| format!("{label}: read back failed"))
}

/// 復旧セッションが切れた後は、使ったコードでは始められず、残りのコードで始め直して完了できること
/// （AUDB-54。「復旧コードで再試行」は `D-2026-12-12-13` の (3)(b) により復旧セッションでの再試行と読む）。
fn restart_after_expiry<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowInterruptedComplete + RecoveryFlowReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let fx = RecoveryFlowFixture::new(CASE_RESTART, 0, 0);
        let principal = fx.principal().ok_or("principal")?;
        store
            .seed_recovery_flow(fx.plan().ok_or("plan")?)
            .await
            .map_err(|_| "restart: seed failed".to_owned())?;
        let s1 = fx.recovery_session().ok_or("session")?;
        store
            .start_recovery(fx.start_with(0, &s1, SHORT_EXPIRES, NOW).ok_or("start")?)
            .await
            .map_err(|_| "restart: first start failed".to_owned())?;
        let started = observe(store, &principal, "restart").await?;

        let r = store
            .complete_recovery_interrupted(
                fx.completion(&s1).ok_or("completion")?,
                CompleteInjection::BeforeCommit,
            )
            .await;
        if r.is_ok() || matches!(r, Err(StoreError::Rejected(_))) {
            return Err("restart: injection not effective".to_owned());
        }
        if observe(store, &principal, "restart").await? != started {
            return Err("restart: not rolled back: state_changed".to_owned());
        }

        let late = store
            .complete_recovery(fx.completion_at(&s1, LATER).ok_or("completion")?)
            .await;
        if !matches!(late, Err(StoreError::Rejected(_))) {
            return Err("restart: expired session completed".to_owned());
        }
        if observe(store, &principal, "restart").await? != started {
            return Err("restart: state_changed after expired complete".to_owned());
        }

        let s_reuse = fx.recovery_session_n(0xA3).ok_or("session")?;
        let reuse = store
            .start_recovery(fx.start_with(0, &s_reuse, EXPIRES, LATER).ok_or("start")?)
            .await;
        if !matches!(reuse, Err(StoreError::Rejected(_))) {
            return Err("restart: consumed code reused".to_owned());
        }
        if observe(store, &principal, "restart").await? != started {
            return Err("restart: state_changed after code reuse".to_owned());
        }

        let s2 = fx.recovery_session_n(0xA2).ok_or("session")?;
        store
            .start_recovery(fx.start_with(1, &s2, EXPIRES, LATER).ok_or("start")?)
            .await
            .map_err(|_| "restart: second start failed".to_owned())?;
        let restarted = observe(store, &principal, "restart").await?;
        let mut bad: Vec<&str> = Vec::new();
        if restarted.unused_codes + 1 != started.unused_codes {
            bad.push("unused_codes");
        }
        if restarted.consumed_codes != started.consumed_codes + 1 {
            bad.push("consumed_codes");
        }
        if !bad.is_empty() {
            return Err(format!(
                "restart: unexpected state after start: {}",
                bad.join(",")
            ));
        }

        store
            .complete_recovery(fx.completion_at(&s2, LATER + 1).ok_or("completion")?)
            .await
            .map_err(|_| "restart: complete failed".to_owned())?;
        let after = observe(store, &principal, "restart").await?;
        if after.valid_credentials != 1 {
            bad.push("valid_credentials");
        }
        if after.unused_codes != NEW_CODES {
            bad.push("unused_codes");
        }
        if after.active_recovery_sessions != 0 {
            bad.push("active_recovery_sessions");
        }
        if after.active_other_sessions != 0 {
            bad.push("active_other_sessions");
        }
        if after.consumed_codes != restarted.consumed_codes {
            bad.push("consumed_codes");
        }
        if bad.is_empty() {
            Ok(())
        } else {
            Err(format!("restart: unexpected state: {}", bad.join(",")))
        }
    })
}

/// 失効の印の数（旧い passkey の全削除の痕）。有効が行数を超える矛盾は `None`。
fn revoked_marks(o: &RecoveryObservation) -> Option<usize> {
    o.credential_rows.checked_sub(o.valid_credentials)
}

/// 印と通知の増分の組が揃っているか。片方だけの増加を項目名で返す。
fn pair_state(before: &RecoveryObservation, after: &RecoveryObservation) -> Vec<&'static str> {
    let (Some(b), Some(a)) = (revoked_marks(before), revoked_marks(after)) else {
        return vec!["inconsistent_observation"];
    };
    let dm = a != b;
    let dn = after.notices != before.notices;
    let mut bad = Vec::new();
    if dm && !dn {
        bad.push("revocation_without_notice");
    }
    if dn && !dm {
        bad.push("notice_without_revocation");
    }
    bad
}

/// 全削除の印と失効の通知の記録が同じトランザクションで残ること（AUDB-54。通知の記録だけが欠ける状態 0 件）。
/// 失敗の注入では印も通知も増えない。注入なしの成功では印が旧い passkey の本数、通知が 1 件以上になる。
/// 通知の個数の厳密値は固定しない（数え方は今の失効と同じ。`D-2026-12-31-3` の (3)(y)）。
fn revocation_and_notice<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowInterruptedComplete + RecoveryFlowReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, sub) in POINTS {
            for attempt in 0..RETRY_ATTEMPTS {
                let label = format!("notice {at:?} attempt {attempt}");
                let fx = RecoveryFlowFixture::new(CASE_NOTICE, sub, attempt);
                let principal = fx.principal().ok_or("principal")?;
                let session = fx.recovery_session().ok_or("session")?;
                let (completion, before) = prepare(store, &fx, &session, &label).await?;
                let r = store.complete_recovery_interrupted(completion, at).await;
                if r.is_ok() || matches!(r, Err(StoreError::Rejected(_))) {
                    return Err(format!("{label}: injection not effective"));
                }
                let after = observe(store, &principal, &label).await?;
                let mut bad = pair_state(&before, &after);
                if revoked_marks(&after) != revoked_marks(&before) {
                    bad.push("revocation_marks_changed");
                }
                if after.notices != before.notices {
                    bad.push("notices_changed");
                }
                if !bad.is_empty() {
                    return Err(format!("{label}: not rolled back: {}", bad.join(",")));
                }
            }
        }

        let label = "notice success";
        let fx = RecoveryFlowFixture::new(CASE_NOTICE, SUB_SUCCESS, 0);
        let principal = fx.principal().ok_or("principal")?;
        let session = fx.recovery_session().ok_or("session")?;
        let (completion, before) = prepare(store, &fx, &session, label).await?;
        store
            .complete_recovery(completion)
            .await
            .map_err(|_| format!("{label}: complete failed"))?;
        let after = observe(store, &principal, label).await?;
        let mut bad = pair_state(&before, &after);
        let delta = revoked_marks(&after)
            .zip(revoked_marks(&before))
            .and_then(|(a, b)| a.checked_sub(b));
        if delta != Some(OLD_CREDENTIALS) {
            bad.push("revocation_marks");
        }
        if after.notices <= before.notices {
            bad.push("notices_recorded");
        }
        if after.valid_credentials != 1 {
            bad.push("valid_credentials");
        }
        if bad.is_empty() {
            Ok(())
        } else {
            Err(format!("{label}: unexpected state: {}", bad.join(",")))
        }
    })
}
