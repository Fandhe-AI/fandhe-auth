//! 領域「復旧の完了」の契約テストの本体（TASK-621 3/6。AUDB-54）。
//!
//! 完了の各段の後と commit の直前で失敗を注入し、全部が元に戻ることを戻り値と読み返しで判定する。
//! 型・trait・ケースの名前は仮称で、人の確認待ち。失敗の理由は点の名前・試行・項目名・件数だけ（SECR-23〜27）。
//! 開始の注入は 6/6、同じ復旧セッションでの再試行の正式な試験は 4/6 の範囲。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-54` の確定にも数えない（ACPT-7）。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialId, NewCredential, NewRecoveryCode, PresentedRecoveryCode, PrincipalId,
    Recorded, RecoveryCodeId, RecoveryCompletion, RecoveryFlowStore, RecoveryStart, SessionId,
    StoreError,
};
use fandhe_auth_secret::SecretString;
use std::fmt;
use std::future::Future;

/// 点ごとの試行の回数（試験の値で要件の値ではない。AUDB-23）。
const ATTEMPTS: usize = 20;
/// 固定の時刻と期限。
const NOW: i64 = 1_000;
const EXPIRES: i64 = 1_000_000;
const COMPLETE_AT: i64 = NOW + 10;
/// 新しい復旧コードの本数と、旧いコードの本数。
const NEW_CODES: usize = 8;
const OLD_CODES: usize = 3;
/// ケースごとの ID の先頭の印。
const CASE_CONTROL: u8 = 0xC1;
const CASE_INJECT: u8 = 0xC2;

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

const POINTS: [(CompleteInjection, u8); 7] = [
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
    /// 本人に結び付く他セッション。
    pub other_session: SessionId,
    /// 他セッションのクライアントの印。
    pub other_client: Vec<u8>,
}

/// 試験の準備専用（仮称）。契約の操作ではない。既定の実装は置かない（HOST-23）。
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
    /// 失効したコード。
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

/// 復旧の完了の契約のケース表。[0] 注入なしの対照、[1] 各段の後と commit 直前の失敗の注入（AUDB-54）。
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
    ]
}

fn id16(case: u8, sub: u8, attempt: usize, kind: u8, n: u8) -> Vec<u8> {
    let mut v = vec![case, sub, kind, n];
    v.extend_from_slice(&(attempt as u32).to_be_bytes());
    v.extend_from_slice(&[0; 8]);
    v
}

/// 実行時に生成する値（SECR-23・SECR-26）。リテラルを書かない。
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

fn runtime_secret(tag: u8, attempt: usize, n: u8) -> SecretString {
    SecretString::new(runtime_hex(tag, attempt, n))
}

/// 試験の入れ物（仮称）。旧いコードの秘密部を実行時に作って持つ。`Debug` は固定の文字列（SECR-11・SECR-13）。
struct RecoveryFlowFixture {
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
    fn new(case: u8, sub: u8, attempt: usize) -> Self {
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

    fn principal(&self) -> Option<PrincipalId> {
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

    fn plan(&self) -> Option<RecoverySeedPlan> {
        Some(RecoverySeedPlan {
            principal: self.principal()?,
            credentials: (0..2u8)
                .map(|n| CredentialId::new(self.id(2, n)))
                .collect::<Option<_>>()?,
            codes: (0..OLD_CODES)
                .map(|n| self.code(n))
                .collect::<Option<_>>()?,
            other_session: SessionId::new(runtime_hex(self.case, self.attempt, 0xA0))?,
            other_client: self.id(5, 0),
        })
    }

    fn recovery_session(&self) -> Option<SessionId> {
        SessionId::new(runtime_hex(self.case, self.attempt, 0xA1))
    }

    fn start(&self, session: &SessionId) -> Option<Recorded<RecoveryStart>> {
        Some(record(RecoveryStart::new(
            self.code(0)?,
            session.clone(),
            EXPIRES,
            NOW,
        )?))
    }

    fn completion(&self, session: &SessionId) -> Option<Recorded<RecoveryCompletion>> {
        let credential = NewCredential::new(self.principal()?, CredentialId::new(self.id(4, 0))?);
        let codes: Vec<NewRecoveryCode> = (0..NEW_CODES as u8)
            .map(|n| {
                NewRecoveryCode::new(
                    RecoveryCodeId::new(self.id(6, n))?,
                    runtime_secret(self.case, self.attempt, 0xB0 + n),
                )
            })
            .collect::<Option<_>>()?;
        Some(record(RecoveryCompletion::new(
            session.clone(),
            credential,
            codes,
            COMPLETE_AT,
        )?))
    }
}

fn record<C>(c: C) -> Recorded<C> {
    Recorded::new(c, ChangeKind::Revocation).with_kind(ChangeKind::Issuance)
}

/// 準備と開始までを済ませ、完了の入力と開始後の観測を返す。
async fn prepare<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
    fx: &RecoveryFlowFixture,
    label: &str,
) -> Result<(Recorded<RecoveryCompletion>, RecoveryObservation), String> {
    let principal = fx.principal().ok_or("principal")?;
    store
        .seed_recovery_flow(fx.plan().ok_or("plan")?)
        .await
        .map_err(|_| format!("{label}: seed failed"))?;
    let session = fx.recovery_session().ok_or("session")?;
    store
        .start_recovery(fx.start(&session).ok_or("start")?)
        .await
        .map_err(|_| format!("{label}: start failed"))?;
    let before = store
        .observe_recovery(&principal)
        .await
        .map_err(|_| format!("{label}: read back failed"))?;
    Ok((fx.completion(&session).ok_or("completion")?, before))
}

/// 注入のケースの「事前と等しい」判定が空振りしない確認（再試行の試験ではない）:
/// 注入なしの完了が成功し、新しい passkey・新しいコードが入り、旧いものと復旧セッションが無効になること。
fn complete_control<
    S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowInterruptedComplete + RecoveryFlowReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let fx = RecoveryFlowFixture::new(CASE_CONTROL, 0, 0);
        let principal = fx.principal().ok_or("principal")?;
        let (completion, before) = prepare(store, &fx, "control").await?;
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
                let (completion, before) = prepare(store, &fx, &label).await?;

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
