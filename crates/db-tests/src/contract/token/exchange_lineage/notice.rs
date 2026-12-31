//! 認可コードを交換したクライアントが、セッションの失効の通知の宛先に残ることの契約テスト（TASK-389。SESS-31・RVPG-1）。
//!
//! 宛先は交換だけで作り、準備の宛先の登録（`SessionNoticeTargetSeed`）を使わない。失効は `revoke_session_with_notice` だけで行う。
//! 見るのはセッションのクライアント宛の通知だけで、系列の通知と outbox の総数は見ない（#8256）。
//! 失敗の理由は段の名前と件数だけで、値・ID を出さない（SECR-23〜27）。
//! 表と口の名前は仮称で人の確認待ち。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use super::{
    BEFORE_COMMIT, CODE_EXP, CREATED, Code, LETTER_CLIENT, NOW, SESSION_EXP, TAG, exchange,
    exchanged, grant, issue_to, open, replayed, set,
};
use crate::contract::auth_code::injection::AuthCodeInterruptedExchange;
use crate::contract::auth_code::{binding_for, recorded_issued};
use crate::contract::session::{SessionValueHashSource, assign_standard_scope};
use crate::contract::token::session_renewal::{insert_record, login_record};
use crate::contract::token::{Refresh, runtime_secret};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuthCodeClientId, AuthCodeStore, ChangeKind, PresentedSession, PrincipalId, Recorded,
    Rejection, RevocationStore, SessionId, SessionLineageId, SessionRevocation, SessionStore,
    StoreError,
};
use std::future::Future;

/// 成立した交換の表の試行回数。
const ATTEMPTS: u32 = 10;
/// コードのクライアントの種。[`LETTER_CLIENT`] と大小だけが違う値と、ほかの別の値。
const UPPER_CLIENT: u8 = b'A';
const SECOND_CLIENT: u8 = 2;
const UNEXCHANGED_CLIENT: u8 = 3;
const MISMATCH_CLIENT: u8 = 4;
const PRESENTED_CLIENT: u8 = 5;
const EXPIRED_CLIENT: u8 = 6;
const MISSING_KIND_CLIENT: u8 = 7;
const DUPLICATE_CLIENT: u8 = 8;
const INTERRUPTED_CLIENT: u8 = 9;
/// 失効させないセッションだけが使うクライアントの種。宛先が別のセッションから混ざれば件数が合わない。
const CONTROL_CLIENT: u8 = 10;

/// 試験専用の読み出し（仮称・人の確認待ち）。観測専用で、契約の操作ではない。既定の実装は置かない（HOST-23）。
///
/// 成否不明は `Err` にし、合格に数えない（AUDB-28）。
pub trait ExchangeNoticeReadBack: Send + Sync {
    /// `session` の失効で記録された、クライアント宛の通知の宛先を 1 通知 1 要素で返す。系列・登録の通知は含めない。
    fn session_notice_clients(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<Vec<AuthCodeClientId>, StoreError>> + Send;
}

/// 交換の宛先の表。[0] 成立した交換、[1] 拒否・不成立の交換、[2] 途中の失敗。0 件を合格と読まない（AUDB-6）。
pub fn exchange_notice_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + AuthCodeStore
        + AuthCodeInterruptedExchange
        + RevocationStore
        + ExchangeNoticeReadBack,
{
    vec![
        Case {
            id: "SESS-31/exchange-notice/established",
            run: established::<S>,
        },
        Case {
            id: "RVPG-1/exchange-notice/not-established",
            run: not_established::<S>,
        },
        Case {
            id: "RVPG-1/exchange-notice/interrupted",
            run: interrupted::<S>,
        },
    ]
}

/// コードを発行して、そのコード専用の refresh で交換を成立させる。
async fn issue_and_exchange<S: AuthCodeStore>(
    store: &S,
    session: &SessionId,
    (role, client, n): (u8, u8, u32),
    stage: &str,
) -> Result<Code, String> {
    let code = issue_to(store, session, role, client, n).await?;
    exchanged(store, &code, &Refresh::numbered(TAG, role, n), stage).await?;
    Ok(code)
}

async fn revoke<S: RevocationStore>(
    store: &S,
    session: &SessionId,
    stage: &str,
) -> Result<(), String> {
    let change = SessionRevocation::new(session.clone(), NOW + 1);
    store
        .revoke_session_with_notice(Recorded::new(change, ChangeKind::Revocation))
        .await
        .map_err(|_| format!("{stage}: revocation not ok"))
}

/// クライアント宛の通知が、`want` の番号のコードのクライアントに 1 件ずつだけあること。
async fn expect_recipients<S: ExchangeNoticeReadBack>(
    store: &S,
    session: &SessionId,
    want: &[u8],
    stage: &str,
) -> Result<(), String> {
    let got = store
        .session_notice_clients(session)
        .await
        .map_err(|_| format!("{stage}: read back failed"))?;
    let mut matched = 0;
    for &client in want {
        let owner = grant(0, client, 0)?.client().clone();
        matched += usize::from(got.iter().filter(|c| **c == owner).count() == 1);
    }
    if matched == want.len() && got.len() == want.len() {
        Ok(())
    } else {
        Err(format!(
            "{stage}: notices={} expected={} matched={matched}",
            got.len(),
            want.len()
        ))
    }
}

/// `role` のセッションと同じ本人の、別のセッションを `sibling` で置く。
async fn open_sibling<S>(store: &S, role: u8, sibling: u8, n: u32) -> Result<SessionId, String>
where
    S: SessionStore + SessionValueHashSource,
{
    let presented = PresentedSession::new(runtime_secret(TAG, sibling, n)).ok_or("presented")?;
    let id = |role: u8| {
        let mut id = vec![TAG, role];
        id.extend_from_slice(&n.to_be_bytes());
        id
    };
    let who = PrincipalId::new(id(role)).ok_or("principal")?;
    let lineage = SessionLineageId::new(id(sibling)).ok_or("lineage")?;
    let hash = store.session_value_hash(&presented);
    let record = login_record(lineage, &who, hash, CREATED, SESSION_EXP)?;
    let session = insert_record(store, &presented, record, n, CREATED + 1).await?;
    assign_standard_scope(store, &presented, CREATED + 1).await?;
    Ok(session)
}

/// 交換したクライアントに 1 件ずつ。発行だけのクライアントと、失効させないセッションには 0 件。
fn established<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + AuthCodeStore
        + RevocationStore
        + ExchangeNoticeReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let stage = format!("established attempt {n}");
            let session = open(store, 0xD0, n).await?;
            let control = open_sibling(store, 0xD0, 0xD1, n).await?;
            for (role, client) in [
                (0xD0, LETTER_CLIENT),
                (0xD2, LETTER_CLIENT),
                (0xD3, SECOND_CLIENT),
                (0xD5, UPPER_CLIENT),
            ] {
                issue_and_exchange(store, &session, (role, client, n), &stage).await?;
            }
            issue_to(store, &session, 0xD4, UNEXCHANGED_CLIENT, n).await?;
            issue_and_exchange(store, &control, (0xD1, CONTROL_CLIENT, n), &stage).await?;
            revoke(store, &session, &stage).await?;
            let want = [LETTER_CLIENT, SECOND_CLIENT, UPPER_CLIENT];
            expect_recipients(store, &session, &want, &stage).await?;
            expect_recipients(store, &control, &[], &format!("control {stage}")).await?;
        }
        Ok(())
    })
}

/// 不一致・期限切れ・記録の種別の欠け・refresh の重複の交換は、提示の側も保存の側も宛先にしない。
/// 消費済みのコードの再提示は、提示の側を宛先にしない。
fn not_established<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + AuthCodeStore
        + RevocationStore
        + ExchangeNoticeReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let stage = format!("not established attempt {n}");
            let session = open(store, 0xD8, n).await?;
            let taken = Refresh::numbered(TAG, 0xD8, n);
            let done = issue_to(store, &session, 0xD8, LETTER_CLIENT, n).await?;
            exchanged(store, &done, &taken, &stage).await?;

            let mismatch = issue_to(store, &session, 0xD9, MISMATCH_CLIENT, n).await?;
            let wrong = binding_for(&grant(0xD9, PRESENTED_CLIENT, n)?);
            let set_mismatch = set(&Refresh::numbered(TAG, 0xD9, n))?;
            let expired = issue_to(store, &session, 0xDA, EXPIRED_CLIENT, n).await?;
            let set_expired = set(&Refresh::numbered(TAG, 0xDA, n))?;
            let missing = issue_to(store, &session, 0xDB, MISSING_KIND_CLIENT, n).await?;
            let set_missing = set(&Refresh::numbered(TAG, 0xDB, n))?;
            for (name, code, binding, now, records, want) in [
                (
                    "mismatch",
                    &mismatch,
                    &wrong,
                    NOW,
                    recorded_issued(&set_mismatch),
                    StoreError::Rejected(Rejection::AlreadyConsumed),
                ),
                (
                    "expired",
                    &expired,
                    &expired.binding,
                    CODE_EXP,
                    recorded_issued(&set_expired),
                    StoreError::Rejected(Rejection::Expired),
                ),
                (
                    "missing kind",
                    &missing,
                    &missing.binding,
                    NOW,
                    Recorded::new(&set_missing, ChangeKind::Issuance),
                    StoreError::Unknown,
                ),
            ] {
                let got = store
                    .exchange_auth_code(code.new.value(), binding, now, records)
                    .await;
                if got != Err(want) {
                    return Err(format!("{name} {stage}: unexpected outcome"));
                }
            }
            let duplicate = issue_to(store, &session, 0xDC, DUPLICATE_CLIENT, n).await?;
            if exchange(store, &duplicate, &taken).await? != Err(StoreError::Unknown) {
                return Err(format!("duplicate {stage}: unexpected outcome"));
            }
            let replay = Refresh::numbered(TAG, 0xDD, n);
            let got = store
                .exchange_auth_code(
                    done.new.value(),
                    &wrong,
                    NOW,
                    recorded_issued(&set(&replay)?),
                )
                .await;
            if got != Err(StoreError::Rejected(Rejection::AlreadyConsumed)) {
                return Err(format!("replay mismatch {stage}: unexpected outcome"));
            }
            replayed(store, &done, &replay, &stage).await?;
            revoke(store, &session, &stage).await?;
            expect_recipients(store, &session, &[LETTER_CLIENT], &stage).await?;
        }
        Ok(())
    })
}

/// 途中で失敗した交換は、再交換しなければ宛先を残さない。同じセッションの成立した交換は残る。
fn interrupted<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + AuthCodeStore
        + AuthCodeInterruptedExchange
        + RevocationStore
        + ExchangeNoticeReadBack,
{
    Box::pin(async move {
        for (k, at) in (0u8..).zip(BEFORE_COMMIT) {
            for n in 0..ATTEMPTS {
                let stage = format!("{at:?} attempt {n}");
                let session = open(store, 0xE0 + k, n).await?;
                let code = issue_to(store, &session, 0xE0 + k, INTERRUPTED_CLIENT, n).await?;
                let set = set(&Refresh::numbered(TAG, 0xE0 + k, n))?;
                let got = store
                    .exchange_auth_code_interrupted(
                        code.new.value(),
                        &code.binding,
                        NOW,
                        recorded_issued(&set),
                        at,
                    )
                    .await;
                if got != Err(StoreError::Unknown) {
                    return Err(format!("{stage}: injection not effective"));
                }
                let control = (0xE8 + k, LETTER_CLIENT, n);
                issue_and_exchange(store, &session, control, &stage).await?;
                revoke(store, &session, &stage).await?;
                expect_recipients(store, &session, &[LETTER_CLIENT], &stage).await?;
            }
        }
        Ok(())
    })
}
