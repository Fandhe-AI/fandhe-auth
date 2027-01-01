//! 認可コードを交換したクライアントが、セッションの失効の通知の宛先に残ることの契約テスト（TASK-389。SESS-31・RVPG-1）。
//!
//! 宛先は交換だけで作り、準備の宛先の登録（`SessionNoticeTargetSeed`）を使わない。見るのはセッションのクライアント宛の通知と、
//! 交換で始まる系列の `jti` の記録で、系列の通知の数は `super::code_lineage_notice_cases` が見て、outbox の総数は見ない。
//! 失効は `revoke_session_with_notice` と本人単位の 2 口で行う。同時のもの以外は、偶数の試行をコードと refresh の期限内、奇数の試行を
//! その期限の後・セッションの期限の前に置く。宛先は両方で見て、系列（有効 0 件・渡した `jti` の全件の記録。行の有無は問わない。#8304）は
//! 期限内だけで見る。期限の切れた分の `jti` を記録しない保存先は、この表では分からない（契約は全件の記録を求める）。
//! 同時のケースは交換が成立した回数の下限を置かず、1 度も成立しない保存先も合格する。自分の端末の個別失効・passkey の削除・ログインでの入れ替え・
//! 復旧の完了の後の宛先と、本人単位の `keep_session` は見ない（#8311）。回転と値の入れ替えは 1 回だけで、アクセストークンの `jti` は見ない。
//! 交換の拒否は、失効と同時のもの以外のセッションが無効・通常のスコープでないためのものを見ない。
//! 失敗の理由は段の名前と件数だけで、値・ID を出さない（SECR-23〜27）。
//! 表と口の名前は仮称で人の確認待ち。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use super::{
    ATTEMPTS as RACES, BEFORE_COMMIT, CODE_EXP, CREATED, LETTER_CLIENT, NOW, Raced, SESSION_EXP,
    TAG, TOKEN_EXP, exchange, exchanged, expect_effects, grant, issue_to, open, replayed, set,
};
use crate::contract::auth_code::injection::AuthCodeInterruptedExchange;
use crate::contract::auth_code::{binding_for, recorded_issued};
use crate::contract::session::{SessionValueHashSource, assign_standard_scope};
use crate::contract::token::session_renewal::{
    insert_record, insert_session_row, login_record, renew,
};
use crate::contract::token::{
    Refresh, RefreshReuseReadBack, grant_client, rotate_as, runtime_secret,
};
use crate::contract::{join_all, save_retrying};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuthCodeClientId, AuthCodeStore, ChangeKind, PresentedSession, PrincipalId,
    PrincipalRevocation, PrincipalSessionsRevocation, Recorded, RefreshJti, RefreshRotationOutcome,
    Rejection, RevocationStore, SessionId, SessionLineageId, SessionRevocation, SessionStore,
    StoreError, TokenStore,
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

/// 交換の宛先の表。[0] 成立した交換、[1] 拒否・不成立の交換、[2] 途中の失敗、[3] 交換の後の値の入れ替え、
/// [4] 失効と同時の交換、[5] 本人単位の 2 つの失効。0 件を合格と読まない（AUDB-6）。
pub fn exchange_notice_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + AuthCodeInterruptedExchange
        + RevocationStore
        + RefreshReuseReadBack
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
        Case {
            id: "SESS-31/exchange-notice/renewed",
            run: renewed::<S>,
        },
        Case {
            id: "AUDB-11/exchange-notice/racing-revocation",
            run: racing_revocation::<S>,
        },
        Case {
            id: "RVPG-3/exchange-notice/principal-wide",
            run: principal_wide::<S>,
        },
    ]
}

/// コードを発行して、そのコード専用の refresh で交換を成立させる。
async fn issue_and_exchange<S: AuthCodeStore>(
    store: &S,
    session: &SessionId,
    (role, client, n): (u8, u8, u32),
    stage: &str,
) -> Result<Refresh, String> {
    let code = issue_to(store, session, role, client, n).await?;
    // 平文は呼ぶたびに変わるので、回転に使う側へ同じ値を返す。
    let first = Refresh::numbered(TAG, role, n);
    exchanged(store, &code, &first, stage).await?;
    Ok(first)
}

/// 試行 `n` の失効の時刻と段の名前の語。3 つ目が真なら、コードと refresh の期限内。
fn revocation_time(n: u32) -> (i64, &'static str, bool) {
    if n.is_multiple_of(2) {
        (NOW + 1, "before expiry", true)
    } else {
        (TOKEN_EXP + 1, "after expiry", false)
    }
}

async fn revoke<S: RevocationStore>(
    store: &S,
    session: &SessionId,
    n: u32,
    stage: &str,
) -> Result<(), String> {
    let change = SessionRevocation::new(session.clone(), revocation_time(n).0);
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

/// 系列が失効し、渡した `jti` が全件記録されること。未消費の行が残るかは問わない（#8304）。
async fn expect_ended<S: RefreshReuseReadBack>(
    store: &S,
    refresh: &[&Refresh],
    stage: &str,
) -> Result<(), String> {
    let jtis = refresh
        .iter()
        .map(|r| RefreshJti::new(r.jti.clone()).ok_or("jti"))
        .collect::<Result<Vec<_>, _>>()?;
    let got = store
        .count_refresh_effects(&jtis, NOW)
        .await
        .map_err(|_| format!("{stage}: read back failed"))?;
    if got.active == 0 && got.revoked_records == jtis.len() {
        Ok(())
    } else {
        Err(format!(
            "{stage}: active={} revocation_records={} of {}",
            got.active,
            got.revoked_records,
            jtis.len()
        ))
    }
}

/// 交換で始めた系列の `from` を、そのクライアントが `to` へ 1 回回転させる。
async fn rotate_once<S: TokenStore>(
    store: &S,
    client: u8,
    from: &Refresh,
    to: &Refresh,
    stage: &str,
) -> Result<(), String> {
    let owner = grant_client(client)?;
    match rotate_as(store, &owner, from, to, TOKEN_EXP, NOW)?.await {
        Ok(RefreshRotationOutcome::Rotated) => Ok(()),
        _ => Err(format!("{stage}: rotation was not Rotated")),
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
/// 交換で始めた系列は失効し、回転で増えた分を含む `jti` が全件記録される（AUDB-18・AUDB-47）。
fn established<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + RevocationStore
        + RefreshReuseReadBack
        + ExchangeNoticeReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let stage = format!("established attempt {n} {}", revocation_time(n).1);
            let session = open(store, 0xD0, n).await?;
            let control = open_sibling(store, 0xD0, 0xD1, n).await?;
            for (role, client) in [
                (0xD0, LETTER_CLIENT),
                (0xD2, LETTER_CLIENT),
                (0xD5, UPPER_CLIENT),
            ] {
                issue_and_exchange(store, &session, (role, client, n), &stage).await?;
            }
            // 交換が 1 件だけのクライアントを回転させる。回転したクライアントの宛先を落とす形を見分ける。
            let r0 = issue_and_exchange(store, &session, (0xD3, SECOND_CLIENT, n), &stage).await?;
            issue_to(store, &session, 0xD4, UNEXCHANGED_CLIENT, n).await?;
            issue_and_exchange(store, &control, (0xD1, CONTROL_CLIENT, n), &stage).await?;
            let r1 = Refresh::numbered(TAG, 0xF8, n);
            rotate_once(store, SECOND_CLIENT, &r0, &r1, &stage).await?;
            revoke(store, &session, n, &stage).await?;
            let want = [LETTER_CLIENT, SECOND_CLIENT, UPPER_CLIENT];
            expect_recipients(store, &session, &want, &stage).await?;
            expect_recipients(store, &control, &[], &format!("control {stage}")).await?;
            if revocation_time(n).2 {
                expect_ended(store, &[&r0, &r1], &stage).await?;
                for role in [0xD0, 0xD2, 0xD5] {
                    expect_ended(store, &[&Refresh::numbered(TAG, role, n)], &stage).await?;
                }
            }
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
            revoke(store, &session, n, &stage).await?;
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
                let stage = format!("{at:?} attempt {n} {}", revocation_time(n).1);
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
                revoke(store, &session, n, &stage).await?;
                expect_recipients(store, &session, &[LETTER_CLIENT], &stage).await?;
            }
        }
        Ok(())
    })
}

/// 値の入れ替えの前の交換の宛先と系列は入れ替えの後の失効に従い、入れ替えの後の交換の宛先も残る（SESS-12・SESS-31）。
fn renewed<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + RefreshReuseReadBack
        + AuthCodeStore
        + RevocationStore
        + ExchangeNoticeReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let stage = format!("renewed attempt {n} {}", revocation_time(n).1);
            let old = PresentedSession::new(runtime_secret(TAG, 0xF0, n)).ok_or("presented")?;
            let new = PresentedSession::new(runtime_secret(TAG, 0xF1, n)).ok_or("presented")?;
            let mut id = vec![TAG, 0xF0];
            id.extend_from_slice(&n.to_be_bytes());
            let (who, session) =
                insert_session_row(store, &old, id, n, CREATED, SESSION_EXP).await?;
            assign_standard_scope(store, &old, CREATED + 1).await?;
            issue_and_exchange(store, &session, (0xF0, LETTER_CLIENT, n), &stage).await?;
            let current = renew(store, &old, &new, &who, NOW)
                .await
                .map_err(|e| format!("{stage}: {e}"))?;
            issue_and_exchange(store, &current, (0xFA, LETTER_CLIENT, n), &stage).await?;
            issue_and_exchange(store, &current, (0xFB, SECOND_CLIENT, n), &stage).await?;
            revoke(store, &current, n, &stage).await?;
            let want = [LETTER_CLIENT, SECOND_CLIENT];
            expect_recipients(store, &current, &want, &stage).await?;
            if revocation_time(n).2 {
                for role in [0xF0, 0xFA, 0xFB] {
                    expect_ended(store, &[&Refresh::numbered(TAG, role, n)], &stage).await?;
                }
            }
        }
        Ok(())
    })
}

/// 失効と同時の交換は、成立なら通知 1 件・系列の失効・`jti` の記録、拒否なら何も残らない（AUDB-11・AUDB-18・SESS-31）。
///
/// 交換の `Retryable` は確定していない扱いにする（AUDB-29）。成否不明は合格に数えない（AUDB-28）。
/// poll する順は試行ごとに入れ替える。同時性は 1 タスクの poll で出し、本物の並行は実装側の接続プールが担う。
fn racing_revocation<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + RefreshReuseReadBack
        + AuthCodeStore
        + RevocationStore
        + ExchangeNoticeReadBack,
{
    Box::pin(async move {
        for n in 0..RACES {
            let stage = format!("racing revocation attempt {n}");
            let session = open(store, 0xF2, n).await?;
            let code = issue_to(store, &session, 0xF2, LETTER_CLIENT, n).await?;
            let first = Refresh::numbered(TAG, 0xF2, n);
            let (code_ref, first_ref, session_ref) = (&code, &first, &session);
            let turn: Raced<'_> = Box::pin(async move {
                match exchange(store, code_ref, first_ref).await? {
                    Ok(_) => Ok(Some(true)),
                    Err(StoreError::Rejected(_) | StoreError::Retryable) => Ok(Some(false)),
                    _ => Err("racing exchange outcome not usable".to_owned()),
                }
            });
            let end: Raced<'_> = Box::pin(async move {
                save_retrying(|| async move {
                    let change = SessionRevocation::new(session_ref.clone(), NOW + 1);
                    store
                        .revoke_session_with_notice(Recorded::new(change, ChangeKind::Revocation))
                        .await
                })
                .await
                .map(|()| None)
                .map_err(|_| "racing revocation not ok".to_owned())
            });
            let order = if n % 2 == 0 {
                vec![turn, end]
            } else {
                vec![end, turn]
            };
            let mut established = false;
            for r in join_all(order).await {
                established |= r.map_err(|e| format!("{stage}: {e}"))?.unwrap_or(false);
            }
            let want: &[u8] = if established { &[LETTER_CLIENT] } else { &[] };
            expect_recipients(store, &session, want, &stage).await?;
            if established {
                expect_ended(store, &[&first], &stage).await?;
            } else {
                expect_effects(store, &[&first], (0, 0, 0), &stage).await?;
            }
        }
        Ok(())
    })
}

/// 本人の失効と本人の全セッションの失効も、交換が残した全ての宛先へ通知し、交換で始めた系列の `jti` を全件記録する
/// （RVPG-3・SESS-28・AUDB-47）。
fn principal_wide<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + RefreshReuseReadBack
        + TokenStore
        + AuthCodeStore
        + RevocationStore
        + ExchangeNoticeReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            for (role, whole) in [(0xF4u8, true), (0xF6, false)] {
                let (at_ms, phase, live) = revocation_time(n);
                let stage = format!("principal wide whole={whole} attempt {n} {phase}");
                let session = open(store, role, n).await?;
                let sibling = open_sibling(store, role, role + 1, n).await?;
                let r0 =
                    issue_and_exchange(store, &session, (role, LETTER_CLIENT, n), &stage).await?;
                issue_and_exchange(store, &sibling, (role + 1, CONTROL_CLIENT, n), &stage).await?;
                issue_and_exchange(store, &session, (role + 8, SECOND_CLIENT, n), &stage).await?;
                let r1 = Refresh::numbered(TAG, role + 9, n);
                rotate_once(store, LETTER_CLIENT, &r0, &r1, &stage).await?;
                let mut id = vec![TAG, role];
                id.extend_from_slice(&n.to_be_bytes());
                let who = PrincipalId::new(id).ok_or("principal")?;
                let done = if whole {
                    let change = PrincipalRevocation::new(who, at_ms);
                    store
                        .revoke_principal_with_notice(Recorded::new(change, ChangeKind::Revocation))
                        .await
                } else {
                    let change = PrincipalSessionsRevocation::new(who, None, at_ms);
                    store
                        .revoke_principal_sessions_with_notice(Recorded::new(
                            change,
                            ChangeKind::Revocation,
                        ))
                        .await
                };
                done.map_err(|_| format!("{stage}: revocation not ok"))?;
                let want = [LETTER_CLIENT, SECOND_CLIENT];
                expect_recipients(store, &session, &want, &stage).await?;
                expect_recipients(store, &sibling, &[CONTROL_CLIENT], &stage).await?;
                if live {
                    expect_ended(store, &[&r0, &r1], &stage).await?;
                    for r in [role + 1, role + 8] {
                        expect_ended(store, &[&Refresh::numbered(TAG, r, n)], &stage).await?;
                    }
                }
            }
        }
        Ok(())
    })
}
