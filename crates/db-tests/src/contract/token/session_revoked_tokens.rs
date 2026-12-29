//! 認証セッションの失効の前後で、発行済みアクセストークンと refresh の状態を比べる枠（TASK-232 1/4・2/4・3/4。SESS-30）。
//!
//! 見るのは、1 つのセッションから各 20 件を用意できること、前後の状態が違うこと、別のセッションが変わらないこと、
//! 発行物 1 件ごとに読み直した発行元のセッションが失効後は 20 件とも無効なこと（ストレージ契約の読みまで）、
//! 失効後の refresh の回転が 20 件とも一様の拒否で行を変えないこと（ストレージ契約の回転まで）。
//! introspection の `active` の判定、HTTP の応答、期限切れ（SESS-21）は見ない。
//! 回転する refresh は認可コードの交換で得た値。回転の拒否の表だけは準備の口で置く。
//! 失敗の理由は段の名前と件数だけ（SECR-23〜27）。合格は `SESS-30` の確定にも組込み先の合格にも数えない（ACPT-7）。

use super::session_validity::{SessionOwnedRefreshSeed, baseline, count};
use super::{
    Refresh, RefreshReuseReadBack, T, client, grant_client, rotate, rotate_as, runtime_secret,
};
use crate::contract::auth_code::{
    AuthCodeIssuedReadBack, binding_for, recorded_issued, test_grant,
};
use crate::contract::session::{SessionValueHashSource, assign_standard_scope};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, ChangeKind, IssuedTokenSet,
    NewAuthCode, PresentedSession, PrincipalId, Recorded, RefreshRotationOutcome, SessionId,
    SessionLineageId, SessionRecord, SessionRevocation, SessionStore, StoreError, TokenStore,
};

/// このケース群の印。
const TAG: u8 = 0xCF;

/// 1 つのセッションから発行する件数（`SESS-30` の件数。PoC のパラメータ）。
const ISSUED: u32 = 20;
// 時刻は試験の値で、要件の値ではない（AUDB-16）。期限は期限切れが混ざらない遠さに置く。
const CREATED: i64 = T - 10;
const SESSION_EXP: i64 = T + 1_000_000;
const CODE_EXP: i64 = T + 1_000;
const TOKEN_EXP: i64 = T + 100_000;
const REFRESH_EXP: i64 = T + 10_000;
const BEFORE: i64 = T + 1;
const REVOKE: i64 = T + 2;
const AFTER: i64 = T + 3;

/// 失効の前後を比べるケース表（SESS-30）。0 件を合格と読まない（AUDB-6）。
pub fn session_revoked_token_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AuthCodeStore
        + AuthCodeIssuedReadBack
        + RefreshReuseReadBack,
{
    vec![
        Case {
            id: "SESS-30/issue-and-compare",
            run: issue_and_compare::<S>,
        },
        Case {
            id: "SESS-30/access-session-checked-each",
            run: access_session_checked_each::<S>,
        },
        Case {
            id: "SESS-30/refresh-rejected-each",
            run: refresh_rejected_each::<S>,
        },
    ]
}

/// 1 つのセッションと、そこから発行した物。秘密値を持つので `Debug` を実装しない。
struct Issued {
    name: &'static str,
    session: SessionId,
    codes: Vec<NewAuthCode>,
    /// 系列ごとの今の refresh。
    refresh: Vec<Refresh>,
    /// jti を世代ごとに分ける役の番号。回転のたびに 2 進める。
    next_role: u8,
    /// 交換で始めた系列の発行先（[`test_grant`] の番号）。
    client: u8,
}

/// アクセストークンの側の材料。introspection の答えではない。
#[derive(Clone, Copy, PartialEq, Eq)]
struct AccessState {
    stored: usize,
    unrevoked_marks: usize,
    session_valid: bool,
}

/// refresh を 1 件ずつ回転した結果の件数。
#[derive(Clone, Copy, PartialEq, Eq)]
struct RefreshState {
    rotated: u32,
    rejected: u32,
}

/// 系譜 ID・本人 ID などに使う、役と番号で重ならないバイト列。
fn bytes(role: u8, n: u32) -> Vec<u8> {
    let mut out = vec![TAG, role];
    out.extend_from_slice(&n.to_be_bytes());
    out
}

/// ログインの行を足し、認証で得た `SessionId` を返す。
async fn open_session<S>(store: &S, role: u8) -> Result<SessionId, String>
where
    S: SessionStore + SessionValueHashSource,
{
    let presented = PresentedSession::new(runtime_secret(TAG, role, 0)).ok_or("presented")?;
    let id = bytes(role, 0);
    let record = SessionRecord::at_login(
        SessionLineageId::new(id.clone()).ok_or("lineage")?,
        PrincipalId::new(id).ok_or("principal")?,
        store.session_value_hash(&presented),
        CREATED,
        SESSION_EXP,
        crate::contract::SEED_IDLE_TIMEOUT,
        CREATED,
    )
    .map_err(|_| "record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup insert not ok".to_owned())?;
    assign_standard_scope(store, &presented, CREATED + 1).await?;
    match store.authenticate_session(&presented, CREATED + 1).await {
        Ok(Some(a)) => Ok(a.session().clone()),
        _ => Err("setup value not accepted".to_owned()),
    }
}

/// 認可コードを発行して交換し、アクセストークンの jti を保存させる。返すのは読み返しに使うコード。
async fn issue_access<S: AuthCodeStore>(
    store: &S,
    session: &SessionId,
    client: u8,
    n: u32,
    first: &Refresh,
) -> Result<NewAuthCode, String> {
    let fail = |what: &str| format!("issue {n}: {what}");
    let mut grant_id = bytes(client, n);
    grant_id.resize(32, TAG);
    let grant =
        test_grant(AuthCodeGrantId::new(grant_id).ok_or("grant id")?, client).ok_or("grant")?;
    let code = AuthCodeValue::new(runtime_secret(TAG, client, n)).ok_or("code")?;
    let new = NewAuthCode::new(code, grant.clone(), session.clone(), CODE_EXP);
    store
        .issue_auth_code(&new)
        .await
        .map_err(|_| fail("setup issue not ok"))?;
    let set = IssuedTokenSet::new(
        first.issue(REFRESH_EXP)?,
        AccessTokenJti::new(bytes(client, n)).ok_or("jti")?,
        TOKEN_EXP,
    );
    let binding = binding_for(&grant);
    match store
        .exchange_auth_code(new.value(), &binding, T, recorded_issued(&set))
        .await
    {
        Ok(g) if g == grant => Ok(new),
        _ => Err(fail("setup exchange not ok")),
    }
}

async fn issue<S>(
    store: &S,
    name: &'static str,
    role: u8,
    client: u8,
    refresh_role: u8,
) -> Result<Issued, String>
where
    S: SessionStore + SessionValueHashSource + AuthCodeStore,
{
    let session = open_session(store, role).await?;
    let mut codes = Vec::new();
    let mut refresh = Vec::new();
    for n in 0..ISSUED {
        let first = Refresh::numbered(TAG, refresh_role, n);
        codes.push(issue_access(store, &session, client, n, &first).await?);
        refresh.push(first);
    }
    Ok(Issued {
        name,
        session,
        codes,
        refresh,
        next_role: refresh_role + 2,
        client,
    })
}

/// 読めない状態は、有効にも無効にも数えずケースの失敗にする（AUDB-28）。
async fn access_state<S>(store: &S, issued: &Issued, now_ms: i64) -> Result<AccessState, String>
where
    S: SessionStore + AuthCodeIssuedReadBack,
{
    let fail = |what: &str| format!("session {}: {what}", issued.name);
    let (mut stored, mut unrevoked_marks) = (0, 0);
    for code in &issued.codes {
        let counts = store
            .count_issued(code.value())
            .await
            .map_err(|_| fail("read back failed"))?;
        stored += counts.stored;
        unrevoked_marks += counts.live_access_jti;
    }
    let session_valid = store
        .session_authentication(&issued.session, now_ms)
        .await
        .map_err(|_| fail("session read failed"))?
        .is_some();
    Ok(AccessState {
        stored,
        unrevoked_marks,
        session_valid,
    })
}

/// 回転できた系列は次の値に差し替え、拒否された系列は今の値を残す。
/// 再利用の検知・再試行・成否不明は拒否に数えず失敗にする（AUDB-28・AUDB-30）。
async fn refresh_state<S: TokenStore>(
    store: &S,
    issued: &mut Issued,
    now_ms: i64,
) -> Result<RefreshState, String> {
    let role = issued.next_role;
    issued.next_role += 2;
    let mut state = RefreshState {
        rotated: 0,
        rejected: 0,
    };
    // 交換で始めた系列の発行先は、コードに結び付いたクライアント。
    let owner = grant_client(issued.client)?;
    for (n, current) in (0..).zip(issued.refresh.iter_mut()) {
        let next = Refresh::numbered(TAG, role, n);
        match rotate_as(store, &owner, current, &next, REFRESH_EXP, now_ms)?.await {
            Ok(RefreshRotationOutcome::Rotated) => {
                *current = next;
                state.rotated += 1;
            }
            Err(StoreError::Rejected(_)) => state.rejected += 1,
            _ => {
                return Err(format!(
                    "session {} lineage {n}: rotation outcome not usable",
                    issued.name
                ));
            }
        }
    }
    Ok(state)
}

fn describe(access: AccessState, refresh: RefreshState) -> String {
    format!(
        "stored={} unrevoked_marks={} session_valid={} {}",
        access.stored,
        access.unrevoked_marks,
        access.session_valid,
        describe_rotation(refresh)
    )
}

/// SESS-30: A を失効させると A の状態だけが失効前と変わる。
fn issue_and_compare<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AuthCodeStore
        + AuthCodeIssuedReadBack,
{
    Box::pin(async move {
        let mut a = issue(store, "A", 1, 4, 0x60).await?;
        let mut b = issue(store, "B", 2, 5, 0x61).await?;

        // 陽性対照: 失効の前は全件が使える（AUDB-6）。
        let count = ISSUED as usize;
        let usable_access = AccessState {
            stored: count,
            unrevoked_marks: count,
            session_valid: true,
        };
        let usable_refresh = RefreshState {
            rotated: ISSUED,
            rejected: 0,
        };
        for issued in [&mut a, &mut b] {
            let access = access_state(store, issued, BEFORE).await?;
            let refresh = refresh_state(store, issued, BEFORE).await?;
            if access != usable_access || refresh != usable_refresh {
                return Err(format!(
                    "session {} before revocation: {}",
                    issued.name,
                    describe(access, refresh)
                ));
            }
        }

        let revocation = SessionRevocation::new(a.session.clone(), REVOKE);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "session revocation was not Ok".to_owned())?;

        let access = access_state(store, &a, AFTER).await?;
        let refresh = refresh_state(store, &mut a, AFTER).await?;
        if access == usable_access || refresh == usable_refresh {
            return Err(format!(
                "session A after revocation: {}",
                describe(access, refresh)
            ));
        }
        let access = access_state(store, &b, AFTER).await?;
        let refresh = refresh_state(store, &mut b, AFTER).await?;
        if access != usable_access || refresh != usable_refresh {
            return Err(format!(
                "control session B changed: {}",
                describe(access, refresh)
            ));
        }
        Ok(())
    })
}

/// 発行物 1 件ごとに読んだ件数。
#[derive(Clone, Copy, PartialEq, Eq)]
struct EachRead {
    stored: usize,
    valid: usize,
    invalid: usize,
}

/// コードごとに発行元のセッションを読み直す。読めない場合は無効に数えず失敗にする（AUDB-28）。
/// 発行物の失効の印は、必須とするかが未決なので数えない。
async fn read_each<S>(
    store: &S,
    name: &str,
    codes: &[NewAuthCode],
    now_ms: i64,
) -> Result<EachRead, String>
where
    S: SessionStore + AuthCodeIssuedReadBack,
{
    let mut read = EachRead {
        stored: 0,
        valid: 0,
        invalid: 0,
    };
    for (n, code) in codes.iter().enumerate() {
        let fail = |what: &str| format!("session {name} code {n}: {what}");
        read.stored += store
            .count_issued(code.value())
            .await
            .map_err(|_| fail("read back failed"))?
            .stored;
        let found = store
            .session_authentication(code.session(), now_ms)
            .await
            .map_err(|_| fail("session read failed"))?;
        match found {
            Some(_) => read.valid += 1,
            None => read.invalid += 1,
        }
    }
    Ok(read)
}

fn describe_each(read: EachRead) -> String {
    format!(
        "stored={} valid={} invalid={}",
        read.stored, read.valid, read.invalid
    )
}

/// SESS-30: A を失効させると、A の発行物はどれも発行元のセッションが無効と読め、B は変わらない。
fn access_session_checked_each<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + AuthCodeStore + AuthCodeIssuedReadBack,
{
    Box::pin(async move {
        // 役の番号は同じ DB を使う他のケースと重ねない。
        let a = open_session(store, 3).await?;
        let b = open_session(store, 8).await?;
        let (mut codes_a, mut codes_b) = (Vec::new(), Vec::new());
        for n in 0..ISSUED {
            let (ra, rb) = (
                Refresh::numbered(TAG, 0x80, n),
                Refresh::numbered(TAG, 0x81, n),
            );
            codes_a.push(issue_access(store, &a, 6, n, &ra).await?);
            codes_b.push(issue_access(store, &b, 7, n, &rb).await?);
        }

        // 陽性対照: 失効の前は全件が有効（AUDB-6）。
        let count = ISSUED as usize;
        let usable = EachRead {
            stored: count,
            valid: count,
            invalid: 0,
        };
        for (name, codes) in [("A", &codes_a), ("B", &codes_b)] {
            let read = read_each(store, name, codes, BEFORE).await?;
            if read != usable {
                return Err(format!(
                    "each read before revocation: session {name} {}",
                    describe_each(read)
                ));
            }
        }

        let revocation = SessionRevocation::new(a, REVOKE);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "session revocation was not Ok".to_owned())?;

        let read = read_each(store, "A", &codes_a, AFTER).await?;
        if read.valid != 0 || read.invalid != count {
            return Err(format!(
                "each read after revocation: session A {}",
                describe_each(read)
            ));
        }
        let read = read_each(store, "B", &codes_b, AFTER).await?;
        if read != usable {
            return Err(format!(
                "each read of control session B changed: {}",
                describe_each(read)
            ));
        }
        Ok(())
    })
}

fn describe_rotation(out: RefreshState) -> String {
    format!("rotated={} rejected={}", out.rotated, out.rejected)
}

/// `from` を `to` へ 1 件ずつ回転する。拒否に数えるのは `base`（未知の値と同じ拒否。THRT-25）だけで、
/// ほかの拒否・再利用の検知・再試行・成否不明は失敗にする（AUDB-28・AUDB-30）。
async fn rotate_each<S: TokenStore>(
    store: &S,
    name: &str,
    from: &[Refresh],
    to: &[Refresh],
    base: StoreError,
    now_ms: i64,
) -> Result<RefreshState, String> {
    let mut out = RefreshState {
        rotated: 0,
        rejected: 0,
    };
    for (n, (current, next)) in from.iter().zip(to).enumerate() {
        match rotate(store, current, next, REFRESH_EXP, now_ms)?.await {
            Ok(RefreshRotationOutcome::Rotated) => out.rotated += 1,
            Err(e) if e == base => out.rejected += 1,
            _ => return Err(format!("session {name} refresh {n}: outcome not usable")),
        }
    }
    Ok(out)
}

/// 役の番号ごとの 20 件の refresh。
fn refresh_set(role: u8) -> Vec<Refresh> {
    (0..ISSUED)
        .map(|n| Refresh::numbered(TAG, role, n))
        .collect()
}

/// SESS-30: A を失効させると、A の未消費の refresh は 20 件とも回転が拒否されて行が変わらず、B は回転できる。
fn refresh_rejected_each<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        let base = baseline(store, TAG, 0).await?;
        // 役の番号は同じ DB を使う他のケースと重ねない。
        let a = open_session(store, 9).await?;
        let b = open_session(store, 10).await?;
        let (a0, a1, a2) = (refresh_set(0x70), refresh_set(0x71), refresh_set(0x72));
        let (b0, b1, b2) = (refresh_set(0x73), refresh_set(0x74), refresh_set(0x75));
        for (session, firsts) in [(&a, &a0), (&b, &b0)] {
            for first in firsts {
                store
                    .seed_session_refresh(session, &first.issue(REFRESH_EXP)?, &client()?)
                    .await
                    .map_err(|_| "setup seed refresh failed".to_owned())?;
            }
        }

        // 陽性対照: 失効の前は全件が回転できる（AUDB-6）。失効後は未消費の値を出す。
        let usable = RefreshState {
            rotated: ISSUED,
            rejected: 0,
        };
        for (name, from, to) in [("A", &a0, &a1), ("B", &b0, &b1)] {
            let out = rotate_each(store, name, from, to, base, BEFORE).await?;
            if out != usable {
                return Err(format!(
                    "refresh each before revocation: session {name} {}",
                    describe_rotation(out)
                ));
            }
        }

        let revocation = SessionRevocation::new(a, REVOKE);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "session revocation was not Ok".to_owned())?;

        let all: Vec<&Refresh> = a1.iter().chain(&a2).collect();
        let before = count(store, &all, AFTER).await?;
        if before.stored != ISSUED as usize {
            return Err(format!(
                "stored count before the rejected rotation: stored={}",
                before.stored
            ));
        }
        let out = rotate_each(store, "A", &a1, &a2, base, AFTER).await?;
        if out.rotated != 0 || out.rejected != ISSUED {
            return Err(format!(
                "refresh each after revocation: session A {}",
                describe_rotation(out)
            ));
        }
        if count(store, &all, AFTER).await? != before {
            return Err("rejected refresh rotation changed stored rows".to_owned());
        }
        let out = rotate_each(store, "B", &b1, &b2, base, AFTER).await?;
        if out != usable {
            return Err(format!(
                "refresh each of control session B changed: {}",
                describe_rotation(out)
            ));
        }
        Ok(())
    })
}
