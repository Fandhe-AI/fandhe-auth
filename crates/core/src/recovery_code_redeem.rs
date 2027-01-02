//! 復旧コードの検証と消費（`LIFE-24`・`LIFE-25`・`LIFE-62`・`THRT-25`・`HOST-26`・`AUDB-12`）。
//!
//! 2 段に分ける。段 1 [`verify_recovery_code`] は状態を変えない。段 2 [`start_recovery_with_verified_codes`] だけが、
//! 復旧コードと確認コードの両方の印を受けて、消費と復旧セッションの発行を 1 操作で行う（`D-2026-12-12-14` の (3)(a)）。
//! 消費だけの契約の操作は呼ばない。確認コードの印の本番の作り方は無く、本番から段 2 へ届く道はまだ無い。
//! この module は試行の制限の口を段 1 で呼ぶ。確認コードの検証は別に口を通す（`HOST-26`・`LIFE-63`）。
//! 1 要求で 2 回になる形の扱いは #6340 で決める。
//! 2 段をつなぐ入口 `start_recovery_by_handle` は非公開で、本番の呼び出し元は無い（公開の条件は #8321）。
//! 拒否（`Refused`）を試験の中の模型の応答に写すと 1 種類になることは `tests/response_tests.rs` で見る（`THRT-25`。実物の応答は見ていない）。
//! HTTP は受けない。名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use crate::auth_config::DEFAULT_DELIVERED_CODE_TTL;
use crate::db_contract::{
    ChangeKind, CredentialStore, PresentedRecoveryCode, PrincipalHandle, PrincipalId, Recorded,
    RecoveryCodeStore, RecoveryFlowStore, RecoveryStart, SessionId, StoreError,
};
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::{Clock, Rng, RngError};
use crate::recovery_code_issue::parse_recovery_code;
use crate::session_value::issue_session_value;
use crate::uniform_failure::{RecoveryFailureReason, UniformFailure};

/// 復旧セッションの有効時間の既定かつ上限（ミリ秒。15 分。`LIFE-17`・`D-2026-12-31-3` の (3)(z)）。
///
/// 有効時間の設定は今は無く、入口はこの定数に固定する。設定と検査（#2322）を足す場合も上限はこの定数で、
/// 短くする向きだけを受け、値は写さない。
pub(crate) const RECOVERY_SESSION_MAX_TTL_MS: i64 = 15 * 60 * 1_000;

/// 確認コードの印の残り時間の上限（ミリ秒。`LIFE-63` の 10 分以内）。届けるコードの期限の上限の値を使う。
const CONFIRMATION_MAX_REMAINING_MS: i64 = DEFAULT_DELIVERED_CODE_TTL.as_millis() as i64;

#[cfg(test)]
mod tests;

/// 復旧の要求の識別子（推測できない ID。`LIFE-63`）。段 1 の結果と確認コードの印の両方が持つ。
/// 空は作れない。`Debug` は固定の文字列（`SECR-23`）。`new` は短い ID も作れる。固定の長さで作る本番の作り方は #6340。
#[derive(PartialEq, Eq)]
pub(crate) struct RecoveryRequestId(Vec<u8>);

impl RecoveryRequestId {
    /// 空なら `None`。
    pub(crate) fn new(bytes: Vec<u8>) -> Option<Self> {
        (!bytes.is_empty()).then_some(Self(bytes))
    }
}

impl fmt::Debug for RecoveryRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryRequestId(..)")
    }
}

/// 段 1 を通った復旧コード。受理ではなく、確認コードの段へ進んでよいことだけを表す。
/// `Clone`・`PartialEq`・`Display` を持たず、`Debug` は固定の文字列（`SECR-11`・`SECR-23`）。
pub(crate) struct VerifiedRecoveryCode {
    code: PresentedRecoveryCode,
    request: RecoveryRequestId,
}

impl fmt::Debug for VerifiedRecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedRecoveryCode(..)")
    }
}

/// 本人の確認コードの検証が通った印。どの復旧の要求の確認かと、期限（`expires_at_ms`。`now < 期限` の間だけ有効。
/// `LIFE-63`・`AMTH-9`）も持つ。段 2 は残り時間（期限 - 現在時刻）が 10 分を超える印を拒否する。
/// 発行時刻を持たないので、発行時の有効期間の検査はここでは行わない（#6341）。
/// 本番で作る関数は、確認コードの検証と一緒に足す。
pub(crate) struct RecoveryConfirmationAccepted {
    principal: PrincipalId,
    request: RecoveryRequestId,
    expires_at_ms: i64,
}

impl fmt::Debug for RecoveryConfirmationAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryConfirmationAccepted(..)")
    }
}

/// 段 1 の拒否。値を持たない（`SECR-23`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryCodeVerifyError {
    /// 前段の試行の制限が許可しなかった。一様な表示に畳むかは未決（`UISF-33`）。
    NotAdmitted,
    /// 提示を受け付けない。画面には [`RecoveryFailureReason::fold`] の結果だけを出す。
    Refused(RecoveryFailureReason),
    /// 照会の失敗。成功と読まない（`AUDB-28`）。
    Lookup(StoreError),
}

impl fmt::Debug for RecoveryCodeVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCodeVerifyError(..)")
    }
}

/// 段 2 の拒否。値を持たない（`SECR-23`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryRedeemError {
    /// 印の本人か復旧の要求の不一致、確認コードの印の期限切れか残り時間の上限超過、保存先の拒否（使用済みを含む）。
    Refused(RecoveryFailureReason),
    /// 期限が時刻以前か、有効時間が上限を超える。保存先は呼んでいない。
    InvalidExpiry,
    /// 開始の操作の失敗。`Unknown` は反映済みかもしれず、成功と読まない（`AUDB-28`）。
    Start(StoreError),
}

impl fmt::Debug for RecoveryRedeemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryRedeemError(..)")
    }
}

/// 段 1: 提示されたコードが、本人の未使用のコードかを確かめる。状態は変えない。
///
/// - 前提: `principal` はハンドルから引いた本人。引けなければ `None`（照会の回数は変えない。`THRT-25`）。
/// - 前提: `request` はこの復旧の要求の識別子。通った印が持ち、段 2 で確認コードの印と照合する。
/// - 前提（Claude の案）: `None` のときも、口の実装は提示されたハンドルなどの単位で同じ上限を掛ける
///   （[`AttemptGate::admit`]。`THRT-25`）。
/// - 前提: 有効でない本人（停止中・削除済み）は、保存先が拒否しコードを使用済みにしないことに頼る。この段は本人の状態を
///   見ず、今の契約にはその義務が無い（追跡は #2331。入るまで公開・結線しない）。
/// - 戻り値: 通ったときだけ [`VerifiedRecoveryCode`]。
/// - エラー: 値を見る前に `gate` を 1 回だけ問い、拒否なら保存先に触れない。再試行しない（`AUDB-30`）。
pub(crate) async fn verify_recovery_code<G, R>(
    gate: &G,
    store: &R,
    principal: Option<&PrincipalId>,
    request: RecoveryRequestId,
    presented: &SecretString,
) -> Result<VerifiedRecoveryCode, RecoveryCodeVerifyError>
where
    G: AttemptGate + ?Sized,
    R: RecoveryCodeStore,
{
    use RecoveryCodeVerifyError::{Lookup, NotAdmitted, Refused};

    match gate.admit(AttemptKind::RecoveryCode, principal).await {
        AttemptDecision::Allow => {}
        AttemptDecision::Deny => return Err(NotAdmitted),
    }
    let (id, secret) =
        parse_recovery_code(presented).ok_or(Refused(RecoveryFailureReason::CodeMalformed))?;
    let owner = store
        .find_recovery_code_owner(&id, &secret)
        .await
        .map_err(Lookup)?;
    let principal = principal.ok_or(Refused(RecoveryFailureReason::UnknownHandle))?;
    if owner.as_ref() != Some(principal) {
        return Err(Refused(RecoveryFailureReason::CodeRejected));
    }
    let code = PresentedRecoveryCode::new(principal.clone(), id, secret)
        .ok_or(Refused(RecoveryFailureReason::CodeMalformed))?;
    Ok(VerifiedRecoveryCode { code, request })
}

/// 段 2: 2 つの印を使い切り、コードの消費と復旧セッションの発行を 1 操作で行う（`LIFE-62`）。
///
/// - 前提: `session` と `expires_at_ms` は呼び出し側が決める。有効時間（`expires_at_ms - now_ms`）は
///   [`RECOVERY_SESSION_MAX_TTL_MS`] まで（ちょうどは通す）。試行の制限はここでは問わない。
/// - 前提: `now_ms` は、この関数を呼ぶ直前に組込み先の時計の口（`HOST-1`）から取り直した値を渡す（`AUDB-16`）。
///   要求の初めに取った古い時刻を渡すと、期限切れの確認コードが通る。
/// - 前提: 有効でない本人（停止中・削除済み）は、保存先が拒否しコードを使用済みにしないことに頼る。この段は本人の状態を
///   見ず、今の契約にはその義務が無い（追跡は #2331。入るまで公開・結線しない）。
/// - 戻り値: 保存先が成功を返したときだけ `Ok`。
/// - エラー: 本人・復旧の要求の不一致、確認コードの印の期限切れ（`now_ms >= 期限`）、印の残り時間が 10 分超
///   （ちょうどは通す。引き算の桁あふれを含む。`LIFE-63`）、復旧セッションの期限の不正は保存先を呼ばない
///   （コードは消費しない）。再試行しない（`AUDB-30`）。
pub(crate) async fn start_recovery_with_verified_codes<F: RecoveryFlowStore>(
    flow: &F,
    code: VerifiedRecoveryCode,
    confirmation: RecoveryConfirmationAccepted,
    session: SessionId,
    expires_at_ms: i64,
    now_ms: i64,
) -> Result<(), RecoveryRedeemError> {
    let refused = RecoveryRedeemError::Refused(RecoveryFailureReason::CodeRejected);
    if code.code.principal() != &confirmation.principal
        || code.request != confirmation.request
        || now_ms >= confirmation.expires_at_ms
        || confirmation
            .expires_at_ms
            .checked_sub(now_ms)
            .is_none_or(|remaining| remaining > CONFIRMATION_MAX_REMAINING_MS)
    {
        return Err(refused);
    }
    // 桁あふれは上限を超えた扱いにする。時刻以前の期限は `RecoveryStart::new` が拒否する。
    if expires_at_ms
        .checked_sub(now_ms)
        .is_none_or(|ttl| ttl > RECOVERY_SESSION_MAX_TTL_MS)
    {
        return Err(RecoveryRedeemError::InvalidExpiry);
    }
    let start = RecoveryStart::new(code.code, session, expires_at_ms, now_ms)
        .ok_or(RecoveryRedeemError::InvalidExpiry)?;
    // 消費（失効）と復旧セッションの発行を同じ単位で記録する（`HOST-11`）。種別は今あるものを使う（`D-2026-12-31-3` の (3)(y)）。
    let recorded = Recorded::new(start, ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
    flow.start_recovery(recorded).await.map_err(|e| match e {
        StoreError::Rejected(_) => refused,
        StoreError::Retryable | StoreError::Unknown => RecoveryRedeemError::Start(e),
    })
}

/// 復旧の開始の入口が使う口の束（仮称）。
struct RecoveryStartPorts<'a, G: ?Sized, C, R, F> {
    gate: &'a G,
    /// ハンドルの照会だけに使う。
    principals: &'a C,
    codes: &'a R,
    flow: &'a F,
    clock: &'a dyn Clock,
    rng: &'a dyn Rng,
    sha: &'a dyn Sha256Port,
}

/// 復旧の開始の失敗。値を持たない（`SECR-23`）。
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryEntryError {
    /// 前段の試行の制限が許可しなかった。
    NotAdmitted,
    /// 段 1・段 2 の拒否。どの段かと理由は持たない（`THRT-25`）。
    Refused(UniformFailure),
    /// ハンドルかコードの照会の失敗。拒否に畳まない。
    Lookup(StoreError),
    /// 乱数の失敗。保存先は呼んでいない（`HOST-2`）。
    Random(RngError),
    /// 期限を作れない（時刻の桁あふれなど）。開始は呼んでいない。
    InvalidExpiry,
    /// 開始の操作の失敗。`Unknown` は反映済みかもしれず、成功と読まない（`AUDB-28`）。
    Start(StoreError),
}

impl fmt::Debug for RecoveryEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryEntryError(..)")
    }
}

/// ハンドルと復旧コードから復旧セッションを始め、Cookie に載せる平文を返す（仮称。`LIFE-23`・`LIFE-62`）。
///
/// - 前提: CSRF の検査と Cookie の発行は呼び出し側。停止中の本人は見ない（#2331）ので公開・結線しない。
/// - 前提: 有効時間は [`RECOVERY_SESSION_MAX_TTL_MS`] に固定し、呼び出し側は渡せない。
/// - 戻り値: 保存先が成功を返したときだけ値。失敗・成否不明では捨てる（`AUDB-28`）。
/// - エラー: 拒否は [`RecoveryEntryError::Refused`] の 1 種類。再試行しない（`AUDB-30`）。
async fn start_recovery_by_handle<G, C, R, F>(
    ports: RecoveryStartPorts<'_, G, C, R, F>,
    handle: Option<&PrincipalHandle>,
    presented: &SecretString,
    request: RecoveryRequestId,
    confirmation: RecoveryConfirmationAccepted,
) -> Result<SecretString, RecoveryEntryError>
where
    G: AttemptGate + ?Sized,
    C: CredentialStore,
    R: RecoveryCodeStore,
    F: RecoveryFlowStore,
{
    use RecoveryEntryError as E;

    // 乱数の失敗をハンドル・コードの正誤と結び付けないため、最初に作る。
    let mut issued = issue_session_value(ports.rng, ports.sha).map_err(E::Random)?;
    // 到達しない `None` は値を作らず失敗に畳む（fail-closed）。
    let plaintext = issued
        .take_plaintext()
        .ok_or(E::Random(RngError::Unavailable))?;
    // 見つからなくても打ち切らず、段 1 へ `None` を渡す（`THRT-25`）。
    let principal = match handle {
        Some(handle) => ports
            .principals
            .find_principal_by_handle(handle)
            .await
            .map_err(E::Lookup)?,
        None => None,
    };
    let code = verify_recovery_code(
        ports.gate,
        ports.codes,
        principal.as_ref(),
        request,
        presented,
    )
    .await
    .map_err(|e| match e {
        RecoveryCodeVerifyError::NotAdmitted => E::NotAdmitted,
        RecoveryCodeVerifyError::Refused(reason) => E::Refused(reason.fold()),
        RecoveryCodeVerifyError::Lookup(e) => E::Lookup(e),
    })?;
    // 段 1 の間に確認の印が切れうるので、段 2 の直前に読み直す（`AUDB-16`）。
    let now_ms = ports.clock.now();
    let expires_at_ms = now_ms
        .checked_add(RECOVERY_SESSION_MAX_TTL_MS)
        .ok_or(E::InvalidExpiry)?;
    let session = SessionId::from_value_hash(issued.into_hash());
    start_recovery_with_verified_codes(
        ports.flow,
        code,
        confirmation,
        session,
        expires_at_ms,
        now_ms,
    )
    .await
    .map_err(|e| match e {
        RecoveryRedeemError::Refused(reason) => E::Refused(reason.fold()),
        RecoveryRedeemError::InvalidExpiry => E::InvalidExpiry,
        RecoveryRedeemError::Start(e) => E::Start(e),
    })?;
    Ok(plaintext)
}
