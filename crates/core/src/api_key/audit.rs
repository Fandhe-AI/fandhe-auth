//! 発行・照合・失効の監査の項目（`AMTH-22`・`HOST-13`）。名前・理由コードの値は仮称で人の確認待ち（`ACPT-7`）。
//!
//! 成功した発行と失効は契約の中の記録（`HOST-11`。`ChangeKind::Issuance`・`Revocation`）が持ち、ここでは作らない。
//! ここで作るのは、失敗（発行・照合・失効）と照合の成功の `AuthEvent`。
//! 載せるのは操作・静的な理由コード・時刻・キーの内部 ID だけで、値・ハッシュ・接頭辞・提示された文字列は載せない（`SECR-23`）。
//! 本人の内部 ID は `AuthEvent` の欄に置かない（`AAUD-42`）。置き方は人の確認待ち。
//! 外向きの拒否は 1 種類のまま（`THRT-25`）で、理由コードは監査にだけ使う。
//! 照合の時刻は `Clock` から読み、認可の後に期限だけを確かめ直す（`AMTH-19`・`HOST-1`）。`at_ms` は判定に使った時刻。
//! 発行・失効を束ねる流れは `flow`（`TASK-768` 4/6・5/6）。組込み先の認可の拒否は `host_*` の理由コードで監査にだけ分ける（`HOST-15`）。

use core::fmt;

use super::ApiKeyFormatError;
use super::ApiKeyPrefix;
use super::principal::ApiKeyPrincipal;
use super::reject::ApiKeyRejected;
use super::scope::{ScopeRefusal, recheck_for_use};
use super::session_gate::GateRefusal;
use super::store::{ApiKeyId, ApiKeyScope, ApiKeyStore, ID_BYTES};
use super::verify::{ApiKeyVerifyError, verify_api_key};
use crate::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use crate::db_contract::{Rejection, StoreError};
use crate::dpop::thumbprint::Sha256Port;
use crate::host_authorizer::{AdminDenyReason, HostAuthorizer};
use crate::ports::{Clock, RngError};

/// 監査の対象になる操作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApiKeyOperation {
    Issue,
    Verify,
    Revoke,
}

impl ApiKeyOperation {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::Verify => "verify",
            Self::Revoke => "revoke",
        }
    }
}

/// 失敗の理由コード。列挙子を足すと `as_str` が、誤りの対応を足すと各 `from_*` がコンパイルで落ちる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApiKeyReason {
    Malformed,
    ChecksumMismatch,
    NotAccepted,
    StoreFailure,
    RngFailure,
    Duplicate,
    NotApplicable,
    SessionInvalid,
    ReauthRequired,
    WindowInvalid,
    InvalidExpiry,
    HostDenied,
    HostUnavailable,
    HostTimeout,
    HostFailed,
    ScopeNotInKey,
    ScopeExceedsGrantor,
}

impl ApiKeyReason {
    pub(crate) const ALL: [Self; 17] = [
        Self::Malformed,
        Self::ChecksumMismatch,
        Self::NotAccepted,
        Self::StoreFailure,
        Self::RngFailure,
        Self::Duplicate,
        Self::NotApplicable,
        Self::SessionInvalid,
        Self::ReauthRequired,
        Self::WindowInvalid,
        Self::InvalidExpiry,
        Self::HostDenied,
        Self::HostUnavailable,
        Self::HostTimeout,
        Self::HostFailed,
        Self::ScopeNotInKey,
        Self::ScopeExceedsGrantor,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::ChecksumMismatch => "checksum_mismatch",
            Self::NotAccepted => "not_accepted",
            Self::StoreFailure => "store_failure",
            Self::RngFailure => "rng_failure",
            Self::Duplicate => "duplicate",
            Self::NotApplicable => "not_applicable",
            Self::SessionInvalid => "session_invalid",
            Self::ReauthRequired => "reauth_required",
            Self::WindowInvalid => "window_invalid",
            Self::InvalidExpiry => "invalid_expiry",
            Self::HostDenied => "host_denied",
            Self::HostUnavailable => "host_unavailable",
            Self::HostTimeout => "host_timeout",
            Self::HostFailed => "host_failed",
            Self::ScopeNotInKey => "scope_not_in_key",
            Self::ScopeExceedsGrantor => "scope_exceeds_grantor",
        }
    }

    pub(crate) const fn from_verify(e: ApiKeyVerifyError) -> Self {
        match e {
            ApiKeyVerifyError::Format(ApiKeyFormatError::Shape) => Self::Malformed,
            ApiKeyVerifyError::Format(ApiKeyFormatError::Checksum) => Self::ChecksumMismatch,
            ApiKeyVerifyError::NotAccepted => Self::NotAccepted,
            ApiKeyVerifyError::Store(_) => Self::StoreFailure,
            ApiKeyVerifyError::Scope(e) => Self::from_scope(e),
        }
    }

    /// scope の拒否。組込み先の誤り 3 種は門と同じコードで、`Deny` だけ分ける。
    pub(crate) const fn from_scope(e: ScopeRefusal) -> Self {
        match e {
            ScopeRefusal::NotInKey => Self::ScopeNotInKey,
            ScopeRefusal::Host(r) => match r {
                AdminDenyReason::Denied => Self::ScopeExceedsGrantor,
                AdminDenyReason::Unavailable => Self::HostUnavailable,
                AdminDenyReason::Timeout => Self::HostTimeout,
                AdminDenyReason::Failed => Self::HostFailed,
            },
        }
    }

    /// 門の拒否。ストアの誤りは区別しない。組込み先の認可の拒否は 4 種を監査にだけ分ける（`HOST-15`）。
    pub(crate) const fn from_gate(e: GateRefusal) -> Self {
        match e {
            GateRefusal::SessionInvalid => Self::SessionInvalid,
            GateRefusal::SessionStore(_) => Self::StoreFailure,
            GateRefusal::ReauthRequired => Self::ReauthRequired,
            GateRefusal::WindowInvalid => Self::WindowInvalid,
            GateRefusal::HostDenied(r) => match r {
                AdminDenyReason::Denied => Self::HostDenied,
                AdminDenyReason::Unavailable => Self::HostUnavailable,
                AdminDenyReason::Timeout => Self::HostTimeout,
                AdminDenyReason::Failed => Self::HostFailed,
            },
        }
    }

    pub(crate) const fn from_rng(e: RngError) -> Self {
        match e {
            RngError::Unavailable | RngError::Timeout => Self::RngFailure,
        }
    }

    /// 発行の失敗。重複だけを分け、残りは区別しない。
    pub(crate) const fn from_issue_store(e: StoreError) -> Self {
        match e {
            StoreError::Rejected(Rejection::AlreadyRegistered) => Self::Duplicate,
            StoreError::Retryable | StoreError::Unknown | StoreError::Rejected(_) => {
                Self::StoreFailure
            }
        }
    }

    /// 失効の失敗。未知・他の本人・失効済みは区別しない（`SESS-29`・`THRT-25`）。
    pub(crate) const fn from_revoke_store(e: StoreError) -> Self {
        match e {
            StoreError::Rejected(Rejection::AlreadyConsumed) => Self::NotApplicable,
            StoreError::Retryable | StoreError::Unknown | StoreError::Rejected(_) => {
                Self::StoreFailure
            }
        }
    }
}

/// API Key の監査イベントの欄（`AMTH-22`・`HOST-13`）。外の crate からは作れない。
///
/// 持つのは操作・理由コード（失敗のとき）・時刻・キーの内部 ID（分かるとき）だけ。
/// キーの内部 ID を組込み先へ渡す範囲は人の確認待ち。`Debug` は値を出さない（`SECR-23`・`AAUD-42`）。
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKeyEventDetail {
    operation: ApiKeyOperation,
    reason: Option<ApiKeyReason>,
    key_id: Option<[u8; ID_BYTES]>,
    at_ms: i64,
}

impl ApiKeyEventDetail {
    fn new(
        operation: ApiKeyOperation,
        reason: Option<ApiKeyReason>,
        key_id: Option<&ApiKeyId>,
        at_ms: i64,
    ) -> Self {
        Self {
            operation,
            reason,
            key_id: key_id.map(|k| *k.as_bytes()),
            at_ms,
        }
    }

    /// 操作の静的なコード（`issue`・`verify`・`revoke`）。
    #[must_use]
    pub const fn operation(&self) -> &'static str {
        self.operation.as_str()
    }

    /// 失敗の理由コード（静的。`[a-z][a-z0-9_]*`）。成功の照合では `None`。
    #[must_use]
    pub const fn reason_code(&self) -> Option<&'static str> {
        match self.reason {
            Some(r) => Some(r.as_str()),
            None => None,
        }
    }

    /// 起きた時刻（ミリ秒）。
    #[must_use]
    pub const fn at_ms(&self) -> i64 {
        self.at_ms
    }

    /// キーの内部 ID の不透明なバイト列。引き当て前の拒否では `None`。
    #[must_use]
    pub const fn key_id(&self) -> Option<&[u8; ID_BYTES]> {
        self.key_id.as_ref()
    }

    /// 全欄のバイト列（試験専用。秘密の走査の面）。欄を足すと分解がコンパイルで落ち、走査の漏れを防ぐ。
    #[cfg(test)]
    pub(crate) fn field_bytes(&self) -> Vec<Vec<u8>> {
        let Self {
            operation,
            reason,
            key_id,
            at_ms,
        } = self;
        let mut out = vec![operation.as_str().as_bytes().to_vec()];
        out.extend(reason.iter().map(|r| r.as_str().as_bytes().to_vec()));
        out.extend(key_id.iter().map(|k| k.to_vec()));
        out.push(at_ms.to_le_bytes().to_vec());
        out.push(at_ms.to_string().into_bytes());
        out
    }

    /// 試験用の値。
    #[cfg(test)]
    pub(crate) fn sample() -> Self {
        Self::new(
            ApiKeyOperation::Verify,
            Some(ApiKeyReason::NotAccepted),
            Some(&ApiKeyId::from_bytes([7; ID_BYTES])),
            1_000,
        )
    }
}

impl fmt::Debug for ApiKeyEventDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyEventDetail(..)")
    }
}

/// 照合の結果から監査イベントを作る（`AMTH-22`）。成功はキーの ID、失敗は拒否の分類と、キーを特定できたときだけその ID。
pub(crate) fn verify_event(
    result: Result<&ApiKeyId, (ApiKeyVerifyError, Option<&ApiKeyId>)>,
    at_ms: i64,
) -> AuthEvent {
    match result {
        Ok(id) => AuthEvent::ApiKeyAccepted {
            detail: ApiKeyEventDetail::new(ApiKeyOperation::Verify, None, Some(id), at_ms),
        },
        Err((e, id)) => AuthEvent::ApiKeyRejected {
            detail: ApiKeyEventDetail::new(
                ApiKeyOperation::Verify,
                Some(ApiKeyReason::from_verify(e)),
                id,
                at_ms,
            ),
        },
    }
}

/// 発行の失敗（門・期限・scope・乱数・ストア）。
#[derive(Debug, Clone, Copy)]
pub(crate) enum IssueFailure {
    Gate(GateRefusal),
    InvalidExpiry,
    Scope(ScopeRefusal),
    Rng(RngError),
    Store(StoreError),
}

pub(crate) fn issue_failure_event(
    failure: IssueFailure,
    id: Option<&ApiKeyId>,
    at_ms: i64,
) -> AuthEvent {
    let reason = match failure {
        IssueFailure::Gate(e) => ApiKeyReason::from_gate(e),
        IssueFailure::InvalidExpiry => ApiKeyReason::InvalidExpiry,
        IssueFailure::Scope(e) => ApiKeyReason::from_scope(e),
        IssueFailure::Rng(e) => ApiKeyReason::from_rng(e),
        IssueFailure::Store(e) => ApiKeyReason::from_issue_store(e),
    };
    AuthEvent::ApiKeyRejected {
        detail: ApiKeyEventDetail::new(ApiKeyOperation::Issue, Some(reason), id, at_ms),
    }
}

/// 失効の門の拒否。要求されたキーの内部 ID を持つ。
pub(crate) fn revoke_gate_event(e: GateRefusal, id: &ApiKeyId, at_ms: i64) -> AuthEvent {
    AuthEvent::ApiKeyRejected {
        detail: ApiKeyEventDetail::new(
            ApiKeyOperation::Revoke,
            Some(ApiKeyReason::from_gate(e)),
            Some(id),
            at_ms,
        ),
    }
}

/// 失効の失敗。要求されたキーの内部 ID を持つ。
pub(crate) fn revoke_failure_event(err: StoreError, id: &ApiKeyId, at_ms: i64) -> AuthEvent {
    AuthEvent::ApiKeyRejected {
        detail: ApiKeyEventDetail::new(
            ApiKeyOperation::Revoke,
            Some(ApiKeyReason::from_revoke_store(err)),
            Some(id),
            at_ms,
        ),
    }
}

/// 照合が使う口。
pub(crate) struct VerifyDeps<'a, S, K, H> {
    pub(crate) store: &'a S,
    pub(crate) sink: &'a K,
    pub(crate) host: &'a H,
    pub(crate) prefix: &'a ApiKeyPrefix,
    pub(crate) sha: &'a dyn Sha256Port,
    pub(crate) clock: &'a dyn Clock,
}

/// 照合して scope を再判定し、結果を 1 回だけ記録する。外向きの結果と記録の成否は分けて返し、記録の失敗で外向きの結果を変えない（`THRT-25`・`HOST-12`）。
///
/// - 前提: `required` はこの呼び出しに要る scope。受理されないキーでは組込み先に問わない。
/// - 期限: `deps.clock` を引き当ての前と認可の後に読み、どちらかで期限切れなら `NotAccepted`（`AMTH-19`）。
/// - 戻り値: `ApiKeyPrincipal`（人の本人の結果とは別の型。`AMTH-23`）。scope は `required` の要素だけ。
// TODO(TASK-815): `AttemptGate` は呼ばない。`HOST-26` の対象かは未決で、公開の口につなぐ前に伺う
// （`docs/records/task-815-attempt-gate.md` の 3/8 の節）。
pub(crate) async fn verify_api_key_recorded<S, K, H>(
    deps: &VerifyDeps<'_, S, K, H>,
    raw: &str,
    required: ApiKeyScope,
) -> (
    Result<ApiKeyPrincipal, ApiKeyRejected>,
    Result<(), SinkError>,
)
where
    S: ApiKeyStore,
    K: AuthEventSink,
    H: HostAuthorizer,
{
    let now_ms = deps.clock.now();
    let found = verify_api_key(deps.store, raw, deps.prefix, deps.sha, now_ms).await;
    let (event, outward) = match found {
        Ok(record) => match recheck_for_use(deps.host, record, required).await {
            Ok(current) => {
                // 認可の応答を待つ間に切れたキーを受理しない（`AMTH-19`）。
                let decided_ms = deps.clock.now();
                match ApiKeyPrincipal::from_accepted(current, decided_ms) {
                    Ok(p) => (verify_event(Ok(p.key_id()), decided_ms), Ok(p)),
                    Err(id) => {
                        let e = ApiKeyVerifyError::NotAccepted;
                        (verify_event(Err((e, Some(&id))), decided_ms), Err(e.fold()))
                    }
                }
            }
            Err((e, id)) => {
                let e = ApiKeyVerifyError::Scope(e);
                (verify_event(Err((e, Some(&id))), now_ms), Err(e.fold()))
            }
        },
        Err(e) => (verify_event(Err((e, None)), now_ms), Err(e.fold())),
    };
    let recorded = deps.sink.record(event).await;
    (outward, recorded)
}
