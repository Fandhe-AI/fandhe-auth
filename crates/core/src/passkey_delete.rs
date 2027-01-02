//! 本人が passkey を削除する操作の判定の入口（`SESS-33`・`SESS-38`・`PKEY-26`・`TASK-234`）。
//!
//! 再認証の鮮度を確かめてから、台帳先行の削除の入口（`ledger_append`）を通す。確認で拒否した要求は台帳にも保存先にも書かない。
//! DB の側では、削除と他セッションの失効はこの 1 操作の原子性に任せ、2 回の呼び出しに分けない（`SESS-33`・`AUDB-47`）。
//! 操作中のセッションは残す（`SESS-34`・検討中）。残す対象は関門の照会の結果からだけ取る。
//! 台帳の再適用は認証手段の印だけでセッションを失効させないので、解けるまで入口を外へつながない。TODO(#8324)
//! 操作中のセッションが有効であることは、台帳へ書く前と、DB の更新と同じ操作の中の両方で確かめる
//! （`D-2026-12-26-1` の (3)(l)）。
//! 台帳の ID が違う・未登録・読めない間は削除を拒むが、ログインと発行はまだ止まらない。止める仕組み（`TASK-549`）が入るまで入口をつながない
//! （`D-2026-12-31-2` の (3)(b)）。TODO(#1573)
//! 再認証をしていなくても、ログインの `auth_time` が窓の内なら通る（`SESS-40`・検討中）。
//! エージェントの登録への影響は `TASK-234` の対象外（`AGCR-41`。追跡は `TASK-437`）。
//! HTTP は受けず、CSRF の検査も持たない。呼び出し側は `csrf_gate` の `decide` が `Allow` を返した要求だけを通す（`CSRF-1`・`CSRF-2`）。
//! 最後の 1 つの削除の拒否（`PKEY-28`・`AUDB-66`）が無いので、`TASK-614` の前に本番の経路へつながない。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`）。置いただけで `SESS-33`・`SESS-38`・`PKEY-26` を満たしたことにはならない（`ACPT-7`）。

use std::time::Duration;

use crate::authenticated_principal::AuthenticatedPrincipal;
use crate::db_contract::{
    CredentialId, CredentialStore, LedgerApplicationStore, LedgerWriterId, RevocationStore,
    SessionStore, StoreError, TombstoneLedger,
};
use crate::ledger_append::{
    EntranceRefusal, LedgerWrite, LedgerWriteError, remove_credential_ledger_first,
};
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::reauth_gate::{ReauthGateRefusal, require_fresh};

#[cfg(test)]
mod tests;

/// 削除の要求。本人は受けず、主体のセッションを関門が引いた結果からだけ取る（`PKEY-41`）。
pub(crate) struct PasskeyDeleteRequest<'a> {
    pub(crate) principal: AuthenticatedPrincipal<'a>,
    pub(crate) credential_id: CredentialId,
    /// 判定と書き込みに使う時刻（UTC ミリ秒。`AUDB-16`）。
    pub(crate) now_ms: i64,
    /// 組込み先が設定で渡す再認証の窓。未設定は拒否する。
    pub(crate) window: Option<Duration>,
    /// 台帳の記録の書き手の ID。
    pub(crate) writer: LedgerWriterId,
}

/// 拒否の内部の分類。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PasskeyDeleteError {
    /// 関門の拒否。削除は始めていない。専用のエラーは [`ReauthGateRefusal::fold`] で得る（`SESS-45`）。
    Gate(ReauthGateRefusal),
    /// 台帳の入口の拒否。本人の passkey でない（他の本人と未知は区別しない。`THRT-25`）。台帳にも書いていない。
    Denied,
    /// 台帳の入口の読み取りの失敗。台帳にも書いていない。
    Read(StoreError),
    /// 台帳の入口が追記の段で止めた。DB は更新していない。追記の戻りの台帳の ID が違ったときや応答を失ったときは、
    /// 記録が台帳に残りうるので、「書いていない」と扱わない。
    Ledger(StoreError),
    /// 結果を確かめられない。台帳に書けた後に DB の更新が失敗した（操作中のセッションの条件の拒否を含む）。
    /// この時点では削除済みとも未削除とも扱わず、「消えていない」と利用者へ示さない。
    ///
    /// 台帳が先行し、再適用（`ORST-10`）は passkey を失効させるだけで、本人の他のセッションと refresh の系列は
    /// 残る（`SESS-33`）。再適用の後に入口から再試行しても [`Self::Denied`] で、残りの失効に届かない。
    /// 解けるまで入口を外へつながない。TODO(#8324)
    Unconfirmed(StoreError),
}

impl PasskeyDeleteError {
    /// 関門と条件つきの削除の拒否の外向きの種類（`THRT-25`）。
    ///
    /// [`Self::Unconfirmed`] で `Some` でも「削除されなかった」を意味しない。台帳の記録は残り、再適用で passkey が
    /// 失効しうる。画面で消えていないと示さない。
    pub(crate) fn session_rejection(self) -> Option<ReauthGateRejection> {
        match self {
            Self::Gate(refusal) => Some(refusal.fold()),
            Self::Unconfirmed(error) => ReauthGateRejection::of_acting_write(error),
            Self::Denied | Self::Read(_) | Self::Ledger(_) => None,
        }
    }
}

fn failed(error: LedgerWriteError<EntranceRefusal>) -> PasskeyDeleteError {
    match error {
        LedgerWriteError::Refused(EntranceRefusal::Denied) => PasskeyDeleteError::Denied,
        // 関門の後に操作中のセッションが使えなくなった。関門の拒否と同じ種類にする。
        LedgerWriteError::Refused(EntranceRefusal::SessionInvalid) => {
            PasskeyDeleteError::Gate(ReauthGateRefusal::SessionInvalid)
        }
        LedgerWriteError::Refused(EntranceRefusal::Read(e)) => PasskeyDeleteError::Read(e),
        LedgerWriteError::Ledger(e) => PasskeyDeleteError::Ledger(e),
        LedgerWriteError::Update(e) => PasskeyDeleteError::Unconfirmed(e),
    }
}

/// 本人の passkey の削除のただ 1 つの入口。再認証を確かめてから、台帳先行で失効させ、通知を記録する。
///
/// - 前提: CSRF の検査は呼び出し側。持ち主の照合は台帳の追記の前に行う（他の本人と未知の credential は区別しない）。
/// - セッション: 操作中を残し、本人の他の全セッションが失効する。拒否ではどれも失効させない（`SESS-45`）。
///   関門から判定までに操作中が失効すると [`ReauthGateRefusal::SessionInvalid`] の拒否。
/// - 判定の後に操作中が失効するか値が替わると、DB の更新が拒否し [`PasskeyDeleteError::Unconfirmed`]。
///   DB は何も変えないが、記録は台帳に残り、再適用はその passkey を失効させる（`ORST-10`）。
///   同じ本人の並行の削除でも起き、台帳が先の間は `ORST-10` の停止が全体に効く。TODO(#1573)
/// - エラー: `Err` は削除済みと扱わない。再試行しない（`AUDB-28`・`AUDB-30`）。
pub(crate) async fn delete_passkey_with_session<L, A, S, C, R>(
    ledger: &L,
    application: &A,
    sessions: &S,
    credentials: &C,
    revocations: &R,
    request: PasskeyDeleteRequest<'_>,
) -> Result<(), PasskeyDeleteError>
where
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    S: SessionStore,
    C: CredentialStore,
    R: RevocationStore,
{
    let PasskeyDeleteRequest {
        principal,
        credential_id,
        now_ms,
        window,
        writer,
    } = request;
    let holder = require_fresh(sessions, principal.presented(), now_ms, window)
        .await
        .map_err(PasskeyDeleteError::Gate)?;
    // TODO(TASK-614): 最後の 1 つの拒否は契約の側で原子的に行う。一覧の件数を読んで判定しない。
    let write = LedgerWrite {
        ledger,
        application,
        at_ms: now_ms,
        writer,
    };
    remove_credential_ledger_first(
        write,
        sessions,
        credentials,
        revocations,
        holder.into_acting_session(),
        credential_id,
    )
    .await
    .map_err(failed)
}
