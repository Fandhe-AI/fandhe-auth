//! ログアウトの口。手元の記録の失効の後に、Provider の refresh の失効を求める（TASK-325。#8052）。
//!
//! 排他は取らず、世代の一致も条件にしない（進行中の更新を待たない）。型・関数の名前は仮称。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::session_refresh::{RefreshRevocationFailed, RefreshRevocationPort, SessionTokenStore};

/// ログアウトで記録を失効させる保存の口。
///
/// 実装が守る条件（型では保証できない）:
/// - 記録の失効・世代の加算・送信前の印の消去・refresh の取り出しを、1 つの原子的な操作で行う
///   （取り出しを分けると、間に成立した更新の新しい refresh を取り逃す）。
/// - 排他も世代の一致も条件にしない。印があっても成立し、保存中の refresh を返す。
///   排他の解放も、進行中の更新の終わりも待たない（`D-2026-12-30-2` の (3)(g)）。
/// - 記録が無ければ `Ok(None)`。世代は戻さない。
/// - ログアウト以外で失効した記録では、refresh が残っていれば返してよい。義務にするかは未決（#8262）。
///   その値をいつ消すかの条件も無い（未決。#8262）。
/// - ログアウトで失効させた記録には、失効の直前の refresh を、その記録の元の期限まで秘密値として残す
///   （`D-2026-12-30-3` の (3)(a)）。
/// - 残した値は、元の期限が過ぎたときと、同じ保存の鍵で再ログインしたときに消す（`D-2026-12-30-7` の
///   (3)(i)）。期限の後のログアウトは返さずに消す。その後に呼び出しが無い分は、組込み先の定期の片付けで
///   消す（遅れの上限は未決。`D-2026-12-30-7` の (5)(c)。#8262）。消した後は、提供元に失効を頼めて
///   いなかった前の refresh の失効はやり直せない。
/// - 定期の片付けは、記録が失効済みで期限切れのままであることを同じ原子的な操作で確かめ、値だけを消す。
///   世代と印の番号は残す（`SessionTokenStore` の世代を戻さない条件などの当てはめ。Claude の案）。
/// - 元の期限は、失効の時点でその記録が持っていた期限。ログアウトでも呼び直しでも延ばさない。期限を
///   持たない保存先は決めて持つ（Claude の読み）。
/// - `Err` は確定したかが分からない失敗。呼び出し側は同じ key でもう一度ログアウトを呼ぶ。期限の内の
///   呼び直しは残した refresh を返し、`Ok(None)` にしない。最初の呼び出しが失効させていても、何も
///   変えずに失敗していても同じ（後者は利用者の決定 `D-2026-12-30-7` の (3)(j)）。
/// - 成功を返した後のもう一度の呼び出しも、期限の内は同じ値を返す（回数も呼ぶ口も問わない）。保存先は
///   応答が届いたかを知らないため（決定の文からの Claude の読み）。
///
/// 限界（`D-2026-12-30-7` の (3)(k)(l)。組込み先がコードで確かめる）:
/// - `Err` を返したログアウトが遅れて効くと、新しいログインを失効させうる。余分なログアウトで権限は
///   増えないが、もう一度ログインが要り、新しい refresh が提供元で期限まで有効に残りうる。
/// - 更新の開始と、印の解放（`release_mark`。決定の文では「排他の解放」）の遅れた確定は、契約テストが
///   見ない。
pub trait SessionLogoutStore<K: ?Sized>: SessionTokenStore<K> {
    /// 記録を失効させ、失効の直前に保存していた refresh を返す。
    ///
    /// 返した値は元の期限まで残し、期限の後の呼び出しでは返さずに消す（詳細は trait の条件）。
    fn revoke_session(
        &self,
        key: &K,
    ) -> impl Future<Output = Result<Option<SecretString>, Self::Error>>;
}

/// ログアウトが成立したときの、Provider の側の失効の結果。
#[must_use = "Provider の失効に失敗すると refresh が有効なまま残りうる"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProviderRevocation {
    /// 渡した refresh の失効を Provider が成功と答えた。系列の全体が失効したとは限らない。
    /// 渡すのは記録の失効の時点の値で、進行中の更新が先に消費していることがある。消費済みの値で系列を
    /// 失効しない Provider では、更新が `StoreFailed`・`SupersededUnrevoked` で終わる場合や途中で
    /// 捨てられた場合に、新しい refresh が有効なまま残りうる。
    Accepted,
    /// 渡す refresh が無く、Provider へ出していない。Provider の側で失効済みという意味ではない。
    /// `RecordNotRevoked` の後の呼び直しでこれなら、refresh が有効なまま残りうる。
    NotSent,
    /// Provider の失効に失敗した。記録は失効のまま。refresh は有効なまま残りうる。
    Failed(RefreshRevocationFailed),
}

/// ログアウトの失敗。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionLogoutError {
    /// 手元の記録の失効を確かめられなかった。Provider へは出していない。
    RecordNotRevoked,
}

impl fmt::Display for SessionLogoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SessionLogoutError::RecordNotRevoked => "session record could not be revoked",
        })
    }
}

impl std::error::Error for SessionLogoutError {}

/// セッションの key でログアウトする口。`Debug` は実装しない。
pub struct SessionLogout<S, R> {
    store: S,
    port: R,
}

impl<S, R> SessionLogout<S, R> {
    /// 保存の口と Provider の失効の口から作る。
    pub fn new(store: S, port: R) -> Self {
        SessionLogout { store, port }
    }

    /// `key` の記録を失効させ、その後に Provider の refresh の失効を 1 回求める。
    ///
    /// - 前提: key が本人のものかは組込み先が確かめる。future は最後まで走らせる（捨てると Provider の失効が出ないことがある）。
    /// - 戻り値: `Ok` はログアウト成立。どの結果も系列の失効は保証しない（[`ProviderRevocation`]）。
    /// - 誤り: 記録の失効の失敗。口の誤りの内容は返さない。失効が確定していることもある（[`ProviderRevocation::NotSent`]）。
    /// - 世代を条件にした失効（`Rejected`・`Unresolved` の後）の代わりにしない。無条件に失効させる。
    pub async fn logout<K>(&self, key: &K) -> Result<ProviderRevocation, SessionLogoutError>
    where
        K: ?Sized,
        S: SessionLogoutStore<K>,
        R: RefreshRevocationPort,
    {
        let refresh = self
            .store
            .revoke_session(key)
            .await
            .map_err(|_| SessionLogoutError::RecordNotRevoked)?;
        let Some(refresh) = refresh else {
            return Ok(ProviderRevocation::NotSent);
        };
        Ok(match self.port.revoke_refresh(&refresh).await {
            Ok(()) => ProviderRevocation::Accepted,
            Err(failed) => ProviderRevocation::Failed(failed),
        })
    }
}
