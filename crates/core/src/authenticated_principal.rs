//! 認証が要る操作が引数で受ける、認証済みの主体の型と、資格情報の種別による拒否（`PKEY-41`。`TASK-781` 6/8）。
//!
//! 主体が示すのは資格情報の種別の規則を通ったことだけで、セッションが有効なことは示さない。
//! 有効性（`SESS-9`）・スコープ（`LIFE-29`）・鮮度（`SESS-38`）と本人は、各操作が関門で毎回引く。
//! 呼び出し側が作った照会の結果は受けない（`AMTH-23`）。
//! 種別の分類は組込み先が経路の定義で行う。名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use crate::db_contract::PresentedSession;
use crate::session_value::SessionAuthError;

#[cfg(test)]
mod tests;

/// 呼び出しに付いた資格情報の種別。
///
/// ここに無い種別（OIDC クライアントの資格情報・API Key など）は [`Self::Missing`] で渡して拒否する。
/// 種別ごとの扱いは `TASK-457`。
#[derive(Debug)]
pub(crate) enum CallerCredential<'a> {
    /// 無い。または種別を判別できない（fail-closed）。
    Missing,
    /// Cookie のセッションの値。
    Session(&'a PresentedSession),
    /// エージェントの資格情報。値は受け取らない。
    Agent,
}

/// 認証が要る操作に渡す主体。欄は private で、作る口は [`Self::from_credential`] だけ。
///
/// 本人 ID は持たない。本人の証拠として単独で使わない。
#[derive(Debug)]
pub(crate) struct AuthenticatedPrincipal<'a> {
    presented: &'a PresentedSession,
}

impl<'a> AuthenticatedPrincipal<'a> {
    /// セッションの資格情報だけを通す。
    ///
    /// # Errors
    ///
    /// 無い・判別できない資格情報と、エージェントの資格情報は拒否する。
    pub(crate) const fn from_credential(
        credential: CallerCredential<'a>,
    ) -> Result<Self, PrincipalRefusal> {
        match credential {
            CallerCredential::Session(presented) => Ok(Self { presented }),
            CallerCredential::Missing => Err(PrincipalRefusal::Missing),
            CallerCredential::Agent => Err(PrincipalRefusal::Agent),
        }
    }

    /// 関門へ渡すための読み出し。
    pub(crate) const fn presented(&self) -> &'a PresentedSession {
        self.presented
    }
}

/// 拒否の内部の理由。外向きは分けない（`THRT-25`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrincipalRefusal {
    Missing,
    Agent,
}

impl PrincipalRefusal {
    /// 外向きの「認証なし」。どの理由も同じ種類になる。
    pub(crate) const fn session_error(self) -> SessionAuthError {
        match self {
            Self::Missing | Self::Agent => SessionAuthError::Missing,
        }
    }
}
