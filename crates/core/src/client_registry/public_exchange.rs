//! public クライアントの認可コード交換を受け付けてよいかの判定（`OCL-5`・`OPRV-9`。TASK-296 の #423）。
//!
//! public は資格情報なしで受け付け、PKCE の提示が無い要求は拒否する。confidential は常に拒否する（資格情報なしで通る経路は 0 件）。
//! `Ok` は PKCE の一致を意味しない。一致の照合と消費は `exchange_auth_code` が 1 操作で行い（`OPRV-32`・`AUDB-11`）、この判定を読み取り照合に使わない。
//! public の `client_id` は識別であって認証ではなく、`Ok` をクライアント認証を要する口の証拠にしない。
//! confidential の PKCE も既定で必須で、別の TASK が受け持つ（`OPRV-9`・`OPRV-10`。#2936・#3579）。PKCE を任意にする入力・設定は置かない。
//! 拒否の型は値・登録を持たず、応答の形は決めない（#3606）。暗号と比較は持たない（`DPOL-47`）。

use super::{ClientRegistration, ClientType};
use crate::db_contract::PkceS256Challenge;

/// 要求に含まれるクライアント資格情報の有無。
///
/// `Authorization` ヘッダ・`client_secret`・`client_assertion`・`client_assertion_type` のどれかがあれば、空や不正な値でも `Present`。
/// 要求からの取り出しは後続（#3564・#3028・#3606）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PresentedCredentials {
    Absent,
    Present,
}

/// 拒否の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublicExchangeRejection {
    /// public の登録ではない。
    NotPublic,
    /// public が資格情報を提示した（〔提案〕。安全側の拒否）。
    CredentialsPresented,
    /// PKCE の提示が無い、または形式違反。
    PkceMissing,
}

impl PublicExchangeRejection {
    /// 拒否とともにコードを無効化するか（`OPRV-32`・`OPRV-33`）。
    ///
    /// 真なら、呼び出し側は `pkce` が `None` の `AuthCodeBinding` で `exchange_auth_code` を呼んで消費させる。
    /// クライアント認証の失敗側では無効化しない（第三者がコードを潰せない）。
    /// TODO(#3579): 交換への結線。
    pub(crate) fn invalidates_code(self) -> bool {
        match self {
            Self::PkceMissing => true,
            Self::NotPublic | Self::CredentialsPresented => false,
        }
    }
}

/// public クライアントの認可コード交換を受け付けてよいかを判定する。評価順は種別、資格情報、PKCE。
pub(crate) fn check_public_code_exchange(
    reg: &ClientRegistration,
    credentials: PresentedCredentials,
    pkce: Option<&PkceS256Challenge>,
) -> Result<(), PublicExchangeRejection> {
    match reg.client_type() {
        ClientType::Confidential => return Err(PublicExchangeRejection::NotPublic),
        ClientType::Public => {}
    }
    match credentials {
        PresentedCredentials::Present => return Err(PublicExchangeRejection::CredentialsPresented),
        PresentedCredentials::Absent => {}
    }
    match pkce {
        None => Err(PublicExchangeRejection::PkceMissing),
        Some(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests;
