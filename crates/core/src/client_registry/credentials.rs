//! 種別と認証方式と資格情報の組み合わせの検査（`OCL-5`。TASK-296 の #422）。
//!
//! 受理は 3 通りだけ（public で資格情報なし／`private_key_jwt` で検証鍵あり・secret なし／
//! `client_secret_basic` で secret あり・検証鍵なし）。ほかは最初に当たった 1 件を項目名つきで拒否する。
//! secret は有無だけを見て `expose` しない。理由は固定の項目名と種類だけで、登録・鍵・secret を持たない。
//! `load::load_registrations` が必ず呼ぶ。検査を外す設定は置かない。

use super::{ClientRegistration, ClientType, TokenEndpointAuthMethod};

const AUTH_METHOD: &str = "token_endpoint_auth_method";
const KEYS: &str = "verification_keys";
const SECRET: &str = "client_secret_hash";

/// 拒否の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CombinationReason {
    /// public が持ってはならない項目がある。
    NotAllowedForPublic,
    /// confidential に要る項目が無い。
    RequiredForConfidential,
    /// 登録された認証方式に要る項目が無い。
    RequiredByAuthMethod,
    /// 登録された認証方式が使わない資格情報がある。
    NotUsedByAuthMethod,
}

/// 項目名つきの拒否。値・登録は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CombinationRejected {
    item: &'static str,
    reason: CombinationReason,
}

impl CombinationRejected {
    /// 拒否した項目名。
    pub(crate) fn item(&self) -> &'static str {
        self.item
    }
    /// 拒否の種類。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn reason(&self) -> CombinationReason {
        self.reason
    }
}

impl std::fmt::Display for CombinationRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let why = match self.reason {
            CombinationReason::NotAllowedForPublic => "not allowed for a public client",
            CombinationReason::RequiredForConfidential => "required for a confidential client",
            CombinationReason::RequiredByAuthMethod => {
                "required by the registered authentication method"
            }
            CombinationReason::NotUsedByAuthMethod => {
                "not used by the registered authentication method"
            }
        };
        write!(f, "{}: {why}", self.item)
    }
}

impl std::error::Error for CombinationRejected {}

/// 組み合わせを検査する。評価順は public の項目、confidential の認証方式、方式に要る資格情報、方式が使わない資格情報。
pub(crate) fn check_credentials(reg: &ClientRegistration) -> Result<(), CombinationRejected> {
    let reject = |item, reason| Err(CombinationRejected { item, reason });
    let has_keys = !reg.verification_keys().is_empty();
    let has_secret = reg.client_secret_hash().is_some();
    match reg.client_type() {
        ClientType::Public => {
            if reg.token_endpoint_auth_method().is_some() {
                return reject(AUTH_METHOD, CombinationReason::NotAllowedForPublic);
            }
            if has_keys {
                return reject(KEYS, CombinationReason::NotAllowedForPublic);
            }
            if has_secret {
                return reject(SECRET, CombinationReason::NotAllowedForPublic);
            }
            Ok(())
        }
        ClientType::Confidential => match reg.token_endpoint_auth_method() {
            None => reject(AUTH_METHOD, CombinationReason::RequiredForConfidential),
            Some(TokenEndpointAuthMethod::PrivateKeyJwt) => {
                if !has_keys {
                    reject(KEYS, CombinationReason::RequiredByAuthMethod)
                } else if has_secret {
                    reject(SECRET, CombinationReason::NotUsedByAuthMethod)
                } else {
                    Ok(())
                }
            }
            Some(TokenEndpointAuthMethod::ClientSecretBasic) => {
                if !has_secret {
                    reject(SECRET, CombinationReason::RequiredByAuthMethod)
                } else if has_keys {
                    reject(KEYS, CombinationReason::NotUsedByAuthMethod)
                } else {
                    Ok(())
                }
            }
        },
    }
}

#[cfg(test)]
mod tests;
