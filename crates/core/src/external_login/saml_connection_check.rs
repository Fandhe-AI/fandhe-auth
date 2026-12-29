//! SAML の接続の登録の検査（仮称 `validate_saml_connection`。`PLG-42`）。
//!
//! 役割: 検査表（`method_check`）の SAML の登録の段の固有の行を順に確かめ、欠け・許されない値を拒否する。
//! `Recipient`・`Destination` は ACS の URL から導く実行時の検査で、欄を置かない（`PLG-42`）。
//! 契約: 署名方式の候補は未決で 1 つも許さないため、今はどの設定も拒否される（`D-2026-12-19-12`）。
//! 合格しても登録してよいことは表さない。SAML の登録の拒否は `PluginRegistry` と `connection_validate` が持つ。
//! 鍵・証明書・XML は解析しない。検査を省く引数・設定・feature を置かない（`PLG-43`・`DPOL-30`）。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち。この module があることは `PLG-42` を満たしたことを意味しない（`ACPT-7`）。

use core::fmt;
use std::collections::BTreeMap;

use super::connection_check::{
    ConnectionConfigError, ConnectionConfigErrorKind, check_registration, present,
};
use super::method_check::CheckId;
#[cfg(test)]
use super::method_check::CheckItem;
use crate::plugin_registry::ExternalAuthMethod;

/// 署名方式の候補。未決なので空（`D-2026-12-19-6`）。値は利用者の決定を記録してから足す。
const SAML_SIGNING_ALGS: [&str; 0] = [];

/// SAML の接続の設定（仮称）。未検査の値の入れ物で、欄は非公開。
///
/// SAML の接続は登録できず、登録簿はどの内容でも拒否する（`D-2026-12-19-12`）。この型は保存の形を組み立てるためだけにある。
/// **今は登録できない。1 件でも保存すると `load`・`load_next` が全件を拒否する（起動時なら外部ログインが全部止まる）。
/// 本番の保存先に入れない。**
/// 秘密値（SP の秘密鍵など）の欄は持たない（`HOST-3`・`HOST-4`）。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
#[derive(Clone, PartialEq, Eq)]
pub struct SamlConnectionConfig {
    pub(crate) idp_entity_id: Option<String>,
    /// 中身を解釈しない不透明な値。
    pub(crate) idp_verification_key: Option<String>,
    pub(crate) signing_alg: Option<String>,
    pub(crate) sp_audience: Option<String>,
    pub(crate) acs_url: Option<String>,
    /// 認証コンテキストのクラス（`AuthnContextClassRef`）と認証の強さの対応表。登録の検査の対象ではない。
    pub(crate) authn_context_map: BTreeMap<String, String>,
}

impl SamlConnectionConfig {
    /// 全ての欄が未設定の設定。
    #[must_use]
    #[expect(
        clippy::new_without_default,
        reason = "an unset config has no meaningful default (HOST-17)"
    )]
    pub fn new() -> Self {
        Self {
            idp_entity_id: None,
            idp_verification_key: None,
            signing_alg: None,
            sp_audience: None,
            acs_url: None,
            authn_context_map: BTreeMap::new(),
        }
    }

    /// IdP のエンティティ ID を設定する。
    #[must_use]
    pub fn with_idp_entity_id(mut self, value: impl Into<String>) -> Self {
        self.idp_entity_id = Some(value.into());
        self
    }

    /// IdP の検証鍵（公開の情報）を設定する。
    #[must_use]
    pub fn with_idp_verification_key(mut self, value: impl Into<String>) -> Self {
        self.idp_verification_key = Some(value.into());
        self
    }

    /// 署名方式の名前を設定する。
    #[must_use]
    pub fn with_signing_alg(mut self, value: impl Into<String>) -> Self {
        self.signing_alg = Some(value.into());
        self
    }

    /// SP の Audience を設定する。
    #[must_use]
    pub fn with_sp_audience(mut self, value: impl Into<String>) -> Self {
        self.sp_audience = Some(value.into());
        self
    }

    /// ACS の URL を設定する。
    #[must_use]
    pub fn with_acs_url(mut self, value: impl Into<String>) -> Self {
        self.acs_url = Some(value.into());
        self
    }

    /// 認証コンテキストの対応表を設定する。
    #[must_use]
    pub fn with_authn_context_map(mut self, value: BTreeMap<String, String>) -> Self {
        self.authn_context_map = value;
        self
    }

    // 読む口は保存の実装が列へ入れるためのもので、値は未検査のまま返す（`D-2026-12-29-1` の (3)(s)）。

    /// 設定した IdP のエンティティ ID。未設定は `None`。
    #[must_use]
    pub fn idp_entity_id(&self) -> Option<&str> {
        self.idp_entity_id.as_deref()
    }

    /// 設定した IdP の検証鍵。
    #[must_use]
    pub fn idp_verification_key(&self) -> Option<&str> {
        self.idp_verification_key.as_deref()
    }

    /// 設定した署名方式の名前。
    #[must_use]
    pub fn signing_alg(&self) -> Option<&str> {
        self.signing_alg.as_deref()
    }

    /// 設定した SP の Audience。
    #[must_use]
    pub fn sp_audience(&self) -> Option<&str> {
        self.sp_audience.as_deref()
    }

    /// 設定した ACS の URL。
    #[must_use]
    pub fn acs_url(&self) -> Option<&str> {
        self.acs_url.as_deref()
    }

    /// 設定した認証コンテキストの対応表。
    #[must_use]
    pub fn authn_context_map(&self) -> &BTreeMap<String, String> {
        &self.authn_context_map
    }
}

// 設定の値をログへ出さない（`SECR-23`）。
impl fmt::Debug for SamlConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SamlConnectionConfig")
            .finish_non_exhaustive()
    }
}

/// SAML の接続の設定の固有の項目を確かめる。
///
/// - 戻り値: `Ok` は固有の登録の項目だけの合格で、接続を登録・有効化してよいことを表さない。
/// - エラー: 最初に見つけた 1 件。
pub(crate) fn validate_saml_connection(
    config: &SamlConnectionConfig,
) -> Result<(), ConnectionConfigError> {
    check_registration(ExternalAuthMethod::Saml, |item| validate_item(item, config))
}

/// 試験だけが任意の行を渡す口。本番ビルドには無い（`PLG-43`）。
#[cfg(test)]
pub(super) fn validate_rows_for_test(
    rows: &[CheckItem],
    config: &SamlConnectionConfig,
) -> Result<(), ConnectionConfigError> {
    super::connection_check::check_rows_for_test(rows, |item| validate_item(item, config))
}

/// 1 項目の検査。ほかの項目が先に通ったことを前提にしない。
fn validate_item(
    item: CheckId,
    config: &SamlConnectionConfig,
) -> Result<(), ConnectionConfigErrorKind> {
    use ConnectionConfigErrorKind::{NotAllowed, NotImplemented};
    match item {
        CheckId::IdpEntityId => present(&config.idp_entity_id).map(drop),
        CheckId::IdpVerificationKey => present(&config.idp_verification_key).map(drop),
        CheckId::AllowedSigningAlgorithms => {
            let alg = present(&config.signing_alg)?;
            if SAML_SIGNING_ALGS.contains(&alg) {
                Ok(())
            } else {
                Err(NotAllowed)
            }
        }
        CheckId::SpAudience => present(&config.sp_audience).map(drop),
        CheckId::AcsUrl => present(&config.acs_url).map(drop),
        _ => Err(NotImplemented),
    }
}
