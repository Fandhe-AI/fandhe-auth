//! SAML の接続の登録の検査（仮称 `validate_saml_connection`。`PLG-42`）。
//!
//! 役割: 検査表（`method_check`）の SAML の登録の段の固有の行を順に確かめ、欠け・許されない値を拒否する。
//! `Recipient`・`Destination` は ACS の URL から導く実行時の検査で、欄を置かない（`PLG-42`）。
//! 契約: 署名方式の候補は未決で 1 つも許さないため、今はどの設定も拒否される（`D-2026-12-19-12`）。
//! 合格しても登録してよいことは表さない。SAML の登録の拒否は `PluginRegistry` と登録の口（#5434）が持つ。
//! 鍵・証明書・XML は解析しない。検査を省く引数・設定・feature を置かない（`PLG-43`・`DPOL-30`）。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち。この module があることは `PLG-42` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no connection registration entry calls this yet (TASK-743, #5434); only tests call these"
    )
)]

use core::fmt;

use super::connection_check::{
    ConnectionConfigError, ConnectionConfigErrorKind, check_registration, present,
};
use super::method_check::CheckId;
#[cfg(test)]
use super::method_check::CheckItem;
use crate::plugin_registry::ExternalAuthMethod;

/// 署名方式の候補。未決なので空（`D-2026-12-19-6`）。値は利用者の決定を記録してから足す。
const SAML_SIGNING_ALGS: [&str; 0] = [];

/// 未検査の SAML の接続の設定。欠けを表せる形で受け、既定値で埋めない（`HOST-17`）。`Default` は実装しない。
pub(crate) struct SamlConnectionConfig {
    pub(crate) idp_entity_id: Option<String>,
    /// 中身を解釈しない不透明な値。
    pub(crate) idp_verification_key: Option<String>,
    pub(crate) signing_alg: Option<String>,
    pub(crate) sp_audience: Option<String>,
    pub(crate) acs_url: Option<String>,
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
