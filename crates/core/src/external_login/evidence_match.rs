//! OIDC・OAuth 2.0 の根拠の照合と、照合済みの印（仮称 `EvidenceMatched`。`PLG-43`）。
//!
//! 役割: Plugin の観測値（`VerifiedEvidence`）を、検査表の本体の実行時の行に沿って接続の値と照らす。
//! 契約:
//! - 結び付けの印と、接続が有効だと確かめた印（[`ConnectionActiveVerified`]）の両方を、同じ流れのものに限って受ける（`PLG-40`）。
//! - コード交換の印（[`CodeExchangeAccepted`]）も、OIDC・OAuth 2.0 とも同じ流れのものを求める。OAuth 2.0 は流れごとに
//!   変わる値が根拠に無く、OIDC は `nonce` の照合に加えて求める。
//! - 空白だけの subject は欠落として拒む。
//! - 外部 Identity の鍵の issuer も照らす。OAuth 2.0 は `assertion.issuer()` を接続の `identity_namespace` と完全一致で照らす。
//! - 期待値は、流れが固定した接続 ID で [`ConnectionRegistry`] から引いた接続（`PLG-42`）だけから取る。
//!   接続・期待値・行の一覧・検査を省く旗を引数に置かない（`DPOL-30`）。
//! - [`EvidenceMatched`] を作るのは照合の成功だけで、複製できない。
//! - 比較はバイト単位の完全一致（`PLG-9`）。欠けた値同士を一致にしない。照合の無い行は拒否する。
//! - 限界: 開始と別の登録簿を渡すことは、ここでも完了の入口でも防げない（呼び出し元の責務。#8217）。
//!   同じプロセスの Plugin が偽の観測値を作ることも防げない（`PLG-22`）。
//!   交換の印と結果は、呼び出しの印（`CallMark`）で同じ 1 回の呼び出しのものに限る。Plugin が 1 回の呼び出しの中で
//!   外部から受けた別の流れの値を載せる場合は見分けられない。
//!
//! I/O・時刻・乱数・ログは持たない（`DPOL-1`）。SAML の照合は無く、その根拠は通らない（`D-2026-12-19-12`）。
//! 状態: 名前は仮称で〔提案〕、人の確認待ち。この module があることは `PLG-43` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "called by `start` and `complete`, which have no production caller until #8217"
    )
)]

use core::fmt;

use super::binding::BrowserBindingVerified;
use super::complete_error::{CompleteError, CompleteRejectReason as Reason};
use super::connection_registry::ConnectionRegistry;
use super::connection_status::ConnectionActiveVerified;
use super::connection_validate::{MethodConfig, ValidConnection};
use super::method_check::{CheckId, CheckItem, CheckStage, method_check_table};
use super::nonce::{NonceDigestPort, verify_id_token_nonce};
use super::oauth_connection_check::OAuthConnectionConfig;
use super::oidc_connection_check::OidcConnectionConfig;
use super::pkce_exchange::CodeExchangeAccepted;
use super::{ConnectionId, PluginId, RestoredFlow};
use crate::external_assertion::verified_evidence::{OAuthEvidence, OidcEvidence, VerifiedEvidence};
use crate::external_assertion::{EvidenceKind, ExternalAssertion};
use crate::plugin_registry::{ExternalAuthMethod, PluginDescriptor, PluginRegistry};

/// 本体の照合が通った印。照合した流れと結果を指す。
pub(crate) struct EvidenceMatched<'a, 'e> {
    flow_state: &'a RestoredFlow,
    assertion: &'e ExternalAssertion,
}

impl<'a, 'e> EvidenceMatched<'a, 'e> {
    /// 照合した流れ。
    pub(crate) fn flow_state(&self) -> &'a RestoredFlow {
        self.flow_state
    }

    /// 照合した結果。
    pub(crate) fn assertion(&self) -> &'e ExternalAssertion {
        self.assertion
    }
}

impl fmt::Debug for EvidenceMatched<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EvidenceMatched")
    }
}

/// 流れの接続の根拠を照らす（`PLG-1`・`PLG-42`・`PLG-43`・`D-2026-12-17-5` の (3)(a)(b)）。
///
/// - 前提: `connections` は開始と同じ登録簿。接続は流れが固定した ID だけで引く。
///   `active` は `bound` と同じ流れの印（`nonce` の照合に `bound` が要るので、両方を受ける）。違えば `FlowMismatch`。
///   `exchanged` は OIDC・OAuth 2.0 とも必須で、同じ流れで、`assertion` を返したのと同じ呼び出しのものに限る。
/// - 戻り値: 接続・記述子の方式・根拠の種別と、方式の検査表の行が全て合い、外部 Identity の鍵の issuer も
///   照らせたときだけ印。
/// - エラー: 最初の失敗の分類だけ。どの項目が違ったかと値は運ばない。
pub(crate) fn verify_evidence<'a, 'e>(
    bound: &BrowserBindingVerified<'a>,
    active: &ConnectionActiveVerified<'a>,
    exchanged: &CodeExchangeAccepted<'a>,
    nonce_port: &dyn NonceDigestPort,
    connections: &ConnectionRegistry,
    plugins: &PluginRegistry,
    assertion: &'e ExternalAssertion,
) -> Result<EvidenceMatched<'a, 'e>, CompleteError> {
    let reject = |reason| Err(CompleteError::new(reason));
    let state = bound.flow_state();
    // 別の流れの接続の状態の確認を流用させない。
    if !core::ptr::eq(active.flow_state(), state) {
        return reject(Reason::FlowMismatch);
    }
    // 別の流れの交換の結果も、別の呼び出しの結果と組にした印も流用させない。
    if !core::ptr::eq(exchanged.flow_state(), state)
        || !exchanged.call_mark().same(assertion.call_mark())
    {
        return reject(Reason::FlowMismatch);
    }
    let connection = registered_connection(
        state.connection_id(),
        state.plugin_id(),
        connections,
        plugins,
    )?;
    let method = connection.method_config().method();
    if assertion.connection_id() != connection.connection_id() {
        return reject(Reason::ConnectionMismatch);
    }
    let pair = pair(bound, connection.method_config(), assertion)?;
    // 鍵の一部になる subject。型は空文字だけを拒むので、空白だけはここで拒む。
    if assertion.subject().as_str().trim().is_empty() {
        return reject(Reason::EvidenceMissing);
    }
    let table = method_check_table(method);
    let rows = table.common.iter().chain(table.specific);
    check_rows(rows, &pair, bound, nonce_port, assertion)?;
    check_identity_issuer(&pair, assertion).map_err(CompleteError::new)?;
    Ok(EvidenceMatched {
        flow_state: state,
        assertion,
    })
}

/// 流れが固定した接続を登録簿から引き、Plugin の識別子と記述子の方式が合うものだけを返す（`PLG-42`・`PLG-43`）。
/// 完了の入口は秘密の取得の前にも呼ぶ。
pub(super) fn registered_connection<'c>(
    connection_id: &ConnectionId,
    plugin_id: &PluginId,
    connections: &'c ConnectionRegistry,
    plugins: &PluginRegistry,
) -> Result<&'c ValidConnection, CompleteError> {
    let reject = |reason| Err(CompleteError::new(reason));
    let Some(connection) = connections.connection(connection_id) else {
        return reject(Reason::ConnectionUnknown);
    };
    if connection.plugin_id() != plugin_id {
        return reject(Reason::ConnectionMismatch);
    }
    // 記述子が無ければ一致を確かめられないので、拒否する（`PLG-43`）。
    let described = plugins.descriptor(connection.plugin_id());
    if described.is_none_or(|d| d.method() != connection.method_config().method()) {
        return reject(Reason::DescriptorMethodMismatch);
    }
    Ok(connection)
}

/// 渡された口が申告する記述子が、流れの固定した `plugin_id` の登録した記述子と全部の欄で一致するかを見る（`PLG-1`）。
/// 開始と完了の入口が、口のほかの呼び出しより前に呼ぶ。申告は Plugin の自己申告で、口の実体は確かめられない。
/// 登録した記述子の方式と接続の方式の一致は [`registered_connection`] が先に確かめる。
pub(super) fn declared_port(
    declared: &PluginDescriptor,
    plugin_id: &PluginId,
    plugins: &PluginRegistry,
) -> Result<(), CompleteError> {
    let reject = |reason| Err(CompleteError::new(reason));
    let Some(registered) = plugins.descriptor(plugin_id) else {
        return reject(Reason::DescriptorMethodMismatch);
    };
    if declared == registered {
        return Ok(());
    }
    // 分類は内部の記録用。同じ `plugin_id` で方式が違うものだけを方式の不一致にする。
    if declared.plugin_id() == registered.plugin_id() && declared.method() != registered.method() {
        return reject(Reason::DescriptorMethodMismatch);
    }
    reject(Reason::ConnectionMismatch)
}

/// 同じ方式の接続の設定と根拠の対。SAML の対は作らない。
enum Pair<'c, 'e> {
    Oidc {
        config: &'c OidcConnectionConfig,
        evidence: &'e OidcEvidence,
    },
    OAuth {
        config: &'c OAuthConnectionConfig,
        evidence: &'e OAuthEvidence,
    },
}

/// 接続の方式と根拠の種別を突き合わせる。種別の違いは `MethodConfused`、中身が無ければ `EvidenceMissing`。
fn pair<'c, 'e>(
    bound: &BrowserBindingVerified<'_>,
    method: &'c MethodConfig,
    assertion: &'e ExternalAssertion,
) -> Result<Pair<'c, 'e>, CompleteError> {
    let reject = |reason| Err(CompleteError::new(reason));
    let kind = assertion.evidence().kind();
    let verified = assertion.evidence().verified();
    match method {
        MethodConfig::Oidc { config, .. } if kind == EvidenceKind::Oidc => match verified {
            Some(VerifiedEvidence::Oidc(evidence)) => Ok(Pair::Oidc { config, evidence }),
            Some(_) => reject(Reason::MethodConfused),
            None => reject(Reason::EvidenceMissing),
        },
        MethodConfig::OAuth { config, .. } if kind == EvidenceKind::OAuth => {
            // `nonce` を持つ流れは OIDC で始めたもの。OAuth に回して照合を飛ばさせない。
            if bound.flow_state().nonce_digest().is_some() {
                return reject(Reason::MethodConfused);
            }
            match verified {
                Some(VerifiedEvidence::OAuth(evidence)) => Ok(Pair::OAuth { config, evidence }),
                Some(_) => reject(Reason::MethodConfused),
                None => reject(Reason::EvidenceMissing),
            }
        }
        MethodConfig::Oidc { .. } | MethodConfig::OAuth { .. } | MethodConfig::Saml(_) => {
            reject(Reason::MethodConfused)
        }
    }
}

/// OIDC の照合の項目。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OidcItem {
    Nonce,
    Iss,
    Aud,
    Alg,
    Azp,
}

/// OAuth 2.0 の照合の項目。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OAuthItem {
    AccessTokenAudience,
    UserinfoSubject,
}

/// 本体の実行時の行の受け持ち。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RowOwner {
    /// 根拠の型の照合。[`pair`] が済ませる。
    Pairing,
    Oidc(OidcItem),
    OAuth(OAuthItem),
    /// 別の段が受け持つ。ここを通っても、その段が済んだことにはならない。
    OtherStage,
    /// 照合が無い。拒否する。
    Unhandled,
}

/// 行の受け持ちを返す。名指ししていない行は `Unhandled`。
pub(super) const fn row_owner(id: CheckId) -> RowOwner {
    use CheckId as I;
    match id {
        I::EvidenceMatch => RowOwner::Pairing,
        I::Nonce => RowOwner::Oidc(OidcItem::Nonce),
        I::Iss => RowOwner::Oidc(OidcItem::Iss),
        I::Aud => RowOwner::Oidc(OidcItem::Aud),
        I::Alg => RowOwner::Oidc(OidcItem::Alg),
        I::Azp => RowOwner::Oidc(OidcItem::Azp),
        I::AccessTokenAudience => RowOwner::OAuth(OAuthItem::AccessTokenAudience),
        I::UserinfoSubject => RowOwner::OAuth(OAuthItem::UserinfoSubject),
        // 受け持ちは順に、開始の入口、`completion_target`、`flow_store`（`state`・一度だけ・期限）。
        I::StartSelectionBinding
        | I::FlowResultBinding
        | I::State
        | I::SingleUse
        | I::FlowExpiry
        // 型（`ExternalSubject`・各型の `Debug`）、`connection_status`、`complete_error`。
        | I::StableSubject
        | I::SecretRedaction
        | I::DisabledConnectionRejection
        | I::UniformOutwardRejection
        // `pkce_exchange`（復号は完了の入口が流す。交換は Plugin が行い、完了の入口が成功の応答を確かめる）、
        // `oidc_strength`（#8018）、`reauth_check`（#7171）。`verify_evidence` は同じ流れの交換の印を求める。
        | I::PkceS256
        | I::UnsignedStrengthRejection
        | I::StepUpSatisfaction => RowOwner::OtherStage,
        _ => RowOwner::Unhandled,
    }
}

/// `method` の表の本体の実行時の段に `id` の行があるか。
const fn has_runtime_row(method: ExternalAuthMethod, id: CheckId) -> bool {
    let table = method_check_table(method);
    listed(table.common, id) || listed(table.specific, id)
}

const fn listed(rows: &[CheckItem], id: CheckId) -> bool {
    let mut i = 0;
    while i < rows.len() {
        if matches!(rows[i].stage, CheckStage::CoreRuntime) && rows[i].id as u8 == id as u8 {
            return true;
        }
        i += 1;
    }
    false
}

// 表から行が消えて照合が黙って減らないようにする下限（`PLG-41`・`PLG-43`）。
const _: () = {
    use CheckId as I;
    use ExternalAuthMethod::{OAuth, Oidc};
    assert!(has_runtime_row(Oidc, I::EvidenceMatch));
    assert!(has_runtime_row(Oidc, I::Nonce));
    assert!(has_runtime_row(Oidc, I::Iss));
    assert!(has_runtime_row(Oidc, I::Aud));
    assert!(has_runtime_row(Oidc, I::Alg));
    assert!(has_runtime_row(Oidc, I::Azp));
    assert!(has_runtime_row(OAuth, I::EvidenceMatch));
    assert!(has_runtime_row(OAuth, I::AccessTokenAudience));
    assert!(has_runtime_row(OAuth, I::UserinfoSubject));
    assert!(has_runtime_row(OAuth, I::PkceS256));
};

/// `rows` の本体の実行時の行を順に照らし、最初の失敗を返す。
fn check_rows<'r>(
    rows: impl Iterator<Item = &'r CheckItem>,
    pair: &Pair<'_, '_>,
    bound: &BrowserBindingVerified<'_>,
    nonce_port: &dyn NonceDigestPort,
    assertion: &ExternalAssertion,
) -> Result<(), CompleteError> {
    for row in rows.filter(|r| r.stage == CheckStage::CoreRuntime) {
        match (row_owner(row.id), pair) {
            (RowOwner::Pairing | RowOwner::OtherStage, _) => {}
            (RowOwner::Oidc(OidcItem::Nonce), Pair::Oidc { evidence, .. }) => {
                verify_id_token_nonce(bound, evidence.nonce(), nonce_port)?;
            }
            (RowOwner::Oidc(item), Pair::Oidc { config, evidence }) => {
                check_oidc(item, config, evidence, assertion).map_err(CompleteError::new)?;
            }
            (RowOwner::OAuth(item), Pair::OAuth { config, evidence }) => {
                check_oauth(item, config, evidence, assertion).map_err(CompleteError::new)?;
            }
            // 方式と合わない行も、照合の無い行も素通りさせない。
            (RowOwner::Oidc(_) | RowOwner::OAuth(_) | RowOwner::Unhandled, _) => {
                return Err(CompleteError::new(Reason::EvidenceMissing));
            }
        }
    }
    Ok(())
}

/// 観測値と期待値の完全一致。期待値が無い場合も拒否する（`None` 同士を一致にしない）。
fn same(observed: Option<&str>, expected: Option<&str>) -> Result<(), Reason> {
    let Some(expected) = expected else {
        return Err(Reason::EvidenceMismatch);
    };
    match observed {
        None => Err(Reason::EvidenceMissing),
        Some(observed) if observed != expected => Err(Reason::EvidenceMismatch),
        Some(_) => Ok(()),
    }
}

/// OIDC の 1 項目。`Nonce` は口を使うので [`check_rows`] が照らし、ここに来たら拒否する。
fn check_oidc(
    item: OidcItem,
    config: &OidcConnectionConfig,
    evidence: &OidcEvidence,
    assertion: &ExternalAssertion,
) -> Result<(), Reason> {
    let issuer = config.issuer.as_deref();
    let client_id = config.client_id.as_deref();
    match item {
        OidcItem::Nonce => Err(Reason::EvidenceMissing),
        OidcItem::Alg => same(evidence.alg(), config.id_token_signing_alg.as_deref()),
        // 外部 Identity の鍵は `assertion` の issuer を使うので、根拠の `iss` と両方を照らす。
        OidcItem::Iss => {
            same(evidence.iss(), issuer)?;
            same(Some(assertion.issuer().as_str()), issuer)
        }
        OidcItem::Aud => match (client_id, evidence.aud()) {
            (None, _) => Err(Reason::EvidenceMismatch),
            (Some(_), []) => Err(Reason::EvidenceMissing),
            (Some(id), aud) if aud.iter().any(|entry| entry == id) => Ok(()),
            (Some(_), _) => Err(Reason::EvidenceMismatch),
        },
        // `azp` が無いのは `aud` が 1 要素のときだけ通す（重複も数える）。
        OidcItem::Azp => match (client_id, evidence.azp()) {
            (Some(id), Some(azp)) if azp == id => Ok(()),
            (Some(_), None) if evidence.aud().len() == 1 => Ok(()),
            _ => Err(Reason::EvidenceMismatch),
        },
    }
}

/// 外部 Identity の鍵に使う `assertion.issuer()` を照らす。OIDC は表の `Iss` の行が照らす。
///
/// OAuth 2.0 の期待値は接続の `identity_namespace`（`D-2026-12-27-1`）。欠けていれば拒否する。
/// 根拠の側は Plugin が観測して申告した値で、提供元の署名は無い。
fn check_identity_issuer(pair: &Pair<'_, '_>, assertion: &ExternalAssertion) -> Result<(), Reason> {
    match pair {
        Pair::Oidc { .. } => Ok(()),
        Pair::OAuth { config, .. } => same(
            Some(assertion.issuer().as_str()),
            config.identity_namespace.as_deref(),
        ),
    }
}

/// OAuth 2.0 の 1 項目。
///
/// - 発行先を観測できない根拠は拒否する（扱いは `D-2026-12-17-5` の (5)(b) で未決。厳しい側）。
/// - `assertion.issuer()` はここで扱わない（[`check_identity_issuer`]）。
fn check_oauth(
    item: OAuthItem,
    config: &OAuthConnectionConfig,
    evidence: &OAuthEvidence,
    assertion: &ExternalAssertion,
) -> Result<(), Reason> {
    match item {
        OAuthItem::AccessTokenAudience => {
            same(evidence.token_audience(), config.client_id.as_deref())
        }
        OAuthItem::UserinfoSubject => same(
            evidence.userinfo_subject(),
            Some(assertion.subject().as_str()),
        ),
    }
}

/// 試験だけが任意の行を渡す口。印は作らない。本番ビルドには無い（`PLG-43`）。
#[cfg(test)]
pub(super) fn check_rows_for_test(
    rows: &[CheckItem],
    bound: &BrowserBindingVerified<'_>,
    nonce_port: &dyn NonceDigestPort,
    connections: &ConnectionRegistry,
    assertion: &ExternalAssertion,
) -> Result<(), CompleteError> {
    let connection = connections
        .connection(bound.flow_state().connection_id())
        .expect("registered connection");
    let pair = pair(bound, connection.method_config(), assertion)?;
    check_rows(rows.iter(), &pair, bound, nonce_port, assertion)
}
