//! OIDC の `nonce` の発行と比較用の保管（仮称。TASK-730 5/8。`PLG-7`・`PLG-5`・`AUDB-73`）。
//!
//! 役割: 開始のとき `Rng` から 128 ビット以上で `nonce` を作り（`Q-2026-10-30-12` の推奨の暫定）、
//! `FlowState` には比較用の形 [`NonceDigest`] だけを持たせる。平文は認可の要求に載せる直前だけ使う。
//!
//! 境界: ハッシュ化と定数時間の比較は組込み先が [`NonceDigestPort`] の中で行う（`DPOL-47`。保存の形は `SECR-34`）。
//! 本体は秘密値を `==` で比べない。ID トークンとの照合（一致・不一致・欠落・別の流れ。6/8）は
//! [`verify_id_token_nonce`] が口の結果だけで決め、通ったときだけ印を返す（fail-closed）。
//! OAuth 2.0（ID トークンなし）には当てない（`PLG-42`）。
//!
//! 限界: 口が不可逆で定数時間であることは型では縛れず、組込み先の実装と契約テストに頼る。
//! 名前・形・長さは仮称で〔提案〕、人の確認待ち。この module があることは `PLG-7` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until publication (#8216, #8217); only tests call these"
    )
)]

use core::fmt;

use fandhe_auth_secret::SecretString;

use super::binding::BrowserBindingVerified;
use super::complete_error::CompleteRejectReason;
use super::{CompleteError, RestoredFlow, random_hex};
use crate::plugin_registry::ExternalAuthMethod;
use crate::ports::{Rng, RngError};

/// `nonce` の乱数の量（バイト）。`PLG-5` の `state` と同じ下限 128 ビットに揃えた仮の値。
pub(crate) const NONCE_ENTROPY_BYTES: usize = 16;
const _: () = assert!(NONCE_ENTROPY_BYTES * 8 >= 128);

/// 方式が `nonce` を扱うか。OIDC だけ（`PLG-7`・`PLG-42`）。方式が増えるとコンパイルで落ちる。
pub(crate) const fn nonce_for_method(method: ExternalAuthMethod) -> bool {
    match method {
        ExternalAuthMethod::Oidc => true,
        ExternalAuthMethod::OAuth | ExternalAuthMethod::Saml => false,
    }
}

/// 発行した `nonce`（平文）。[`IssuedNonce::expose`] で取り出すのは、認可の要求へ載せる直前と、
/// crate 内の認可要求の URL の照合だけ（`SECR-16`）。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Default` は実装しない。
#[derive(Clone)]
pub(crate) struct IssuedNonce {
    value: SecretString,
}

impl IssuedNonce {
    /// 値を取り出す口。
    pub(crate) fn expose(&self) -> &str {
        self.value.expose()
    }

    /// 秘密値のまま口へ渡す。
    pub(crate) fn as_secret(&self) -> &SecretString {
        &self.value
    }
}

impl fmt::Debug for IssuedNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedNonce(<redacted>)")
    }
}

/// `Rng` から `nonce` を発行する（`HOST-2`）。失敗したら何も作らず `Err`。
pub(crate) fn issue_nonce(rng: &dyn Rng) -> Result<IssuedNonce, RngError> {
    Ok(IssuedNonce {
        value: random_hex(rng, NONCE_ENTROPY_BYTES)?,
    })
}

/// 比較用の保存形。組込み先の口だけが作る。空は作れない。平文に戻す口は無い。`Debug` は固定の文字列。
#[derive(Clone)]
pub(crate) struct NonceDigest {
    value: SecretString,
}

impl NonceDigest {
    /// 口の実装が作る。空なら `None`。
    pub(crate) fn new(value: SecretString) -> Option<Self> {
        (!value.expose().is_empty()).then_some(Self { value })
    }

    /// 口の実装が照らすために読む。
    pub(crate) fn expose(&self) -> &str {
        self.value.expose()
    }
}

impl fmt::Debug for NonceDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NonceDigest(<redacted>)")
    }
}

/// 口の照合の結果。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NonceMatch {
    /// 一致した。
    Matched,
    /// 一致しなかった。
    Mismatched,
}

impl fmt::Debug for NonceMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NonceMatch")
    }
}

/// 口の失敗。理由も値も運ばない（`SECR-23`・`HOST-13`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoncePortFailed;

impl fmt::Debug for NoncePortFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoncePortFailed")
    }
}

/// 組込み先が実装する口。既定の実装は置かない（`HOST-23`）。
/// - 前提: `protect` は鍵なしの SHA-256 による不可逆な保存形だけを返し（128 ビット以上の値は鍵なし SHA-256 のみ。`AUDB-73`・`SECR-34`）、`matches` は定数時間で比べる（`DPOL-47`）。
/// - 戻り値: 値・ハッシュをログに出さない（`SECR-23`・`HOST-13`）。失敗は `Err` で返し、一致扱いにしない。
pub(crate) trait NonceDigestPort: Send + Sync {
    /// 発行した値から保存形を作る。
    fn protect(&self, nonce: &SecretString) -> Result<NonceDigest, NoncePortFailed>;
    /// 保存形と提示された値を照らす。
    fn matches(
        &self,
        stored: &NonceDigest,
        presented: &SecretString,
    ) -> Result<NonceMatch, NoncePortFailed>;
}

/// Plugin に渡す `nonce` の照合だけの口（`D-2026-12-27-1` の (3)(g)(b)・`PLG-7`）。生の値も保存の形も読めない。
pub(crate) struct NonceCheck<'a> {
    port: &'a dyn NonceDigestPort,
    stored: &'a NonceDigest,
}

impl<'a> NonceCheck<'a> {
    /// 流れが持つ比較用の形と、照らす口から作る。
    pub(super) fn new(port: &'a dyn NonceDigestPort, stored: &'a NonceDigest) -> Self {
        Self { port, stored }
    }

    /// ID トークンの `nonce` を照らす。本体はこの結果と別に、自分でも照合する。
    pub(crate) fn matches(&self, presented: &SecretString) -> Result<NonceMatch, NoncePortFailed> {
        self.port.matches(self.stored, presented)
    }
}

/// `nonce` の照合が通った印。同じ `FlowState` を指し、複製できない。作る道は [`verify_id_token_nonce`] の成功だけ。
pub(crate) struct IdTokenNonceVerified<'a> {
    flow_state: &'a RestoredFlow,
}

impl<'a> IdTokenNonceVerified<'a> {
    /// 照合した流れ。
    pub(crate) fn flow_state(&self) -> &'a RestoredFlow {
        self.flow_state
    }
}

impl fmt::Debug for IdTokenNonceVerified<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdTokenNonceVerified")
    }
}

/// ID トークンの `nonce` を、開始で保存した形と照らす（`PLG-7`）。結び付けの照合を通った流れにだけ掛けられる。
/// - 前提: 比較は `port.matches` に委ね（定数時間。`DPOL-47`）、本体は値を自分で比べない。
/// - 保存形なし（OAuth 等）は `MethodConfused`。`None` 同士を一致にしない。
/// - 欠落・空・不一致（別の流れの値を含む）は `PluginRejected`、口の失敗は `DependencyUnavailable`。通るのは `Matched` だけ。
pub(crate) fn verify_id_token_nonce<'a>(
    verified: &BrowserBindingVerified<'a>,
    presented: Option<&SecretString>,
    port: &dyn NonceDigestPort,
) -> Result<IdTokenNonceVerified<'a>, CompleteError> {
    let reject = CompleteError::new;
    let state = verified.flow_state();
    let Some(stored) = state.nonce_digest() else {
        return Err(reject(CompleteRejectReason::MethodConfused));
    };
    let Some(presented) = presented.filter(|n| !n.expose().is_empty()) else {
        return Err(reject(CompleteRejectReason::PluginRejected));
    };
    match port.matches(stored, presented) {
        Ok(NonceMatch::Matched) => Ok(IdTokenNonceVerified { flow_state: state }),
        Ok(NonceMatch::Mismatched) => Err(reject(CompleteRejectReason::PluginRejected)),
        Err(NoncePortFailed) => Err(reject(CompleteRejectReason::DependencyUnavailable)),
    }
}
