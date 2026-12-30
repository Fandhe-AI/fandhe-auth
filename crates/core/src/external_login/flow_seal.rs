//! 進行中の状態の暗号化と、保存から戻すときの照合（`D-2026-12-29-1` の (3)(m)(p)・`D-2026-12-30-7` の (3)(b)(c)・`AUDB-73`・`PLG-3`・`PLG-6`）。
//!
//! 保存先が持つのは、保存の鍵と [`StoredFlow`]（期限・暗号文）だけである。中身は長さ付きの並びで、serde は使わない。
//! 復号の後に、保存の鍵・期限を暗号の外の値と、形式の版を本体が受け付ける版と照らし、違えば拒否する（`D-2026-12-30-9` の (3)(c)）。
//! `nonce` と結び付けの値は比較用の形で中に置き、もう 1 回暗号化するのは `code_verifier` だけ（同 (3)(a)）。交換の直前だけ復号する（`PLG-6`）。
//!
//! 限界: 暗号は組込み先の口 [`FlowCipherPort`] が行い、口の義務は型で縛れない。口の契約テストは crate 内だけにある（公開は #8216）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until publication (TODO(TASK-726): #8216, #8217); only tests call these"
    )
)]

use core::fmt;

use fandhe_auth_secret::SecretString;

use super::binding::BindingDigest;
use super::complete_error::CompleteRejectReason;
use super::flow_store::StateKey;
use super::nonce::NonceDigest;
use super::{CompleteError, ConnectionId, FlowId, FlowPurpose, FlowState, PluginId};

/// 中身の形式の版。並びを変えるときは値を変える。
const FORMAT_VERSION: &str = "1";
/// 状態の全体の関連データの用途。
const STATE_PURPOSE: &str = "fandhe-auth-core/external-login/flow-state/v1";
/// `code_verifier` の関連データの用途。
const VERIFIER_PURPOSE: &str = "fandhe-auth-core/external-login/code-verifier/v1";

/// 暗号の関連データ。本体だけが作る。`Debug` は固定の文字列（`SECR-11`）。
pub(crate) struct SealContext(SecretString);

impl SealContext {
    /// 状態の全体: 用途と保存の鍵。別の行の暗号文は復号できない。
    pub(super) fn flow_state(key: &StateKey) -> Self {
        Self(encode(&[STATE_PURPOSE, key.expose()]))
    }

    /// `code_verifier`: 用途と流れ。保存の鍵は、暗号化の時点ではまだ無い。
    pub(super) fn code_verifier(
        flow: &FlowId,
        connection: &ConnectionId,
        plugin: &PluginId,
    ) -> Self {
        Self(encode(&[
            VERIFIER_PURPOSE,
            flow.as_str(),
            connection.as_str(),
            plugin.as_str(),
        ]))
    }

    /// 口の実装が関連データとして読む。
    pub(crate) fn as_secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for SealContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealContext(<redacted>)")
    }
}

/// 暗号文。組込み先の口だけが作る。空は作れない。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Default` は実装しない（`SECR-11`・`SECR-12`）。
#[derive(Clone)]
pub(crate) struct SealedValue(SecretString);

impl SealedValue {
    /// 口の実装が作る。空なら `None`。
    pub(crate) fn new(value: SecretString) -> Option<Self> {
        (!value.expose().is_empty()).then_some(Self(value))
    }

    /// 保存の実装・口の実装が読む。
    pub(crate) fn as_secret(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for SealedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealedValue(<redacted>)")
    }
}

/// 暗号の口の失敗。理由も値も運ばない（`SECR-23`〜`SECR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlowCipherFailed;

impl fmt::Debug for FlowCipherFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FlowCipherFailed")
    }
}

/// 組込み先が実装する暗号の口。鍵は組込み先が持つ（`AUDB-73`）。既定の実装は置かない（`HOST-23`）。
///
/// 義務（本体は型で縛れない）:
/// 1. 認証付き暗号を使い、鍵なしに平文を読めないようにする。関連データ（[`SealContext`]）か暗号文の変更・切り詰め・追加と、
///    別の鍵で作った暗号文は、必ず復号の失敗にする。
/// 2. 同じ鍵で nonce・IV を二度使わない（複数の機械をまたいでも）。使い回すと、中身が読め、改ざんも見つけられなくなる。
/// 3. 鍵は暗号論的な乱数の供給元から作った 128 ビット以上で、この用途だけに使い、保存先と同じ DB・バックアップに置かない。
/// 4. 入れ替えるときは、復号の鍵を全部の実体へ配ってから新しい鍵で暗号化し、古い鍵は復号だけに使う。古い鍵は、流れの期限の
///    最大（15 分）と時計のずれの分より長く残してから捨てる。漏れた疑いのある鍵はすぐ外す。
///    残さないと、途中のログインは開始からやり直しになる。
/// 5. 同じ関連データと平文を 2 回暗号化しても、違う暗号文になる。
///
/// 1 の一部（改変と関連データの違い）と 5 は crate 内の契約テスト（`flow_cipher_contract_tests`）で確かめる。
/// 別の鍵の暗号文と 2〜4 は、その試験では見ていない。
///
/// 平文・関連データ・鍵を保持せず、ログ・誤りに出さない（`SECR-23`・`HOST-13`）。
pub(crate) trait FlowCipherPort: Send + Sync {
    /// `plaintext` を、`context` を関連データにして暗号化する。
    fn seal(
        &self,
        context: &SealContext,
        plaintext: &SecretString,
    ) -> Result<SealedValue, FlowCipherFailed>;
    /// 暗号文を、同じ `context` で復号する。
    fn open(
        &self,
        context: &SealContext,
        sealed: &SealedValue,
    ) -> Result<SecretString, FlowCipherFailed>;
}

/// 保存の 1 行の中身（鍵を除く）。暗号の外は期限と暗号文だけ。
#[derive(Clone)]
pub(crate) struct StoredFlow {
    sealed: SealedValue,
    expires_at_ms: i64,
}

impl StoredFlow {
    /// 保存の実装が行から組み直す。値は復号の後に中身と照らす。
    pub(crate) fn new(sealed: SealedValue, expires_at_ms: i64) -> Self {
        Self {
            sealed,
            expires_at_ms,
        }
    }

    /// 暗号文。
    pub(crate) fn sealed(&self) -> &SealedValue {
        &self.sealed
    }

    /// 期限（UTC のミリ秒）。保存の実装が消費の判定に使う（`AUDB-16`）。
    pub(crate) fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

impl fmt::Debug for StoredFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredFlow(<redacted>)")
    }
}

/// 状態を丸ごと暗号化する。
pub(super) fn seal_flow_state(
    key: &StateKey,
    state: &FlowState,
    cipher: &dyn FlowCipherPort,
) -> Result<StoredFlow, FlowCipherFailed> {
    // 欄を足すと、ここがコンパイルで落ちる。
    let FlowState {
        pinned,
        flow_id,
        purpose,
        binding,
        code_verifier,
        nonce,
        expires_at_ms,
    } = state;
    let expiry = expires_at_ms.to_string();
    let plain = encode(&[
        FORMAT_VERSION,
        key.expose(),
        &expiry,
        pinned.connection_id().as_str(),
        pinned.plugin_id().as_str(),
        flow_id.as_str(),
        purpose_label(*purpose),
        binding.expose(),
        nonce.as_ref().map_or("", NonceDigest::expose),
        code_verifier.as_secret().expose(),
    ]);
    let sealed = cipher.seal(&SealContext::flow_state(key), &plain)?;
    Ok(StoredFlow::new(sealed, *expires_at_ms))
}

/// 保存から戻した状態。接続は ID と Plugin の識別子だけを持ち、固定した接続（`PinnedConnection`）は作り直さない。
/// 完了は、登録簿の検査済みの接続と両方の ID を照らしてから使う（`PLG-1`）。作るのは [`open_flow_state`] だけ。
#[derive(Debug, Clone)]
pub(crate) struct RestoredFlow {
    connection_id: ConnectionId,
    plugin_id: PluginId,
    flow_id: FlowId,
    purpose: FlowPurpose,
    binding: BindingDigest,
    code_verifier: SealedValue,
    nonce: Option<NonceDigest>,
    expires_at_ms: i64,
}

impl RestoredFlow {
    pub(crate) fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    pub(crate) fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }

    pub(crate) fn flow_id(&self) -> &FlowId {
        &self.flow_id
    }

    pub(crate) fn purpose(&self) -> FlowPurpose {
        self.purpose
    }

    pub(crate) fn binding_digest(&self) -> &BindingDigest {
        &self.binding
    }

    pub(crate) fn sealed_code_verifier(&self) -> &SealedValue {
        &self.code_verifier
    }

    /// `nonce` の比較用の形。OIDC だけが持つ（`PLG-7`・`PLG-42`）。
    pub(crate) fn nonce_digest(&self) -> Option<&NonceDigest> {
        self.nonce.as_ref()
    }

    pub(crate) fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

/// 保存の行を復号して、状態に戻す。
/// - エラー: 復号の失敗は `DependencyUnavailable`、中身の形・版・鍵・期限の食い違いは `StateUnreadable`。
pub(super) fn open_flow_state(
    key: &StateKey,
    stored: &StoredFlow,
    cipher: &dyn FlowCipherPort,
) -> Result<RestoredFlow, CompleteError> {
    let reject = |r| CompleteError::new(r);
    let plain = cipher
        .open(&SealContext::flow_state(key), &stored.sealed)
        .map_err(|_| reject(CompleteRejectReason::DependencyUnavailable))?;
    restore(key, stored.expires_at_ms, &plain)
        .ok_or_else(|| reject(CompleteRejectReason::StateUnreadable))
}

/// 認証付きの復号を通った中身から状態を組み直す。
fn restore(key: &StateKey, expires_at_ms: i64, plain: &SecretString) -> Option<RestoredFlow> {
    let [
        version,
        inner_key,
        expiry,
        connection,
        plugin,
        flow,
        purpose,
        binding,
        nonce,
        verifier,
    ] = expose_fields(plain.expose())?;
    let inner_expiry: i64 = expiry.parse().ok()?;
    if version != FORMAT_VERSION
        || inner_key != key.expose()
        || inner_expiry.to_string() != expiry
        || inner_expiry != expires_at_ms
    {
        return None;
    }
    let nonce = match nonce {
        "" => None,
        value => Some(NonceDigest::new(text(value))?),
    };
    Some(RestoredFlow {
        connection_id: ConnectionId::new(connection).ok()?,
        plugin_id: PluginId::new(plugin).ok()?,
        flow_id: FlowId::new(flow).ok()?,
        purpose: purpose_of(purpose)?,
        binding: BindingDigest::new(text(binding))?,
        code_verifier: SealedValue::new(text(verifier))?,
        nonce,
        expires_at_ms,
    })
}

pub(super) const fn purpose_label(purpose: FlowPurpose) -> &'static str {
    match purpose {
        FlowPurpose::Login => "login",
        FlowPurpose::Link => "link",
        FlowPurpose::StepUp => "step_up",
    }
}

pub(super) fn purpose_of(label: &str) -> Option<FlowPurpose> {
    [FlowPurpose::Login, FlowPurpose::Link, FlowPurpose::StepUp]
        .into_iter()
        .find(|p| purpose_label(*p) == label)
}

pub(super) fn text(value: &str) -> SecretString {
    SecretString::new(value.to_string())
}

/// 欄を `<バイト数>:<値>` で並べる。秘密の欄は、呼ぶ側が 1 つずつ `expose` して渡す。
pub(super) fn encode(fields: &[&str]) -> SecretString {
    // 先に全体の容量を取り、再確保で平文の写しを残さない。長さの桁（20 まで）と `:` の分を足す。
    let mut out = String::with_capacity(fields.iter().map(|f| f.len() + 21).sum());
    for field in fields {
        out.push_str(&field.len().to_string());
        out.push(':');
        out.push_str(field);
    }
    SecretString::new(out)
}

/// [`encode`] の逆で、平文を返す（名前で走査に数えさせる）。
/// 欄の数が違う・長さが合わない・長さの綴りが正準でない・余りがあるものは `None`。
pub(super) fn expose_fields<const N: usize>(mut rest: &str) -> Option<[&str; N]> {
    let mut fields = [""; N];
    for slot in &mut fields {
        let (length, tail) = rest.split_once(':')?;
        let size: usize = length.parse().ok()?;
        if size.to_string() != length {
            return None;
        }
        let (field, tail) = tail.split_at_checked(size)?;
        *slot = field;
        rest = tail;
    }
    rest.is_empty().then_some(fields)
}
