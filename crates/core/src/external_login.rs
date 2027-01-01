//! 外部ログインの型と、開始・完了の流れ（開始の入口は仮称 `start_external_login`。crate 内）。
//!
//! 役割: 外部ログインを始めるとき、選べる接続を組込み先が登録した接続だけに限る。要求の側は接続 ID を名指すだけで、
//! 接続の設定・Plugin の識別子・方式は受けない。引けない ID は拒否し（fail-closed）、成功すると引いた結果から作った
//! [`PinnedConnection`] を返す。引く先は検査を通った接続だけを持つ [`ConnectionRegistry`] で、この値は
//! crate の外では作れない。
//!
//! 根拠: `PLG-1`（開始の時点で、接続と Plugin は登録の側から決まる）・`PLG-32` の考え方（`THRT-25` と同じ。外向きの形は理由によらず
//! 同じにし、内部の分類は残す。`PLG-32` は完了の側の行で、開始の拒否に直接当てた規則ではない）・`PLG-41` の (1)・`A-2026-10-30-3`・
//! `A-2026-10-30-7`・`D-2026-11-21-9` の (4)(g)(n)・`PLG-23`（未登録の Plugin の接続は開始で拒否する）・`LIB-1`・`LIB-22`・`DPOL-1`。
//!
//! 境界: I/O・時刻・乱数・ログを持たない（`DPOL-1`）。接続の登録簿は組込み先が [`ConnectionRegistry`] に全件を渡して
//! 作る（検査を通らない接続は載らない）。呼び出し元は組込み先の開始のハンドラで、本体は判定だけを返す。
//!
//! 開始の入口と固定の段 `pin_begin_flow` は `pub(crate)` で crate の外から呼べない（利用者の決定 2026-12-01。M1）。期限は設定の項目の検査を
//! 通した `FlowExpiry` で受ける。期限の上限（15 分）は決まって検査に入ったが（`D-2026-12-25-4` の (3)(b)。#7894）、下限は置かず（`D-2026-12-25-5` の (3)(d)）、保存の契約も crate 内にある。
//! 公開の形は 2026-12-29 に答えが出た。公開は #8216・#8217 が受ける（TODO(TASK-726): #8216・#8217）。入口が外に出ないので [`BeginRequest`]・[`BeginOutcome`]・
//! [`FlowState`] などは今は外から作れないが、公開し直すときの型の名前・欄の形を変えないため公開のまま残し、下の `compile_fail` で確かめ続ける。
//!
//! 状態: 名前・置き場・module 名はすべて仮称で〔提案〕、人の確認待ち（ACPT-7）。この module があることは `PLG-1` を満たしたことを
//! 意味しない。完了の側（コールバックから接続・Plugin を選び直す経路 0 件・別の接続のコールバックの受理 0 件）は含まない。
//!
//! 進行中の状態 [`FlowState`]（TASK-729 2/10）は、登録簿から固定した接続（[`PinnedConnection`]）・処理 ID・目的（ログイン・連結・step-up の閉じた列挙。
//! `PLG-2`）・ブラウザとの結び付けの値（`SecretString` で持ち取り出せない。`SECR-16`・`AUDB-73`・`PLG-2`）・期限を持つ。欄は非公開で
//! 外から作れず、作る口は crate 内の 1 つだけ（`PLG-1`）。`FlowState` があることは `PLG-1`・`PLG-2` を満たしたことを意味しない
//! （接続・目的の照合は `completion_target`。別の処理の拒否〔`FlowMismatch`〕は未実装）。
//!
//! ブラウザとの結び付け（TASK-729 4/10）は `binding` module に置く。値は `Rng` から発行し、`FlowState` は比較用の形だけを持つ。
//! 提示された値の照合は組込み先の口で行い、一致しなければ（別のブラウザを含む）拒否する（`PLG-2` の (1)）。
//!
//! `state`（TASK-729 3/10）は [`StateToken`] で、`Rng` ポートから 128 ビット以上を作る（`PLG-5`・`HOST-2`）。乱数が使えなければ状態を作らず失敗を返す。
//! `FlowState` には持たせず `BeginOutcome` で返す。保存の鍵は組込み先の口で `state` から作る（`flow_store`）。
//!
//! 開始の順序（固定 → 登録値 → 接続の状態 → 秘密の確かめ → Plugin の URL → URL の照合 → 状態の保存）は `start` module が
//! 持つ（`HOST-5`。crate 内だけ）。
//!
//! 処理 ID は開始で本体が `Rng` から作り、外から受けない。
//! 保存の実装へ渡すのは、状態を丸ごと暗号化した暗号文と期限だけで、`flow_seal` module が暗号化と組み直しを持つ
//! （`D-2026-12-29-1` の (3)(m)(p)。crate 内）。
//!
//! やらないこと（受け先）: 保存と一度だけの消費の契約は `flow_store` module に置く（TASK-729 5/10。メモリ実装は試験専用）。契約の公開と置き場 → `TASK-793`／期限の判定も同 module（`PLG-4`）／
//! `return_to` → `TASK-774`／連結の目的での本人への結び付け → `TASK-752`／`nonce`・`code_verifier` → `TASK-730`（`code_challenge` の付与は 3/8、暗号化した保存と交換での利用は 4/8、`nonce` の比較用の形での保管は 5/8 で crate 内に置いた。ID トークンとの照合は 6/8 で `nonce::verify_id_token_nonce` に置いた。公開は #8216・#8217）／
//! 接続の有効化と無効化の対 → `TASK-743`／完了の時点の無効化された接続の拒否（`PLG-40`）は `connection_status` module（`TASK-746` 4/6）、開始の側の早い拒否は `start` module。
//!
//! 完了の誤りの型（仮称 `CompleteError`。`PLG-32`・`PLG-38`）は `complete_error` module に置く（TASK-741 2/6）。
//! Plugin の誤りの型（仮称 `PluginError`。`PLG-38`）は `plugin_error` module に置く（TASK-741 3/6）。
//! 外部ログインの結果の型（仮称 `AcceptedLogin`。`PLG-18`）は `accepted_login` module に置く（TASK-735 2/6）。
//! 本体の根拠の照合と照合済みの印（仮称 `EvidenceMatched`。`PLG-43`。照合は OIDC と OAuth 2.0。OAuth 2.0 は同じ流れのコード交換の印も求める。完了の入口は印を渡さないので、入口から照合の印が出るのは OIDC だけ）は crate 内の `evidence_match` module に置く。
//! 限界: OAuth 2.0 は ID トークンが無いので、交換を成功させて別の流れの本人を返す Plugin は本体の照合では防げない（`PLG-22`）。
//! 開始の順序（仮称 `start_external_login`。固定から Plugin の URL の照合・保存まで。crate 内）は `start` module に置く。
//! 完了の入口（仮称 `complete_external_login`。消費から根拠の照合まで。crate 内）は `complete` module に置く。
//! 完了の後の本人の引き当て（仮称 `complete_linked_login`。`PLG-19`。crate 内）は `linked_login` module に置く。
//! 最初の passkey の登録の許可の再発行の口（`IDLK-22`。crate 内）は `first_passkey_reissue` module に置く。
//! 方式ごとの検査表（仮称 `MethodCheckTable`。`PLG-41`）は crate 内の `method_check` module に置く（型と項目の一覧だけを持つ）。
//! OIDC・OAuth 2.0・SAML の固有の登録の項目の検査は crate 内の `oidc_connection_check`・`oauth_connection_check`・
//! `saml_connection_check` module に置く。共通の項目と固有をまとめて流す入口は `connection_validate`、通った接続だけを受ける
//! 登録の口は `connection_registry` module に置く（`PLG-42`）。公開するのは接続の設定の型・検査済みの型・登録簿・誤りで、
//! 検査の関数は crate 内。
//! client secret の送り方の型 [`ClientSecretMethod`] は本体に定義を置く（`PLG-42`）。
//!
//! 検査を通さずに「登録済み」を表す口は公開していない（`D-2026-12-29-1` の (3)(r)）。以前の公開の型
//! `RegisteredConnection` と trait `ConnectionLookup` は無い。
//! ```
//! // 陽性対照: 登録済みの接続は登録簿から読む
//! use fandhe_auth_core::external_login::{ConnectionId, ConnectionRegistry, ValidConnection};
//! fn _read<'a>(r: &'a ConnectionRegistry, id: &ConnectionId) -> Option<&'a ValidConnection> {
//!     r.connection(id)
//! }
//! ```
//! ```compile_fail
//! // PLG-42: 検査なしで作れる接続の型は公開に無い
//! use fandhe_auth_core::external_login::{ConnectionId, ConnectionRegistry, RegisteredConnection};
//! ```
//! ```compile_fail
//! // PLG-42: 組込み先が実装できる引きの口は公開に無い
//! use fandhe_auth_core::external_login::{ConnectionId, ConnectionLookup, ConnectionRegistry};
//! ```
//!
//! 外から [`PinnedConnection`] を作れないことは次で確かめる（`compile_fail` は別の誤りでも合格になるため、同じ形で公開の型を
//! 名指しする合格の例を先に置く。stable の rustdoc は誤りコードを照合しない）。
//! ```
//! // 陽性対照: 公開の型は名指しできる
//! use fandhe_auth_core::external_login::{ConnectionId, PluginId, PinnedConnection};
//! let _ = ConnectionId::new("c").unwrap();
//! let _ = PluginId::new("p").unwrap();
//! fn _takes(_: Option<PinnedConnection>) {}
//! ```
//! ```compile_fail
//! // PLG-1: 構造体リテラルで作れない（欄が非公開）
//! use fandhe_auth_core::external_login::{ConnectionId, PluginId, PinnedConnection};
//! let _ = PinnedConnection {
//!     connection_id: ConnectionId::new("c").unwrap(),
//!     plugin_id: PluginId::new("p").unwrap(),
//! };
//! ```
//! ```compile_fail
//! // PLG-1: Default で作れない
//! use fandhe_auth_core::external_login::PinnedConnection;
//! let _ = PinnedConnection::default();
//! ```
//! `FlowState`・`BrowserBinding` も同じ形で確かめる（陽性対照を先に置く）。
//! ```
//! // 陽性対照: 公開の型は名指しできる
//! use fandhe_auth_core::external_login::{BrowserBinding, FlowId, FlowPurpose, FlowState};
//! use fandhe_auth_secret::SecretString;
//! let _ = FlowId::new("f").unwrap();
//! let _ = FlowPurpose::Login;
//! let _ = BrowserBinding::new(SecretString::new(std::iter::repeat_n('x', 8).collect::<String>()));
//! fn _takes(_: Option<FlowState>) {}
//! ```
//! ```compile_fail
//! // PLG-1: FlowState は構造体リテラルで作れない（欄が非公開）
//! use fandhe_auth_core::external_login::{
//!     BrowserBinding, FlowId, FlowPurpose, FlowState, PinnedConnection,
//! };
//! use fandhe_auth_secret::SecretString;
//! // 全ての欄を列挙する（欄の欠けではなく非公開であることで落ちる）。
//! fn any<T>() -> T { unreachable!() }
//! let pinned: PinnedConnection = any();
//! let _ = FlowState {
//!     pinned,
//!     flow_id: FlowId::new("f").unwrap(),
//!     purpose: FlowPurpose::Login,
//!     binding: any(),
//!     code_verifier: any(),
//!     nonce: any(),
//!     expires_at_ms: 0,
//! };
//! ```
//! ```compile_fail
//! // PLG-1: FlowState は Default で作れない
//! use fandhe_auth_core::external_login::FlowState;
//! let _ = FlowState::default();
//! ```
//! `StateToken` も同じ形で確かめる（陽性対照を先に置く）。
//! ```
//! // 陽性対照: 公開の型は名指しできる
//! use fandhe_auth_core::external_login::StateToken;
//! fn _takes(_: Option<StateToken>) {}
//! ```
//! ```compile_fail
//! // SECR-16: StateToken は構造体リテラルで作れない
//! use fandhe_auth_core::external_login::StateToken;
//! use fandhe_auth_secret::SecretString;
//! let _ = StateToken { value: SecretString::new(String::new()) };
//! ```
//! ```compile_fail
//! // SECR-12: StateToken は Display を持たない
//! use fandhe_auth_core::external_login::StateToken;
//! fn f(t: StateToken) -> String { format!("{}", t) }
//! ```
//! ```compile_fail
//! // SECR-16: StateToken は Default で作れない
//! use fandhe_auth_core::external_login::StateToken;
//! let _ = StateToken::default();
//! ```
//! ```compile_fail
//! // SECR-16: StateToken は PartialEq を持たない
//! use fandhe_auth_core::external_login::StateToken;
//! fn f(a: StateToken, b: StateToken) -> bool { a == b }
//! ```
//! ```compile_fail
//! // SECR-16: BrowserBinding は構造体リテラルで作れない
//! use fandhe_auth_core::external_login::BrowserBinding;
//! use fandhe_auth_secret::SecretString;
//! let _ = BrowserBinding { value: SecretString::new(std::iter::repeat_n('x', 8).collect::<String>()) };
//! ```
//! ```compile_fail
//! // SECR-16: BrowserBinding から値を取り出す口は無い
//! use fandhe_auth_core::external_login::BrowserBinding;
//! use fandhe_auth_secret::SecretString;
//! let b = BrowserBinding::new(SecretString::new(std::iter::repeat_n('x', 8).collect::<String>()));
//! let _ = b.expose();
//! ```

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::dpop::thumbprint::Sha256Port;
use crate::plugin_registry::PluginRegistry;
use crate::ports::{Rng, RngError};

/// 識別子の検査の誤り（空文字）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdentifierError;

impl fmt::Display for IdentifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("identifier must not be empty")
    }
}

impl std::error::Error for IdentifierError {}

/// 接続 ID。空文字だけを拒否し、正規化（大小文字・空白・Unicode）はしない。
/// 新しい上限値は置かない。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionId(String);

impl ConnectionId {
    /// 空文字なら誤り。
    pub fn new(value: impl Into<String>) -> Result<Self, IdentifierError> {
        let value = value.into();
        if value.is_empty() {
            return Err(IdentifierError);
        }
        Ok(Self(value))
    }

    /// 文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Plugin の識別子。作り方は [`ConnectionId`] と同じ。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PluginId(String);

impl PluginId {
    /// 空文字なら誤り。
    pub fn new(value: impl Into<String>) -> Result<Self, IdentifierError> {
        let value = value.into();
        if value.is_empty() {
            return Err(IdentifierError);
        }
        Ok(Self(value))
    }

    /// 文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 処理 ID。名前は〔提案〕で、人の確認待ち。作り方は [`ConnectionId`] と同じ（空文字だけを拒否し、正規化しない）。
/// 外部ログインの開始では、本体が `Rng` から作る（`HOST-2`）。呼び出し元の値は受けない。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowId(String);

impl FlowId {
    /// 空文字なら誤り。
    pub fn new(value: impl Into<String>) -> Result<Self, IdentifierError> {
        let value = value.into();
        if value.is_empty() {
            return Err(IdentifierError);
        }
        Ok(Self(value))
    }

    /// 文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 進行中の流れの目的（`PLG-2`）。別の目的の完了に使い回せないよう、型で区別する（照合は `completion_target`）。
/// 監査のラベルの文字列は持たない（値は別に決める。未定）。名前・種類は〔提案〕で、人の確認待ち。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlowPurpose {
    /// ログイン。
    Login,
    /// 外部アイデンティティの連結。
    Link,
    /// step-up。
    StepUp,
}

/// ブラウザとの結び付けの値。[`SecretString`] で持つ（`PLG-2`・`AUDB-73`）。名前は〔提案〕で、人の確認待ち。
///
/// 値を取り出す口を置かない（`SECR-16`・`AUDB-73` の「取り出さない」）。`Debug` は固定の文字列で、
/// `Display`・`PartialEq`・`Default`・`Deref`・`AsRef` は実装しない（`SECR-11`・`SECR-12`）。
#[derive(Clone)]
pub struct BrowserBinding {
    // 開始のときに口で比較用の形へ変え、`FlowState` には残さない（`PLG-5`・`AUDB-73`）。
    value: SecretString,
}

impl BrowserBinding {
    /// 秘密値から作る。
    pub fn new(value: SecretString) -> Self {
        Self { value }
    }
}

impl fmt::Debug for BrowserBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrowserBinding(<redacted>)")
    }
}

/// `state` の乱数の量（バイト）。`PLG-5` の下限 128 ビットをそのまま使う。
pub(crate) const STATE_ENTROPY_BYTES: usize = 16;
const _: () = assert!(STATE_ENTROPY_BYTES * 8 >= 128);

/// 外部 IdP へ渡す `state`。[`SecretString`] で持つ（`PLG-5`・`HOST-4`）。名前は〔提案〕で、人の確認待ち。
///
/// 作れるのは crate 内の生成関数だけ。`Debug` は固定の文字列で、`Display`・`PartialEq`・`Default`・`Deref`・`AsRef` は実装しない
/// （`SECR-11`・`SECR-12`）。取り出しは [`StateToken::expose`] だけで、使うのは IdP へのリダイレクトに載せる直前と、
/// crate 内の認可要求の URL の照合だけ（`SECR-16`）。
#[derive(Clone)]
pub struct StateToken {
    value: SecretString,
}

impl StateToken {
    /// 値を取り出す唯一の口。リダイレクトに載せる直前と、crate 内の認可要求の URL の照合で使う。
    pub fn expose(&self) -> &str {
        self.value.expose()
    }
}

impl fmt::Debug for StateToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StateToken(<redacted>)")
    }
}

/// `Rng` から `bytes` バイトを取り、小文字の 16 進にして返す。失敗したら何も作らず `Err`（部分的な値・0 埋めで始めない）。
pub(crate) fn random_hex(rng: &dyn Rng, bytes: usize) -> Result<SecretString, RngError> {
    random_hex_text(rng, bytes).map(SecretString::new)
}

/// [`random_hex`] の、秘密でない値（処理 ID）に使う形。
fn random_hex_text(rng: &dyn Rng, bytes: usize) -> Result<String, RngError> {
    use fmt::Write as _;
    let mut buf = vec![0u8; bytes];
    rng.fill(&mut buf)?;
    let mut hex = String::with_capacity(bytes * 2);
    for b in buf {
        // String への書き込みは失敗しない。
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// 処理 ID の乱数の量（バイト）。仮の値。
pub(crate) const FLOW_ID_ENTROPY_BYTES: usize = 16;
const _: () = assert!(FLOW_ID_ENTROPY_BYTES * 8 >= 128);

/// `Rng` から [`STATE_ENTROPY_BYTES`] を取り、小文字の 16 進の `state` にして返す（HOST-2・PLG-5）。
pub(crate) fn generate_state(rng: &dyn Rng) -> Result<StateToken, RngError> {
    Ok(StateToken {
        value: random_hex(rng, STATE_ENTROPY_BYTES)?,
    })
}

/// 開始の要求。接続 ID・目的・ブラウザとの結び付けの値だけを持つ。接続の設定・Plugin・方式は受けない
/// （`PLG-1`・`A-2026-10-30-3`・`A-2026-10-30-7`）。
///
/// `SecretString` が `PartialEq` を持たないため、`PartialEq`・`Eq` は実装しない。結び付けの値を返す口は置かない。
// TODO(TASK-774): return_to を足す。
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BeginRequest {
    connection_id: ConnectionId,
    purpose: FlowPurpose,
    binding: BrowserBinding,
}

impl BeginRequest {
    /// 接続 ID・目的・結び付けの値から作る。
    pub fn new(connection_id: ConnectionId, purpose: FlowPurpose, binding: BrowserBinding) -> Self {
        Self {
            connection_id,
            purpose,
            binding,
        }
    }

    /// 要求された接続 ID。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// 要求された目的。
    pub fn purpose(&self) -> FlowPurpose {
        self.purpose
    }
}

/// 開始で固定した接続。`pin_begin_flow` だけが作れる（欄は非公開で、`Default`・`From` も無い）。
///
/// 値は [`ConnectionRegistry`] の検査を通った接続から取り、要求の値からは作れない。開始の後に登録簿を
/// 読み直しても、この値は変わらない（完了の側で引き直して照らす）。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedConnection {
    connection_id: ConnectionId,
    plugin_id: PluginId,
}

impl PinnedConnection {
    /// 固定した接続 ID（登録簿の値）。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// 固定した Plugin の識別子（登録簿の値。要求からは取らない）。
    pub fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }
}

/// 進行中の状態。開始のときに接続を固定し、完了までこの値を使う（`PLG-1`・`PLG-2`）。
///
/// 欄は非公開で、作る口は crate 内の 1 つ（`FlowState::pin`。[`PinnedConnection`] を受ける）だけ。
/// 要求の値から接続・Plugin を作る経路を持たない。`Default`・`PartialEq` は実装しない。
/// 結び付けの値と `nonce` は比較用の形だけを持ち、平文を返す口は置かない（照合は `verify_browser_binding` と `nonce::verify_id_token_nonce`。`PLG-5`・`PLG-7`・`AUDB-73`）。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
// 保存の実装へは暗号文だけを渡す。完了が受けるのは別の型 `flow_seal` の `RestoredFlow`（`D-2026-12-29-1` の (3)(m)）。
#[derive(Debug, Clone)]
pub struct FlowState {
    pinned: PinnedConnection,
    flow_id: FlowId,
    purpose: FlowPurpose,
    binding: BindingDigest,
    code_verifier: SealedValue,
    nonce: Option<NonceDigest>,
    expires_at_ms: i64,
}

impl FlowState {
    /// 固定した接続から作る。crate 内だけ（`PLG-1`）。期限は設定の検査を通した値で、UTC のミリ秒で持つ（`AUDB-16`）。
    pub(crate) fn pin(
        pinned: PinnedConnection,
        flow_id: FlowId,
        purpose: FlowPurpose,
        binding: BindingDigest,
        code_verifier: SealedValue,
        nonce: Option<NonceDigest>,
        expiry: FlowExpiry,
    ) -> Self {
        Self {
            pinned,
            flow_id,
            purpose,
            binding,
            code_verifier,
            nonce,
            expires_at_ms: expiry.as_millis(),
        }
    }

    /// 固定した接続。
    pub fn pinned(&self) -> &PinnedConnection {
        &self.pinned
    }

    /// 固定した接続 ID。
    pub fn connection_id(&self) -> &ConnectionId {
        self.pinned.connection_id()
    }

    /// 固定した Plugin の識別子。
    pub fn plugin_id(&self) -> &PluginId {
        self.pinned.plugin_id()
    }

    /// 処理 ID。
    pub fn flow_id(&self) -> &FlowId {
        &self.flow_id
    }

    /// 目的。
    pub fn purpose(&self) -> FlowPurpose {
        self.purpose
    }

    /// 暗号化した `code_verifier`。保存の実装と交換だけが読む（`AUDB-73`・`PLG-6`）。
    // SAML を受けるとき `Option` にするかは `TASK-743` が決める（今は開始の時点で SAML を拒否する）。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "crate-private until publication (#8217); only tests read this yet"
        )
    )]
    pub(crate) fn sealed_code_verifier(&self) -> &SealedValue {
        &self.code_verifier
    }

    /// `nonce` の比較用の形。OIDC だけが持つ（`PLG-7`・`PLG-42`）。照合（`verify_id_token_nonce`）だけが読む。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "crate-private until publication (#8217); only tests and the crate-private check read this"
        )
    )]
    pub(crate) fn nonce_digest(&self) -> Option<&NonceDigest> {
        self.nonce.as_ref()
    }

    /// 期限（UTC のミリ秒）。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

/// 開始の結果。
// TODO(TASK-730): リダイレクト先を足す。
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BeginOutcome {
    flow_state: FlowState,
    state: StateToken,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the crate-private start step (publication: #8216) and by tests"
        )
    )]
    nonce: Option<IssuedNonce>,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the crate-private start step (publication: #8216) and by tests"
        )
    )]
    code_challenge: CodeChallenge,
}

impl BeginOutcome {
    /// 認可の要求へ付ける S256 の `code_challenge`（`PLG-6`）。公開は #8216。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the crate-private start step (publication: #8216) and by tests"
        )
    )]
    pub(crate) fn code_challenge(&self) -> &CodeChallenge {
        &self.code_challenge
    }

    /// 認可の要求へ付ける `nonce`（平文。OIDC だけ。`PLG-7`）。`FlowState` には入れない。公開は #8216。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the crate-private start step (publication: #8216) and by tests"
        )
    )]
    pub(crate) fn nonce(&self) -> Option<&IssuedNonce> {
        self.nonce.as_ref()
    }

    /// IdP へ渡す `state`（秘密値）。`FlowState` には入れない。
    pub fn state(&self) -> &StateToken {
        &self.state
    }

    /// 固定した接続。
    pub fn pinned(&self) -> &PinnedConnection {
        self.flow_state.pinned()
    }

    /// 進行中の状態。
    pub fn flow_state(&self) -> &FlowState {
        &self.flow_state
    }

    /// 進行中の状態を取り出す。
    pub fn into_flow_state(self) -> FlowState {
        self.flow_state
    }
}

/// 拒否の内部の分類（〔提案〕。名前・粒度は仮で、人の確認待ち）。
///
/// crate の外に出さない（`pub(crate)`）。`D-2026-11-30-5` の対象は login/finish だが、その付記の扱い
/// （`LoginFailureReason` を crate の外に出さない）に合わせる。公開の範囲は `AuthEvent` ができてから決め直す
/// （2026-12-01 の利用者の決定）。監査に載せる文字列は列挙された型に限る、という `HOST-10` の考え方に沿い、
/// ここに文字列の値を置かない（監査のラベルの値は別に決める。未定）。外向きの応答には使わない（`THRT-25`）。
/// `Debug` は列挙子の名前だけを出し、要求された接続 ID を含まない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BeginRejectReason {
    /// 登録簿に無い接続 ID。
    ConnectionUnknown,
    /// 登録簿の結果の接続 ID が、要求とバイト列で一致しない。
    LookupMismatch,
    /// 接続が指す Plugin の識別子が `PluginRegistry` に無い（`PLG-23`）。
    PluginNotRegistered,
    /// 目的が連結・step-up で、本人（セッション）への結び付けがまだ無い（`IDLK-5`・`PLG-2`）。
    // TODO(TASK-752): 連結の目的の本人への結び付けができたら、この拒否を外す。
    PurposeNotSupported,
    /// 乱数の供給元が使えない（`HOST-2`）。種別は残さない。
    RandomUnavailable,
    /// 結び付けの値が空（`PLG-2`。空を許すと値の無い全ブラウザが一致する）。
    BindingMissing,
    /// 結び付けの口が失敗した。種別は残さない。
    BindingUnavailable,
    /// 方式が PKCE を扱えない（SAML。記述子の申告だけで必須の検査を省かない。`PLG-6`・`PLG-43`。受け先は `TASK-743`）。
    MethodNotSupported,
    /// `code_verifier` を暗号化できなかった（`PLG-6`・`AUDB-73`）。種別は残さない。
    VerifierSealUnavailable,
    /// `nonce` を比較用の形にできなかった（`PLG-7`・`AUDB-73`）。種別は残さない。
    NonceProtectUnavailable,
    /// 状態を保存できなかった（鍵の口の失敗・暗号化の失敗・保存の失敗・鍵の重複。`PLG-3`）。種別は残さない。
    StateStoreUnavailable,
    /// 接続の秘密を使えなかった（`HOST-5`。`connection_secrets`）。種別は残さない。
    SecretUnavailable,
    /// 固定した接続の登録値が、Plugin の識別子・記述子の方式と合わない（`PLG-42`・`PLG-43`）。
    RegistrationMismatch,
    /// 接続が無効。
    ConnectionDisabled,
    /// 接続の状態を読めなかった。種別は残さない。
    ConnectionStatusUnavailable,
    /// Plugin が認可要求の URL を作れなかった。種別は残さない。
    PluginRejected,
    /// Plugin の URL が照合に合わない（`D-2026-12-27-1` の (3)(g)(c)）。理由の値は残さない。
    AuthorizationUrlRejected,
}

/// 開始の拒否。`Display`・`Debug` とも理由によらず同じで、要求された ID を出さない（`PLG-32` の考え方・`THRT-25`）。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
///
/// `PartialEq`・`Eq` を実装しない。実装すると非公開の理由の欄で比べられ、crate の外から 2 種類の誤りを `==` で見分けられる。
#[derive(Clone, Copy)]
pub struct BeginError {
    reason: BeginRejectReason,
}

impl BeginError {
    /// 内部の分類。crate の外に出さない（公開の範囲は `AuthEvent` ができてから決め直す）。外向きの応答には使わない。
    // TODO(#5524): AuthEvent の外部ログインの開始の失敗へ列挙子で渡す。それまでは試験だけが使う
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "kept crate-private until AuthEvent carries the begin failure (#5524); only tests call this yet"
        )
    )]
    pub(crate) fn reason(&self) -> BeginRejectReason {
        self.reason
    }
}

impl fmt::Display for BeginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("external login could not be started")
    }
}

impl fmt::Debug for BeginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BeginError")
    }
}

impl std::error::Error for BeginError {}

/// 開始が使う口（乱数・結び付けの保護・SHA-256）。引数の数を抑えるための束ね。
#[derive(Clone, Copy)]
pub(crate) struct BeginPorts<'a> {
    pub(crate) rng: &'a dyn Rng,
    pub(crate) binding: &'a dyn BrowserBindingPort,
    pub(crate) digest: &'a dyn Sha256Port,
    pub(crate) cipher: &'a dyn FlowCipherPort,
    pub(crate) nonce: &'a dyn NonceDigestPort,
}

/// 引いた接続の ID が要求とバイト列で一致しなければ拒否する。[`ConnectionRegistry::connection`] は完全一致で
/// 引くので通常は通る。引き方を緩める変更が入っても状態を作らないための、重ねた確かめ。
fn require_exact_id(found: &ValidConnection, requested: &ConnectionId) -> Result<(), BeginError> {
    if found.connection_id().as_str().as_bytes() != requested.as_str().as_bytes() {
        return Err(BeginError {
            reason: BeginRejectReason::LookupMismatch,
        });
    }
    Ok(())
}

/// 開始の固定の段。登録済みの接続だけを選べる（`PLG-1`）。入口の順序は `start`。
///
/// `pub(crate)`: 期限の数値の境界が決まるまで crate の外に出さない（利用者の決定 2026-12-01。`PLG-4`・`HOST-17`）。その後、上限は
/// 15 分と決まり検査に入った（#7894）。公開の形は 2026-12-29 に答えが出た。公開は #8216 が受ける（TODO(TASK-726): #8216）。
///
/// 目的が [`FlowPurpose::Link`]・[`FlowPurpose::StepUp`] なら拒否する。本人（セッション）への結び付けが無いまま
/// 状態を作らないため（`IDLK-5`・`PLG-2`。受け先は `TASK-752`）。外向きの形は他の拒否と同じ。
// TODO(TASK-752): 連結・step-up の目的の本人への結び付けができたら、この拒否を外す。
///
/// 引けなければ拒否する。引けても、結果の接続 ID が要求とバイト列で完全に一致しなければ拒否する
/// （登録簿は完全一致で引く。重ねた確かめは `require_exact_id`）。
/// 接続が指す Plugin が `plugins` に無ければ拒否する（`PLG-23`。空の登録簿では全て拒否）。
/// Plugin の識別子は登録簿の結果から取り、要求からは取らない。
/// 期限は設定の検査を通した `FlowExpiry` で渡す（`PLG-4`）。処理 ID は本体が `rng` から作り、呼び出し元の値は受けない。
/// `state` は `rng` から作る。乱数が使えなければ拒否する（`PLG-5`・`HOST-2`）。
/// 結び付けの値は `ports.binding` で比較用の形にして持ち、空・口の失敗は拒否する（`PLG-2`・`AUDB-73`）。
///
/// OIDC・OAuth では S256 の `code_challenge` を必ず作って結果に載せる（`PLG-6`）。SAML は開始しない（`PLG-43`）。
/// OIDC では `nonce` も発行し、比較用の形だけを `FlowState` に持たせる（`PLG-7`。OAuth は持たない。`PLG-42`）。
/// 乱数は state、`code_verifier`、`nonce`、処理 ID の順に取り、どれかが失敗したら何も返さない。`code_verifier` は `ports.cipher` で
/// 暗号化して `FlowState` に持たせ、平文は持たない。暗号化に失敗したら何も返さない（`PLG-6`・`AUDB-73`）。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until publication (TODO(TASK-726): #8216) and the store contract is crate-private; only `start` and tests call this"
    )
)]
pub(crate) fn pin_begin_flow(
    request: &BeginRequest,
    connections: &ConnectionRegistry,
    plugins: &PluginRegistry,
    expiry: FlowExpiry,
    ports: BeginPorts<'_>,
) -> Result<BeginOutcome, BeginError> {
    // IDLK-5・PLG-2: 本人への結び付けができるまで、ログイン以外の目的では状態を作らない。
    if request.purpose != FlowPurpose::Login {
        return Err(BeginError {
            reason: BeginRejectReason::PurposeNotSupported,
        });
    }
    let Some(found) = connections.connection(request.connection_id()) else {
        return Err(BeginError {
            reason: BeginRejectReason::ConnectionUnknown,
        });
    };
    require_exact_id(found, request.connection_id())?;
    // PLG-23: 未登録の Plugin の接続では開始しない（乱数を使う前に拒否する）。
    let Some(descriptor) = plugins.descriptor(found.plugin_id()) else {
        return Err(BeginError {
            reason: BeginRejectReason::PluginNotRegistered,
        });
    };
    // PLG-6・PLG-43: PKCE を扱えない方式では開始しない（乱数を使う前に拒否する）。
    if pkce::pkce_for_method(descriptor.method()).is_err() {
        return Err(BeginError {
            reason: BeginRejectReason::MethodNotSupported,
        });
    }
    // PLG-2: 空の結び付けでは始めない。比較用の形にできなければ始めない（fail-closed）。
    if request.binding.value.expose().is_empty() {
        return Err(BeginError {
            reason: BeginRejectReason::BindingMissing,
        });
    }
    let Ok(digest) = ports.binding.protect(&request.binding.value) else {
        return Err(BeginError {
            reason: BeginRejectReason::BindingUnavailable,
        });
    };
    // HOST-2: 拒否の経路では乱数を使わず、取得に失敗したら状態を作らない。
    let Ok(state) = generate_state(ports.rng) else {
        return Err(BeginError {
            reason: BeginRejectReason::RandomUnavailable,
        });
    };
    let Ok(verifier) = pkce::generate_code_verifier(ports.rng) else {
        return Err(BeginError {
            reason: BeginRejectReason::RandomUnavailable,
        });
    };
    let code_challenge = pkce::code_challenge(&verifier, ports.digest);
    // PLG-7・PLG-42: OIDC だけ `nonce` を発行し、比較用の形で持つ。失敗したら何も返さない（fail-closed）。
    let (issued_nonce, nonce_digest) = if nonce::nonce_for_method(descriptor.method()) {
        let Ok(issued) = nonce::issue_nonce(ports.rng) else {
            return Err(BeginError {
                reason: BeginRejectReason::RandomUnavailable,
            });
        };
        let Ok(stored) = ports.nonce.protect(issued.as_secret()) else {
            return Err(BeginError {
                reason: BeginRejectReason::NonceProtectUnavailable,
            });
        };
        (Some(issued), Some(stored))
    } else {
        (None, None)
    };
    let Ok(flow_id) = random_hex_text(ports.rng, FLOW_ID_ENTROPY_BYTES).map(FlowId) else {
        return Err(BeginError {
            reason: BeginRejectReason::RandomUnavailable,
        });
    };
    // PLG-6・AUDB-73: 平文は暗号化の口へ渡すだけで、暗号化できなければ始めない（fail-closed）。
    let context = SealContext::code_verifier(&flow_id, found.connection_id(), found.plugin_id());
    let Ok(sealed) = ports.cipher.seal(&context, verifier.as_secret()) else {
        return Err(BeginError {
            reason: BeginRejectReason::VerifierSealUnavailable,
        });
    };
    let pinned = PinnedConnection {
        connection_id: found.connection_id().clone(),
        plugin_id: found.plugin_id().clone(),
    };
    Ok(BeginOutcome {
        state,
        code_challenge,
        nonce: issued_nonce,
        flow_state: FlowState::pin(
            pinned,
            flow_id,
            request.purpose,
            digest,
            sealed,
            nonce_digest,
            expiry,
        ),
    })
}

mod authorization_url;
mod binding;
mod client_secret_method;
pub use client_secret_method::ClientSecretMethod;
mod connection_check;
pub use connection_check::{ConnectionConfigError, ConnectionConfigErrorKind};
mod connection_registry;
pub use connection_registry::{ConnectionLoadError, ConnectionRegistry};
#[cfg(test)]
mod connection_registry_tests;
mod connection_secrets;
mod connection_validate;
pub use connection_validate::{ConnectionConfig, ValidConnection};
#[cfg(test)]
mod connection_validate_tests;
mod evidence_match;
#[cfg(test)]
mod evidence_match_tests;
mod first_passkey_reissue;
#[cfg(test)]
mod first_passkey_reissue_tests;
mod flow_seal;
mod flow_store;
pub(crate) mod flow_ttl;
mod linked_login;
#[cfg(test)]
mod linked_login_tests;
mod nonce;
mod oauth_connection_check;
pub use oauth_connection_check::OAuthConnectionConfig;
#[cfg(test)]
mod oauth_connection_check_tests;
mod oidc_connection_check;
pub use oidc_connection_check::OidcConnectionConfig;
#[cfg(test)]
mod oidc_connection_check_tests;
mod pkce;
mod pkce_exchange;
mod saml_connection_check;
pub use saml_connection_check::SamlConnectionConfig;
#[cfg(test)]
mod saml_connection_check_tests;
use flow_seal::{FlowCipherPort, RestoredFlow, SealContext, SealedValue};
use flow_ttl::FlowExpiry;
use pkce::CodeChallenge;
#[cfg(test)]
mod memory_flow_store;
use binding::{BindingDigest, BrowserBindingPort};
use nonce::{IssuedNonce, NonceDigest, NonceDigestPort};
mod accepted_login;
mod complete;
mod complete_error;
pub use complete_error::CompleteError;
mod completion_target;
mod connection_status;
pub(crate) use connection_status::ConnectionActiveVerified;
mod method_check;
#[cfg(test)]
mod method_check_tests;
mod plugin_error;
pub use plugin_error::PluginError;
mod oidc_strength;
mod reauth;
mod reauth_check;
mod saml_strength;
mod session_acr;
mod session_amr;
mod session_auth_time;
mod start;
pub use reauth::ReauthRequirement;
mod registration;
pub use registration::ExternalRegistration;
#[cfg(test)]
mod authorization_url_tests;
#[cfg(test)]
mod begin_tests;
#[cfg(test)]
mod binding_tests;
#[cfg(test)]
mod common_invariant_tests;
#[cfg(test)]
mod complete_tests;
#[cfg(test)]
mod completion_negative_tests;
#[cfg(test)]
mod connection_race_tests;
#[cfg(test)]
mod connection_secrets_rotation_tests;
#[cfg(test)]
mod connection_secrets_secrecy_tests;
#[cfg(test)]
mod connection_secrets_tests;
#[cfg(test)]
mod connection_status_tests;
#[cfg(test)]
mod deprovision_path_tests;
#[cfg(test)]
mod flow_cipher_contract_tests;
#[cfg(test)]
mod flow_expiry_tests;
#[cfg(test)]
mod flow_seal_tests;
#[cfg(test)]
mod flow_state_tests;
#[cfg(test)]
mod flow_store_contract_tests;
#[cfg(test)]
mod flow_store_tests;
#[cfg(test)]
mod flow_ttl_purity_tests;
#[cfg(test)]
mod flow_ttl_tests;
#[cfg(test)]
mod nonce_tests;
#[cfg(test)]
mod oidc_strength_tests;
#[cfg(test)]
mod output_secrecy_tests;
#[cfg(test)]
mod permission_split_contract_tests;
#[cfg(test)]
mod pkce_exchange_tests;
#[cfg(test)]
mod pkce_nonce_negative_tests;
#[cfg(test)]
mod pkce_request_tests;
#[cfg(test)]
mod pkce_tests;
#[cfg(test)]
mod plugin_check_tests;
#[cfg(test)]
mod reauth_check_tests;
#[cfg(test)]
mod reauth_tests;
#[cfg(test)]
mod saml_strength_tests;
#[cfg(test)]
mod saml_trusted_map_tests;
#[cfg(test)]
mod saml_unmapped_value_tests;
#[cfg(test)]
mod secrecy_mutation_tests;
#[cfg(test)]
pub(crate) mod secrecy_scan;
#[cfg(test)]
mod session_acr_tests;
#[cfg(test)]
mod session_amr_tests;
#[cfg(test)]
mod session_auth_time_tests;
#[cfg(test)]
mod source_scan_tests;
#[cfg(test)]
mod start_tests;
#[cfg(test)]
mod start_url_tests;
#[cfg(test)]
mod state_tests;
#[cfg(test)]
mod strength_isolation_tests;
#[cfg(test)]
mod strength_negative_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(s: &str) -> ConnectionId {
        ConnectionId::new(s).unwrap()
    }

    fn req(c: &str) -> BeginRequest {
        BeginRequest::new(
            cid(c),
            FlowPurpose::Login,
            BrowserBinding::new(SecretString::new(
                std::iter::repeat_n('x', 8).collect::<String>(),
            )),
        )
    }

    fn begin(request: &BeginRequest, reg: &ConnectionRegistry) -> Result<BeginOutcome, BeginError> {
        pin_begin_flow(
            request,
            reg,
            &super::plugin_check_tests::registry_of(&["plugin-a", "p"]),
            super::flow_ttl_tests::expiry_at(1_000),
            BeginPorts {
                rng: &super::state_tests::Seq::new(),

                binding: &super::binding_tests::MapPort::new(),

                digest: &super::pkce_tests::NullDigest,

                cipher: &super::pkce_tests::MapCipher::new(),

                nonce: &super::nonce_tests::MapNoncePort::new(),
            },
        )
    }

    use super::plugin_check_tests::connections_of;

    #[test]
    fn unregistered_connection_is_classified_as_unknown() {
        let reg = connections_of(&[("corp-idp", "plugin-a")]);
        let err = begin(&req("other"), &reg).unwrap_err();
        assert_eq!(err.reason(), BeginRejectReason::ConnectionUnknown);
    }

    /// 要求と違う ID の接続を引いた形。登録簿は完全一致で引くので、重ねた確かめを直接呼ぶ。
    fn mismatch_of(requested: &str) -> BeginError {
        let reg = connections_of(&[("corp-idp", "p")]);
        require_exact_id(reg.connection(&cid("corp-idp")).unwrap(), &cid(requested)).unwrap_err()
    }

    #[test]
    fn a_result_with_another_id_is_classified_as_mismatch() {
        let reg = connections_of(&[("corp-idp", "plugin-a")]);
        let found = reg.connection(&cid("corp-idp")).unwrap();
        for other in ["CORP-IDP", "corp-idp ", "corp", "corp-idp-2"] {
            let err = require_exact_id(found, &cid(other)).unwrap_err();
            assert_eq!(err.reason(), BeginRejectReason::LookupMismatch, "{other}");
        }
        assert!(require_exact_id(found, &cid("corp-idp")).is_ok());
    }

    #[test]
    fn plg_32_reasons_differ_internally_but_not_in_display_or_debug() {
        let unknown = begin(&req("secret-probe-id"), &ConnectionRegistry::new()).unwrap_err();
        let mismatch = mismatch_of("secret-probe-id");
        assert_eq!(unknown.reason(), BeginRejectReason::ConnectionUnknown);
        assert_eq!(mismatch.reason(), BeginRejectReason::LookupMismatch);
        assert_ne!(unknown.reason(), mismatch.reason());
        assert_eq!(unknown.to_string(), mismatch.to_string());
        assert_eq!(format!("{unknown:?}"), format!("{mismatch:?}"));
    }
}
