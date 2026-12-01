//! 外部ログインの開始の入口（仮称 `begin_external_login`）。
//!
//! 役割: 外部ログインを始めるとき、選べる接続を組込み先が登録した接続だけに限る。
//! 要求の側は接続 ID を名指すだけで、接続の設定・Plugin の識別子・方式は受けない。
//! 引けない ID は拒否する（fail-closed）。成功すると、引いた結果から作った [`PinnedConnection`] を返す。
//! この値は crate の外では作れない。ただし `RegisteredConnection::new` が公開なので、`TASK-743` の照合までは、
//! 登録済みであることの保証にはならない（引いた結果を信じる前提）。
//!
//! 根拠: `PLG-1`（開始の時点で、接続と Plugin は登録の側から決まる）・`PLG-32` の考え方（`THRT-25` と同じ。外向きの形は理由によらず同じにし、内部の分類は残す。`PLG-32` は完了の側の行で、開始の拒否に直接当てた規則ではない）・
//! `PLG-41` の (1)・`A-2026-10-30-3`・`A-2026-10-30-7`・`D-2026-11-21-9` の (4)(g)(n)・`LIB-1`・`LIB-22`・`DPOL-1`。
//!
//! 境界: I/O・時刻・乱数・ログを持たない（`DPOL-1`）。接続の登録簿は組込み先が [`ConnectionLookup`] で渡す。
//! 呼び出し元は組込み先（Hub）の開始のハンドラで、本体は判定だけを返す。
//!
//! 状態: 名前・置き場・module 名はすべて仮称で〔提案〕、人の確認待ちである（ACPT-7）。
//! この module があることは `PLG-1` を満たしたことを意味しない。完了の側（コールバックの入力から
//! 接続・Plugin を選び直す経路が 0 件であること、別の接続のコールバックの受理が 0 件であること）は含まない。
//!
//! やらないこと（受け先）:
//! - `FlowState` の型と、接続 ID の固定の保存 → #5387
//! - `state` の生成（`Rng` が要る。`TASK-721`）→ #5388
//! - ブラウザとの結び付け → #5389、保存と一度だけの消費 → #5390・`TASK-793`、期限 → #5391・#5392
//! - 接続の登録の検査・方式の列挙 → `TASK-743`、Plugin の登録 → `TASK-738`、無効化された接続の拒否（`PLG-40`）→ `TASK-746`
//!
//! 外から [`PinnedConnection`] を作れないことは次で確かめる。`compile_fail` は別の誤りでも合格になるため、
//! 同じ形で公開の型を名指しする合格の例を先に置く（陽性対照。stable の rustdoc は誤りコードを照合しない）。
//!
//! ```
//! // 陽性対照: 公開の型は名指しできる
//! use fandhe_auth_core::external_login::{ConnectionId, PluginId, PinnedConnection};
//! let _ = ConnectionId::new("c").unwrap();
//! let _ = PluginId::new("p").unwrap();
//! fn _takes(_: Option<PinnedConnection>) {}
//! ```
//!
//! ```compile_fail
//! // PLG-1: 構造体リテラルで作れない（欄が非公開）
//! use fandhe_auth_core::external_login::{ConnectionId, PluginId, PinnedConnection};
//! let _ = PinnedConnection {
//!     connection_id: ConnectionId::new("c").unwrap(),
//!     plugin_id: PluginId::new("p").unwrap(),
//! };
//! ```
//!
//! ```compile_fail
//! // PLG-1: Default で作れない
//! use fandhe_auth_core::external_login::PinnedConnection;
//! let _ = PinnedConnection::default();
//! ```

use core::fmt;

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

/// 登録済み接続の読み取りの面。持つのは接続 ID と Plugin の識別子だけ（方式・設定は持たない）。
///
/// 暫定で公開のコンストラクタを置く。`TASK-743` で検査済みの型（`ValidConnection`）からだけ
/// 作る形に置き換える。置き換えは破壊的変更になる（crate は未公開の 0.x）。
// TODO(TASK-743): 検査済みの型からだけ作る形に置き換える。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RegisteredConnection {
    connection_id: ConnectionId,
    plugin_id: PluginId,
}

impl RegisteredConnection {
    /// 暫定のコンストラクタ（`TASK-743` で置き換える）。
    pub fn new(connection_id: ConnectionId, plugin_id: PluginId) -> Self {
        Self {
            connection_id,
            plugin_id,
        }
    }

    /// 接続 ID。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// Plugin の識別子。
    pub fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }
}

/// 登録簿の読み取りだけの口。組込み先が実装する。書き込み（登録・有効化・無効化）の口は置かない
/// （`TASK-743`・`TASK-738`・`TASK-746`）。同期にしたのは、引く先が各インスタンスのメモリ上の登録簿だから（〔提案〕。`PLG-42` は登録の検査の行で、同期の根拠を直接書いてはいない）。
pub trait ConnectionLookup {
    /// 登録済みならその接続を返す。引けなければ `None`。
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection>;
}

/// 開始の要求。今は接続 ID だけを持つ。接続の設定・Plugin・方式は受けない（`PLG-1`・`A-2026-10-30-7`）。
// TODO(#5387): 目的・結び付けの値・return_to を足す。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BeginRequest {
    connection_id: ConnectionId,
}

impl BeginRequest {
    /// 接続 ID だけから作る。
    pub fn new(connection_id: ConnectionId) -> Self {
        Self { connection_id }
    }

    /// 要求された接続 ID。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }
}

/// 開始で固定した接続。[`begin_external_login`] だけが作れる（欄は非公開で、`Default`・`From` も無い）。
///
/// 注意: 登録済みであることの保証は、[`RegisteredConnection::new`] が公開である間（`TASK-743` の照合まで）は成り立たない。
/// 保証するのは「要求の値からは作れない」ことまで。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
// TODO(#5387): これを FlowState へ固定して保存する。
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

/// 開始の結果。
// TODO(#5388): state・リダイレクト先などを足す。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BeginOutcome {
    pinned: PinnedConnection,
}

impl BeginOutcome {
    /// 固定した接続。
    pub fn pinned(&self) -> &PinnedConnection {
        &self.pinned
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
    // TODO(TASK-724): AuthEvent の外部ログインの開始の失敗へ列挙子で渡す。それまでは試験だけが使う
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "kept crate-private until AuthEvent carries the begin failure (TASK-724); only tests call this yet"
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

/// 外部ログインを開始する。登録済みの接続だけを選べる（`PLG-1`）。
///
/// 引けなければ拒否する。引けても、結果の接続 ID が要求とバイト列で完全に一致しなければ拒否する
/// （組込み先の実装が大小文字を区別しない・前方一致で引く等でも、本体の側で完全一致を強制する）。
/// Plugin の識別子は登録簿の結果から取り、要求からは取らない。
pub fn begin_external_login(
    request: &BeginRequest,
    connections: &impl ConnectionLookup,
) -> Result<BeginOutcome, BeginError> {
    let Some(found) = connections.lookup(request.connection_id()) else {
        return Err(BeginError {
            reason: BeginRejectReason::ConnectionUnknown,
        });
    };
    if found.connection_id.as_str().as_bytes() != request.connection_id().as_str().as_bytes() {
        return Err(BeginError {
            reason: BeginRejectReason::LookupMismatch,
        });
    }
    Ok(BeginOutcome {
        pinned: PinnedConnection {
            connection_id: found.connection_id,
            plugin_id: found.plugin_id,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(s: &str) -> ConnectionId {
        ConnectionId::new(s).unwrap()
    }

    fn conn(c: &str, p: &str) -> RegisteredConnection {
        RegisteredConnection::new(cid(c), PluginId::new(p).unwrap())
    }

    /// 何も登録していない登録簿。
    struct Empty;

    impl ConnectionLookup for Empty {
        fn lookup(&self, _: &ConnectionId) -> Option<RegisteredConnection> {
            None
        }
    }

    /// 1 件だけ登録した登録簿。完全一致のときだけ返す。
    struct One(RegisteredConnection);

    impl ConnectionLookup for One {
        fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
            (self.0.connection_id.as_str() == id.as_str()).then(|| self.0.clone())
        }
    }

    /// 緩い代替: 何を聞かれても同じ接続を返す。
    struct AlwaysOther(RegisteredConnection);

    impl ConnectionLookup for AlwaysOther {
        fn lookup(&self, _: &ConnectionId) -> Option<RegisteredConnection> {
            Some(self.0.clone())
        }
    }

    #[test]
    fn unregistered_connection_is_classified_as_unknown() {
        let reg = One(conn("corp-idp", "plugin-a"));
        let err = begin_external_login(&BeginRequest::new(cid("other")), &reg).unwrap_err();
        assert_eq!(err.reason(), BeginRejectReason::ConnectionUnknown);
    }

    #[test]
    fn loose_lookup_result_is_classified_as_mismatch() {
        let other = AlwaysOther(conn("corp-idp", "plugin-a"));
        let err = begin_external_login(&BeginRequest::new(cid("CORP-IDP")), &other).unwrap_err();
        assert_eq!(err.reason(), BeginRejectReason::LookupMismatch);
    }

    #[test]
    fn plg_32_reasons_differ_internally_but_not_in_display_or_debug() {
        let unknown =
            begin_external_login(&BeginRequest::new(cid("secret-probe-id")), &Empty).unwrap_err();
        let mismatch = begin_external_login(
            &BeginRequest::new(cid("secret-probe-id")),
            &AlwaysOther(conn("corp-idp", "p")),
        )
        .unwrap_err();
        assert_eq!(unknown.reason(), BeginRejectReason::ConnectionUnknown);
        assert_eq!(mismatch.reason(), BeginRejectReason::LookupMismatch);
        assert_ne!(unknown.reason(), mismatch.reason());
        assert_eq!(unknown.to_string(), mismatch.to_string());
        assert_eq!(format!("{unknown:?}"), format!("{mismatch:?}"));
    }
}
