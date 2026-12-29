//! 検査済みの接続だけを受ける登録簿（仮称 `ConnectionRegistry`。`PLG-42`・`D-2026-11-21-9` の (4)(g)）。
//!
//! 役割: 接続の設定の検査に、1 件ずつでは見えない検査（接続 ID と戻り先の重複・登録の後に変えてはならない値の
//! 変更）を合わせて通し、[`ConnectionLookup`] を満たす。
//! 契約:
//! - 同じ接続 ID の 2 重登録と、戻り先の重複は、方式の違いをまたいで拒否する。戻り先を共有すると、どの接続の
//!   応答かを戻り先から決められない（mix-up）。
//! - 上書き・削除の口は置かない。メモリ上だけで、保存・I/O・ログは持たない（`DPOL-1`）。
//! - 利用側の前提と限界は [`ConnectionRegistry`] の説明に置く。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち（`ACPT-7`）。

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use super::connection_check::{ConnectionConfigError, ConnectionConfigErrorKind};
use super::connection_validate::{
    ConnectionConfig, ValidConnection, check_connection_change, validate_connection,
};
use super::method_check::CheckId;
use super::{ConnectionId, ConnectionLookup, RegisteredConnection};
use crate::plugin_registry::PluginRegistry;

/// 全件の読み込みの拒否（仮称）。落ちた位置と、項目名と種類だけを持つ。設定の値と接続 ID は持たない。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLoadError {
    pub(crate) index: usize,
    pub(crate) error: ConnectionConfigError,
}

impl ConnectionLoadError {
    /// 落ちた接続が入力の何件目か（0 始まり）。
    #[must_use]
    pub fn index(&self) -> usize {
        self.index
    }

    /// その接続の拒否。
    #[must_use]
    pub fn error(&self) -> ConnectionConfigError {
        self.error
    }
}

impl fmt::Display for ConnectionLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "connection at index {}: {}", self.index, self.error)
    }
}

impl std::error::Error for ConnectionLoadError {}

/// 検査を通った接続だけを持つ登録簿（仮称）。名前は人の確認待ち。
///
/// - 作る口は [`Self::load`] と [`Self::load_next`] だけ。1 件でも落ちれば全体を拒否する。
/// - **無効にした接続も含めて全件を渡す**。登録簿は有効・無効を持たない。渡さなかった接続は、変更も戻り先の重複も
///   見つからず、次の登録簿に載らない（知らせない。[`Self::connection_ids`] で呼び出し側が比べられる）。
/// - 動いている間の読み直しは [`Self::load_next`] を使う。失敗したら、前の登録簿を使い続けられる。
/// - `issuer`（OIDC）・`identity_namespace`（OAuth 2.0）・方式・Plugin の ID は変えられない。変えるときは新しい接続 ID に
///   する（`D-2026-12-29-1` の (3)(v)・`D-2026-12-29-2` の (3)(b)）。
/// - 宛先（`authorization_endpoint`・`token_endpoint`・`userinfo_endpoint`・`jwks_uri`）と `client_id` の変更は受ける。
///   **別の提供元へ変えるときは新しい接続にする**。同じ接続のまま宛先を別の提供元に変えると、同じ識別子を持つ別人が
///   元の利用者としてログインできることがあり、本体は気付けない。OIDC の `client_id` を変えると、利用者ごとに別の
///   識別子を返す提供元（pairwise の `sub`）では、同じ人が別人になりうる。
/// - `allowed_scopes` は登録の検査だけで、開始のときに要求する scope とは照らしていない（#8216）。
/// - 変更を見つけられないのは、再起動の直後・空の登録簿・接続を消して同じ ID で作り直した場合。保存先に書ける人が
///   整合した設定に書き換えれば、検査は通る。
/// - 紛らわしい書き方の戻り先（経路の `%`、`.`・`..` だけの区切り、続けた `/`）は登録で拒否する。日本語などの
///   非 ASCII を含む経路も登録できない。残りは host の大文字小文字・https の既定 port・末尾の `/` をそろえて比べる
///   （`D-2026-12-29-2` の (3)(a)）。経路の大文字小文字の違い、`;x`（`..;` のようにドットに
///   `;` が付く区切りを含む）、`127.1` のような host の書き方は、別の URL として通る。
/// - 載っただけではログインを始められない（開始と完了の入口は未公開。#8216・#8217）。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
///
/// ```
/// use fandhe_auth_core::external_login::{ConnectionId, ConnectionRegistry, ValidConnection};
/// fn _read<'a>(registry: &'a ConnectionRegistry, id: &ConnectionId) -> Option<&'a ValidConnection> {
///     registry.connection(id)
/// }
/// ```
///
/// 検査を通さずに載せる口は無い。
///
/// ```compile_fail
/// use fandhe_auth_core::external_login::{ConnectionRegistry, ValidConnection};
/// fn _put(registry: &mut ConnectionRegistry, connection: ValidConnection) {
///     registry.connections.push(connection);
/// }
/// ```
pub struct ConnectionRegistry {
    connections: Vec<ValidConnection>,
}

impl fmt::Debug for ConnectionRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionRegistry(..)")
    }
}

impl ConnectionRegistry {
    pub(super) fn new() -> Self {
        Self {
            connections: Vec::new(),
        }
    }

    /// 保存した設定の全件から登録簿を作る。前の登録簿が無いので、変更は見つけない。
    ///
    /// - 前提: `configs` は無効な接続も含む全件。`plugins` は接続が使う Plugin の記述子を登録した登録簿。
    ///   `own_issuers` は自社の発行者と、その許可リストの値を合わせた並びで、空にしない（`PLG-29`）。
    ///
    /// # Errors
    ///
    /// 最初に落ちた 1 件の、入力の中の位置と項目名と種類。
    pub fn load(
        configs: impl IntoIterator<Item = ConnectionConfig>,
        plugins: &PluginRegistry,
        own_issuers: &[&str],
    ) -> Result<Self, ConnectionLoadError> {
        Self::new().load_next(configs, plugins, own_issuers)
    }

    /// 読み直した全件から次の登録簿を作る。同じ接続 ID は、この登録簿の接続からの変更として確かめる。
    ///
    /// この登録簿は変えない。失敗したら、呼び出し元はこの登録簿を使い続けられる。
    /// 呼び出し元は全件を渡す。渡さなかった接続は、変更も重複も見つからず、次の登録簿に載らない。
    /// 渡されなかったことは知らせない。前提は [`Self::load`] と同じ。
    ///
    /// # Errors
    ///
    /// [`Self::load`] と同じ。登録の後に変えてはならない値の変更も拒否する。
    pub fn load_next(
        &self,
        configs: impl IntoIterator<Item = ConnectionConfig>,
        plugins: &PluginRegistry,
        own_issuers: &[&str],
    ) -> Result<Self, ConnectionLoadError> {
        let previous: BTreeMap<&str, &ValidConnection> = self
            .connections
            .iter()
            .map(|c| (c.connection_id().as_str(), c))
            .collect();
        let (mut ids, mut redirects) = (BTreeSet::new(), BTreeSet::new());
        let mut next = Self::new();
        for (index, config) in configs.into_iter().enumerate() {
            let rejected = |error| ConnectionLoadError { index, error };
            let before = previous.get(config.connection_id.as_str()).copied();
            let connection =
                validate_entry(before, config, plugins, own_issuers).map_err(rejected)?;
            if !ids.insert(connection.connection_id().as_str().to_owned()) {
                return Err(rejected(duplicate(CheckId::ConnectionId)));
            }
            if let Some(redirect) = connection.redirect_form()
                && !redirects.insert(redirect)
            {
                return Err(rejected(duplicate(CheckId::RedirectUri)));
            }
            next.connections.push(connection);
        }
        Ok(next)
    }

    /// 1 件の登録・変更を、この登録簿を変えずに確かめる（画面などの保存の前の確認用）。
    ///
    /// 同じ接続 ID があれば変更として確かめ、戻り先の重複はほかの接続 ID とだけ比べる。合格しても登録簿には
    /// 載らない（載せるのは [`Self::load`]・[`Self::load_next`]）。前提は [`Self::load`] と同じ。
    ///
    /// # Errors
    ///
    /// 最初に見つけた 1 件の項目名と種類。
    pub fn validate(
        &self,
        config: ConnectionConfig,
        plugins: &PluginRegistry,
        own_issuers: &[&str],
    ) -> Result<(), ConnectionConfigError> {
        let before = self.connection(&config.connection_id);
        let connection = validate_entry(before, config, plugins, own_issuers)?;
        let Some(redirect) = connection.redirect_form() else {
            return Ok(());
        };
        let taken = self
            .connections
            .iter()
            .filter(|c| c.connection_id() != connection.connection_id())
            .any(|c| c.redirect_form().as_ref() == Some(&redirect));
        if taken {
            Err(duplicate(CheckId::RedirectUri))
        } else {
            Ok(())
        }
    }

    /// 試験の準備専用: 検査済みの接続を 1 件足す。接続 ID か戻り先が重なれば何も変えない。
    #[cfg(test)]
    pub(super) fn register_for_test(
        &mut self,
        connection: ValidConnection,
    ) -> Result<(), ConnectionConfigError> {
        if self.connection(connection.connection_id()).is_some() {
            return Err(duplicate(CheckId::ConnectionId));
        }
        let redirect = connection.redirect_form();
        if redirect.is_some()
            && self
                .connections
                .iter()
                .any(|c| c.redirect_form() == redirect)
        {
            return Err(duplicate(CheckId::RedirectUri));
        }
        self.connections.push(connection);
        Ok(())
    }

    /// 登録した接続を ID の完全一致で引く。照合の期待値はここから取る（`PLG-1`・`PLG-42`）。
    #[must_use]
    pub fn connection(&self, id: &ConnectionId) -> Option<&ValidConnection> {
        self.connections.iter().find(|c| c.connection_id() == id)
    }

    /// 登録した接続の ID。[`Self::load`]・[`Self::load_next`] に渡した順。
    pub fn connection_ids(&self) -> impl Iterator<Item = &ConnectionId> {
        self.connections.iter().map(ValidConnection::connection_id)
    }

    /// 登録の件数。
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.connections.len()
    }
}

/// 1 件の設定の検査と、同じ接続 ID の前の接続 `before` からの変更の検査。
fn validate_entry(
    before: Option<&ValidConnection>,
    config: ConnectionConfig,
    plugins: &PluginRegistry,
    own_issuers: &[&str],
) -> Result<ValidConnection, ConnectionConfigError> {
    if let Some(before) = before {
        check_connection_change(before, &config)?;
    }
    validate_connection(config, plugins, own_issuers)
}

/// 重複の拒否。
fn duplicate(item: CheckId) -> ConnectionConfigError {
    ConnectionConfigError {
        item,
        kind: ConnectionConfigErrorKind::Duplicate,
    }
}

/// 返す [`RegisteredConnection`] は公開の `new` でも作れるので、検査済みの証拠にならない。検査済みの接続は
/// [`ConnectionRegistry::connection`] で読む。
impl ConnectionLookup for ConnectionRegistry {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        self.connection(id)
            .map(|c| RegisteredConnection::new(c.connection_id().clone(), c.plugin_id().clone()))
    }
}
