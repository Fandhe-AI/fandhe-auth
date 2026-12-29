//! 検査済みの接続だけを受ける登録簿（仮称 `ConnectionRegistry`。`PLG-42`・`D-2026-11-21-9` の (4)(g)）。
//!
//! 役割: 接続の設定の検査に、1 件ずつでは見えない検査（接続 ID と戻り先の重複・登録の後に変えてはならない値の
//! 変更）を合わせて通し、開始の入口が引く [`ConnectionLookup`] を満たす。
//! 契約:
//! - 組込み先の設定から登録簿を作る口は [`ConnectionRegistry::load`] と [`ConnectionRegistry::load_next`]。
//!   どちらも 1 件でも落ちれば全体を拒否し、読み込みの途中の登録簿は返さない（2026-12-29 の利用者の答え。#8201）。
//! - **無効にした接続も含めて全件を渡す**。登録簿は有効・無効を持たず、渡されない接続とは戻り先の重複も変更も
//!   比べられない。
//! - 同じ接続 ID の 2 重登録と、戻り先の重複は、方式の違いをまたいで拒否する。戻り先を共有すると、どの接続の
//!   応答かを戻り先から決められない（mix-up）。
//! - 上書き・削除の口は置かない。メモリ上だけで、保存・I/O・ログは持たない（`DPOL-1`）。公開の登録の API はまだ無い。
//!
//! 限界: 変更は、前の登録簿に同じ接続 ID があるときだけ見つかる。起動の直後・空の登録簿・接続を消して同じ ID で
//! 作り直した場合は見つからない。保存先に書ける人が整合した設定に書き換えれば、再検査は通る。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no public registration entry exists yet (TASK-743); only tests call these"
    )
)]

use std::collections::{BTreeMap, BTreeSet};

use super::connection_check::{ConnectionConfigError, ConnectionConfigErrorKind};
use super::connection_validate::{
    ConnectionConfig, ValidConnection, check_connection_change, validate_connection,
};
use super::method_check::CheckId;
use super::{ConnectionId, ConnectionLookup, RegisteredConnection};
use crate::plugin_registry::PluginRegistry;

/// 全件の読み込みの拒否（仮称）。設定の値と接続 ID は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectionLoadError {
    /// 落ちた接続が入力の何件目か（0 始まり）。
    pub(crate) index: usize,
    pub(crate) error: ConnectionConfigError,
}

/// 接続の登録簿。
pub(crate) struct ConnectionRegistry {
    connections: Vec<ValidConnection>,
}

impl ConnectionRegistry {
    pub(crate) fn new() -> Self {
        Self {
            connections: Vec::new(),
        }
    }

    /// 保存した設定の全件から登録簿を作る。前の登録簿が無いので、変更は見つけない。
    ///
    /// - 前提: `configs` は無効な接続も含む全件。`plugins`・`own_issuers` は [`validate_connection`] と同じ。
    /// - エラー: 最初に落ちた 1 件の、入力の中の位置と項目と種類。
    pub(crate) fn load(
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
    /// 渡されなかったことは知らせない。前提とエラーは [`Self::load`] と同じ。
    pub(crate) fn load_next(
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
    /// 載らない（載せるのは [`Self::load`]・[`Self::load_next`]）。
    pub(crate) fn validate(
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
    pub(super) fn connection(&self, id: &ConnectionId) -> Option<&ValidConnection> {
        self.connections.iter().find(|c| c.connection_id() == id)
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

impl ConnectionLookup for ConnectionRegistry {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        self.connection(id)
            .map(|c| RegisteredConnection::new(c.connection_id().clone(), c.plugin_id().clone()))
    }
}
