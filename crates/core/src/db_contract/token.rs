//! 領域「refresh とアクセストークン」の契約 trait（TASK-584 2/8。AUDB-1）。
//!
//! 名前は仮称で人の確認待ち。操作は後続の段（TASK-594）で足す。
//! 認可コードの交換で発行する組の型（TASK-589 1/8）は、ここに置く。
//! 任意の別 crate へ移る予定（B-store）。`LIB-15` の判定の記録までは今の置き場で扱う。

use std::fmt;

use fandhe_auth_secret::SecretString;

/// アクセストークンの `jti`（不透明なバイト列。仮称）。比較はバイト列の完全一致。空は作れない。
///
/// 失効の対象を引く識別子で、`Debug` は値を出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AccessTokenJti(Vec<u8>);

impl AccessTokenJti {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// 元のバイト列。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for AccessTokenJti {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessTokenJti(..)")
    }
}

/// 認可コードの交換で発行する組（仮称。欄は private）。
///
/// refresh は平文の [`SecretString`] で受け、保存は鍵なしの SHA-256 だけにする（実装の義務。SECR-1・SECR-2・SECR-34。
/// core に暗号の依存を足さない。DPOL-47）。時刻は UTC の Unix ミリ秒。`Debug` は固定の文字列で、`Clone`・`PartialEq` は実装しない（SECR-11・SECR-17）。
///
/// 形は TASK-594（refresh の回転と系列の失効。AUDB-17〜AUDB-19）で直しうる（申し送り。決定ではない）。
pub struct IssuedTokenSet {
    refresh: SecretString,
    access_jti: AccessTokenJti,
    refresh_expires_at_ms: i64,
    access_expires_at_ms: i64,
}

impl IssuedTokenSet {
    /// refresh が空なら `None`。
    pub fn new(
        refresh: SecretString,
        access_jti: AccessTokenJti,
        refresh_expires_at_ms: i64,
        access_expires_at_ms: i64,
    ) -> Option<Self> {
        if refresh.expose().is_empty() {
            None
        } else {
            Some(Self {
                refresh,
                access_jti,
                refresh_expires_at_ms,
                access_expires_at_ms,
            })
        }
    }

    /// refresh。`expose` はハッシュ化の直前だけで呼ぶ（SECR-16）。
    pub fn refresh(&self) -> &SecretString {
        &self.refresh
    }

    /// アクセストークンの `jti`。
    pub fn access_jti(&self) -> &AccessTokenJti {
        &self.access_jti
    }

    /// refresh の期限（UTC ミリ秒）。
    pub fn refresh_expires_at_ms(&self) -> i64 {
        self.refresh_expires_at_ms
    }

    /// アクセストークンの期限（UTC ミリ秒）。
    pub fn access_expires_at_ms(&self) -> i64 {
        self.access_expires_at_ms
    }
}

impl fmt::Debug for IssuedTokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedTokenSet(<redacted>)")
    }
}

// TODO(TASK-594): refresh とアクセストークンの操作を足す（原子的な操作の名前は領域の意味で付ける）。
/// refresh とアクセストークンの永続化の契約（仮称。人の確認待ち）。
///
/// 全領域を受ける汎用の読み書きの口ではない（AUDB-1）。共有して使う前提を `Send + Sync` で表す。
///
/// 原子的な単位: 回転は旧いものの消費と新しいものの発行を 1 操作にする。再利用の検知は系列の失効と失効の記録を 1 操作にする（AUDB-17〜AUDB-19）。
pub trait TokenStore: Send + Sync {}
