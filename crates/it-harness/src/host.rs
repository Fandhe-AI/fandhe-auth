//! ハーネスの Host の構成要素（`crates/minimal-host` の `MinimalHost` を同じプロセスで起動・停止する。TASK-716・#7886）。
//!
//! 役割: 組み立て済みの最小の組込み先を [`Component`] として [`crate::harness::Harness`] で起動・停止し、
//! 起動前に取った [`HostHandle`] を通して呼べるようにする。呼び出し元は結合試験だけ。
//!
//! 使い方の制約: `MinimalHost` は 1 回だけ起動でき、再起動できない。停止すると保存先の値は捨てる（既定のメモリ版は状態も消える）。
//! 起動後にしか作れない保存先（DB の接続情報を使うもの）は [`HostComponent::deferred`] で起動時に組み立てる。
//!
//! 記録の `component: Host started real` は「stub の構成要素ではない」の意味で、本番の組込み先を動かした
//! 意味ではない。結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。
//!
//! 安全: 認可の結果は呼び出し側が `MinimalHost` を組むときに明示する。`Debug` は起動中かだけを出し、
//! `MinimalHost` の中身を出さない（`SECR-11`・`SECR-23`）。

use std::fmt;
use std::sync::{Arc, RwLock};

use fandhe_auth_minimal_host::{MemoryStore, MinimalHost};

use crate::component::{Component, ComponentKind};
use crate::harness::{HarnessError, HarnessErrorKind};

/// 起動中の最小の組込み先への共有ハンドル。起動前と停止後は何も返さない。`S` は保存先の型。
pub struct HostHandle<S = MemoryStore>(Arc<RwLock<Option<MinimalHost<S>>>>);

// derive だと `S` に `Clone`・`Default` が要るので手で書く。
impl<S> Clone for HostHandle<S> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<S> Default for HostHandle<S> {
    fn default() -> Self {
        Self(Arc::new(RwLock::new(None)))
    }
}

impl<S> HostHandle<S> {
    /// 起動して受け付け中の間だけ `Some(f の戻り値)`。起動前・停止後・lock の毒化は `None`。
    ///
    /// `f` の実行中は読みの lock を握る。`f` の中で同じハンドルを触らない（停止の書き込みが待つと止まりうる）。
    pub fn with<R>(&self, f: impl FnOnce(&MinimalHost<S>) -> R) -> Option<R> {
        let slot = self.0.read().ok()?;
        let host = slot.as_ref()?.accept().ok()?;
        Some(f(host))
    }

    /// 起動中か。
    pub fn is_running(&self) -> bool {
        self.with(|_| ()).is_some()
    }
}

impl<S> fmt::Debug for HostHandle<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostHandle")
            .field("running", &self.is_running())
            .finish()
    }
}

type Build<S> = Box<dyn FnOnce() -> Option<MinimalHost<S>>>;

/// Host の構成要素。設定の検査（`HOST-17`）と Plugin の登録を済ませた `MinimalHost` を受ける。
pub struct HostComponent<S = MemoryStore> {
    /// 起動前だけ持つ。最初の `start` で取り出して呼ぶ。
    build: Option<Build<S>>,
    handle: HostHandle<S>,
}

impl<S: 'static> HostComponent<S> {
    /// まだ起動していない `MinimalHost` を渡して作る。起動済み・停止済みの値は `start` で失敗する。
    pub fn new(host: MinimalHost<S>) -> Self {
        Self::deferred(move || Some(host))
    }

    /// 起動時に `build` で組み立てる。`build` は最初の `start` で 1 回だけ呼ぶ。
    ///
    /// - 前提: 起動順は Database → Host なので、`build` の中では `EndpointHandle::get` が値を返す。
    /// - 失敗: `None` なら `StartFailed`。理由と接続先は運ばない（`SECR-11`）。
    pub fn deferred(build: impl FnOnce() -> Option<MinimalHost<S>> + 'static) -> Self {
        Self {
            build: Some(Box::new(build)),
            handle: HostHandle::default(),
        }
    }
}

impl<S> HostComponent<S> {
    /// 共有ハンドル。`Box<dyn Component>` に入れる前に試験が取る。
    pub fn handle(&self) -> HostHandle<S> {
        self.handle.clone()
    }
}

impl<S> fmt::Debug for HostComponent<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostComponent")
            .field("running", &self.handle.is_running())
            .finish()
    }
}

impl<S> Component for HostComponent<S> {
    fn kind(&self) -> ComponentKind {
        ComponentKind::Host
    }

    /// 組み立てて起動し、ハンドルに置く。起動済み・停止後・組み立てと開始の失敗は `StartFailed` で、起動中の値は変えない。
    fn start(&mut self) -> Result<(), HarnessError> {
        let fail = HarnessError::new(HarnessErrorKind::StartFailed, ComponentKind::Host);
        // 組み立て（DB への接続を含みうる）は lock の外で行う。
        let build = self.build.take().ok_or(fail)?;
        let mut host = build().ok_or(fail)?;
        host.start().map_err(|_| fail)?;
        let mut slot = self.handle.0.write().map_err(|_| fail)?;
        *slot = Some(host);
        Ok(())
    }

    /// ハンドルから取り出して停止する。起動していなければ何もせず成功する。
    fn stop(&mut self) -> Result<(), HarnessError> {
        let fail = HarnessError::new(HarnessErrorKind::StopFailed, ComponentKind::Host);
        let mut slot = self.handle.0.write().map_err(|_| fail)?;
        match slot.take() {
            Some(mut host) => host.stop().map_err(|_| fail),
            None => Ok(()),
        }
    }
}
