//! ハーネスの Host の構成要素（`crates/minimal-host` の `MinimalHost` を同じプロセスで起動・停止する。TASK-716・#7886）。
//!
//! 役割: 組み立て済みの最小の組込み先を [`Component`] として [`crate::harness::Harness`] で起動・停止し、
//! 起動前に取った [`HostHandle`] を通して呼べるようにする。呼び出し元は結合試験だけ。
//!
//! 使い方の制約: `MinimalHost` は 1 回だけ起動でき、再起動できない。停止すると保存先の値は捨てる（既定のメモリ版は状態も消える）。
//! 停止は [`HostComponent::with_stop_limit`] の上限まで進行中の流れを待つ。
//! 起動後にしか作れない保存先（DB の接続情報を使うもの）は [`HostComponent::deferred`] で起動時に組み立てる。
//!
//! 記録の `component: Host started real` は「stub の構成要素ではない」の意味で、本番の組込み先を動かした
//! 意味ではない。結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。
//!
//! 安全: 認可の結果は呼び出し側が `MinimalHost` を組むときに明示する。`Debug` は起動中かだけを出し、
//! `MinimalHost` の中身を出さない（`SECR-11`・`SECR-23`）。

use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use fandhe_auth_minimal_host::{AcceptedFlow, MemoryStore, MinimalHost};

use crate::component::{Component, ComponentKind};
use crate::harness::{HarnessError, HarnessErrorKind};

/// 起動中の最小の組込み先への共有ハンドル。起動前と停止後は何も返さない。`S` は保存先の型。
pub struct HostHandle<S = MemoryStore>(Slot<S>);

type Slot<S> = Arc<RwLock<Option<Arc<MinimalHost<S>>>>>;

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
    /// 起動して受け付け中の間だけ受付の値を返す。起動前・停止の開始後・lock の毒化は `None`。
    ///
    /// lock は共有を写す間だけ握る。返した値を手放すまで、停止は進行中に数える。
    pub fn accept(&self) -> Option<AcceptedFlow<Arc<MinimalHost<S>>>> {
        self.current()?.accept_shared().ok()
    }

    /// [`HostHandle::accept`] した流れの中で `f` を呼ぶ。`f` の間は lock を握らない。
    ///
    /// `f` の中で同じ組込み先の停止を呼ぶと、自分の流れを待って時間切れになる。
    pub fn with<R>(&self, f: impl FnOnce(&AcceptedFlow<Arc<MinimalHost<S>>>) -> R) -> Option<R> {
        let flow = self.accept()?;
        Some(f(&flow))
    }

    /// 受け付け中か。件数は動かさない。
    pub fn is_running(&self) -> bool {
        self.current().is_some_and(|h| h.is_accepting())
    }

    fn current(&self) -> Option<Arc<MinimalHost<S>>> {
        self.0.read().ok()?.clone()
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
    /// 停止が進行中の流れを待つ上限。
    stop_limit: Duration,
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
            stop_limit: Duration::ZERO,
        }
    }
}

impl<S> HostComponent<S> {
    /// 停止が進行中の流れを待つ上限を置く。置かなければ待たない（進行中があれば `StopFailed`）。
    #[must_use]
    pub fn with_stop_limit(mut self, limit: Duration) -> Self {
        self.stop_limit = limit;
        self
    }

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
        *slot = Some(Arc::new(host));
        Ok(())
    }

    /// 受付を閉じて進行中を待ち、終わればハンドルを空にする。起動していなければ何もせず成功する。
    /// 時間切れは `StopFailed` で、停止中の組込み先をハンドルに残す（再び呼んで待ち直せる）。
    fn stop(&mut self) -> Result<(), HarnessError> {
        let fail = HarnessError::new(HarnessErrorKind::StopFailed, ComponentKind::Host);
        // 待つ間に受付の判定が止まらないよう、lock は手放してから待つ。
        let Some(host) = self.handle.0.read().map_err(|_| fail)?.clone() else {
            return Ok(());
        };
        host.stop_and_wait(self.stop_limit).map_err(|_| fail)?;
        *self.handle.0.write().map_err(|_| fail)? = None;
        Ok(())
    }
}
