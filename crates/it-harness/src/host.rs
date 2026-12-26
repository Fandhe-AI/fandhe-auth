//! ハーネスの Host の構成要素（`crates/minimal-host` の `MinimalHost` を同じプロセスで起動・停止する。TASK-716・#7886）。
//!
//! 役割: 組み立て済みの最小の組込み先を [`Component`] として [`crate::harness::Harness`] で起動・停止し、
//! 起動前に取った [`HostHandle`] を通して呼べるようにする。呼び出し元は結合試験だけ。
//!
//! 使い方の制約: `MinimalHost` は 1 回だけ起動でき、再起動できない。状態はメモリだけで、停止すると消える。
//! DB につながる Host は無い（TODO(#7888)）。
//!
//! 記録の `component: Host started real` は「stub の構成要素ではない」の意味で、本番の組込み先を動かした
//! 意味ではない。結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。
//!
//! 安全: 認可の結果は呼び出し側が `MinimalHost` を組むときに明示する。`Debug` は起動中かだけを出し、
//! `MinimalHost` の中身を出さない（`SECR-11`・`SECR-23`）。

use std::fmt;
use std::sync::{Arc, RwLock};

use fandhe_auth_minimal_host::MinimalHost;

use crate::component::{Component, ComponentKind};
use crate::harness::{HarnessError, HarnessErrorKind};

/// 起動中の最小の組込み先への共有ハンドル。起動前と停止後は何も返さない。
#[derive(Clone, Default)]
pub struct HostHandle(Arc<RwLock<Option<MinimalHost>>>);

impl HostHandle {
    /// 起動して受け付け中の間だけ `Some(f の戻り値)`。起動前・停止後・lock の毒化は `None`。
    ///
    /// `f` の実行中は読みの lock を握る。`f` の中で同じハンドルを触らない（停止の書き込みが待つと止まりうる）。
    pub fn with<R>(&self, f: impl FnOnce(&MinimalHost) -> R) -> Option<R> {
        let slot = self.0.read().ok()?;
        let host = slot.as_ref()?.accept().ok()?;
        Some(f(host))
    }

    /// 起動中か。
    pub fn is_running(&self) -> bool {
        self.with(|_| ()).is_some()
    }
}

impl fmt::Debug for HostHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostHandle")
            .field("running", &self.is_running())
            .finish()
    }
}

/// Host の構成要素。設定の検査（`HOST-17`）と Plugin の登録を済ませた `MinimalHost` を受ける。
pub struct HostComponent {
    /// 起動前だけ持つ。
    host: Option<MinimalHost>,
    handle: HostHandle,
}

impl HostComponent {
    /// まだ起動していない `MinimalHost` を渡して作る。起動済み・停止済みの値は `start` で失敗する。
    pub fn new(host: MinimalHost) -> Self {
        Self {
            host: Some(host),
            handle: HostHandle::default(),
        }
    }

    /// 共有ハンドル。`Box<dyn Component>` に入れる前に試験が取る。
    pub fn handle(&self) -> HostHandle {
        self.handle.clone()
    }
}

impl fmt::Debug for HostComponent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostComponent")
            .field("running", &self.handle.is_running())
            .finish()
    }
}

impl Component for HostComponent {
    fn kind(&self) -> ComponentKind {
        ComponentKind::Host
    }

    /// 起動してハンドルに置く。起動済み・停止後・開始の失敗は `StartFailed` で、起動中の値は変えない。
    fn start(&mut self) -> Result<(), HarnessError> {
        let fail = HarnessError::new(HarnessErrorKind::StartFailed, ComponentKind::Host);
        let mut slot = self.handle.0.write().map_err(|_| fail)?;
        let mut host = self.host.take().ok_or(fail)?;
        host.start().map_err(|_| fail)?;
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
