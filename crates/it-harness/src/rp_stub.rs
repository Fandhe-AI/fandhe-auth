//! ハーネスの RP の stub 構成要素（`crates/rp-stub` を in-process で起動・停止する。TASK-10 (3/6)・TASK-7）。
//!
//! 役割: 結合試験が RP の stub の模擬一式を [`Component`] として他の構成要素と同じ入口（[`crate::harness::Harness`]）
//! で起動・停止し、起動前に取った [`RpStubHandle`] を通して呼べるようにする。呼び出し元は結合試験だけ。
//! DB の接続情報を渡す [`crate::database::EndpointHandle`] と同じ使い方（Box に入れる前にハンドルを取る）。
//!
//! 「起動」と「つながる」の意味: stub は sans-IO・同期の模擬で、ソケット・スレッド・子プロセスを持たない
//! （`docs/stubs/rp-stub.md`）。起動は設定から模擬一式を組んでハンドルに置くことで、試験が起動中のハンドルから
//! 模擬を呼び応答を受けることが「つながる」にあたる。最小の組込み先（TASK-716）から stub への接続は、
//! Host の中に stub の呼び出し元が無いので未達。試験内の Fake の Host は達成に数えない（ACPT-7）。
//!
//! 安全: 環境変数・ファイル・ネットワークを使わない（DPOL-32）。stub を飛ばす・検証を外す分岐は作らない
//! （DPOL-30〜32）。`Debug` は種類と起動中かだけを出し、設定の値・鍵を出さない（SECR-11・SECR-23）。
//! stub の合格を実物の RP の合格に数えない（A-2026-10-28-9・ACPT-7）。

use std::fmt;
use std::sync::{Arc, Mutex};

use fandhe_auth_rp_stub::config::{ProvisionalRecord, RpStubConfig};
use fandhe_auth_rp_stub::feed::ChangeFeedFetcher;
use fandhe_auth_rp_stub::heartbeat::HeartbeatReceiver;
use fandhe_auth_rp_stub::jwks::{AuthJwksFetcher, RpJwksEndpoint};

use fandhe_auth_rp_stub::fault::Wait;

use crate::component::{Component, ComponentKind};
use crate::fault::RpStubFaultInjector;
use crate::harness::{HarnessError, HarnessErrorKind};

/// 起動中の RP の stub の模擬一式。設定だけで組める 4 つを持つ。
///
/// 鍵・期待値の要る受け口（本人トークン・Logout Token・assertion）は含めない。試験が [`Self::config`] から
/// 自分で組む。障害注入は `TASK-13` のハーネスの担当で、ここには入れない。
pub struct RpStubSession {
    config: RpStubConfig,
    /// RP の JWKS を返す模擬。
    pub jwks: RpJwksEndpoint,
    /// 生存確認の受け口。
    pub heartbeat: HeartbeatReceiver,
    /// RP が `fandhe-auth` の JWKS を取る模擬。
    pub auth_jwks: AuthJwksFetcher,
    /// 変更のフィードの取得の模擬。
    pub feed: ChangeFeedFetcher,
}

impl RpStubSession {
    fn new(config: RpStubConfig) -> Self {
        Self {
            jwks: RpJwksEndpoint::new(&config),
            heartbeat: HeartbeatReceiver::new(&config),
            auth_jwks: AuthJwksFetcher::new(&config),
            feed: ChangeFeedFetcher::new(&config),
            config,
        }
    }

    /// 全ての欄を分解して返す（設定は除く）。記録の収集が欄の増減でコンパイルを止めるために使う
    /// （`secret_scan::collect_rp_session`。TASK-518 3/6）。
    pub(crate) fn fields(
        &self,
    ) -> (
        &RpJwksEndpoint,
        &HeartbeatReceiver,
        &AuthJwksFetcher,
        &ChangeFeedFetcher,
    ) {
        let Self {
            config: _,
            jwks,
            heartbeat,
            auth_jwks,
            feed,
        } = self;
        (jwks, heartbeat, auth_jwks, feed)
    }

    /// 起動時の設定。含めない受け口を試験側が組むために使う。
    pub fn config(&self) -> &RpStubConfig {
        &self.config
    }
}

/// 起動中の模擬一式への共有ハンドル。起動前と停止後は何も返さない。
#[derive(Clone, Default)]
pub struct RpStubHandle(Arc<Mutex<Option<RpStubSession>>>);

impl RpStubHandle {
    /// 起動中だけ `Some(f の戻り値)`。起動前・停止後・lock の毒化は `None`。
    ///
    /// `f` の実行中はセッションの lock を握る。`f` の中で `RpStubFaultInjector` の受け口を直接呼ぶと、遅れの `Wait` も
    /// lock を握ったまま走る。`Wait` の中で同じハンドル（`with`・`is_running` 等）を触ると自己待ちで止まるので、触らない。
    /// 遅れを lock の外で走らせたいときは [`Self::with_injector`] を使う。
    pub fn with<R>(&self, f: impl FnOnce(&mut RpStubSession) -> R) -> Option<R> {
        self.0.lock().ok()?.as_mut().map(f)
    }

    /// 注入器の受け口を呼ぶ操作を、遅れの `Wait` を lock の外で走らせて実行する（TASK-13 の 7/8）。
    /// `f` の中の受け口が溜めた遅れは、lock を放した後・戻り値を返す前に注入器の `Wait` へ流す。
    /// 起動前・停止後・lock の毒化は `None`（`f` を呼ばないので遅れは溜まらない）。
    pub fn with_injector<W: Wait, R>(
        &self,
        injector: &mut RpStubFaultInjector<W>,
        f: impl FnOnce(&mut RpStubSession, &mut RpStubFaultInjector<W>) -> R,
    ) -> Option<R> {
        /// `f` が panic しても流すのを後にする状態を戻す。
        struct Restore<'a, W: Wait>(&'a mut RpStubFaultInjector<W>);
        impl<W: Wait> Drop for Restore<'_, W> {
            fn drop(&mut self) {
                self.0.set_deferred(false);
            }
        }
        let guard = Restore(injector);
        guard.0.set_deferred(true);
        let result = {
            let mut g = self.0.lock().ok()?;
            let session = g.as_mut()?;
            f(session, &mut *guard.0)
        };
        // lock は放した。ここで遅れを流す。
        guard.0.set_deferred(false);
        guard.0.flush_delays();
        Some(result)
    }

    /// 起動中か。
    pub fn is_running(&self) -> bool {
        self.0.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    /// 設定の欄ごとの「仮置き」の印の記録。起動中だけ値がある。値は載せない。
    pub fn provisional_record(&self) -> Option<ProvisionalRecord> {
        self.with(|s| s.config.provisional_record())
    }

    fn set(&self, session: Option<RpStubSession>) -> bool {
        match self.0.lock() {
            Ok(mut g) => {
                *g = session;
                true
            }
            Err(_) => false,
        }
    }
}

impl fmt::Debug for RpStubHandle {
    /// 起動中かだけを出し、設定の値・鍵を出さない（SECR-11・SECR-23）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpStubHandle")
            .field("running", &self.is_running())
            .finish()
    }
}

/// RP の stub の構成要素。設定は必須で、既定値を持たない（A-2026-10-28-1）。
pub struct RpStubComponent {
    config: RpStubConfig,
    handle: RpStubHandle,
}

impl RpStubComponent {
    /// 設定を渡して作る。
    pub fn new(config: RpStubConfig) -> Self {
        Self {
            config,
            handle: RpStubHandle::default(),
        }
    }

    /// 共有ハンドル。`Box<dyn Component>` に入れる前に試験が取る。
    pub fn handle(&self) -> RpStubHandle {
        self.handle.clone()
    }

    /// 設定の欄ごとの「仮置き」の印の記録。起動前でも取れる。
    pub fn provisional_record(&self) -> ProvisionalRecord {
        self.config.provisional_record()
    }
}

impl fmt::Debug for RpStubComponent {
    /// 設定の値を出さない（SECR-11・SECR-23）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpStubComponent")
            .field("running", &self.handle.is_running())
            .finish()
    }
}

impl Component for RpStubComponent {
    fn kind(&self) -> ComponentKind {
        ComponentKind::RpStub
    }

    /// 模擬一式を組んでハンドルに置く。既に起動中なら失敗する。
    fn start(&mut self) -> Result<(), HarnessError> {
        let fail = HarnessError::new(HarnessErrorKind::StartFailed, ComponentKind::RpStub);
        if self.handle.is_running() {
            return Err(fail);
        }
        if self
            .handle
            .set(Some(RpStubSession::new(self.config.clone())))
        {
            Ok(())
        } else {
            Err(fail)
        }
    }

    /// ハンドルを空に戻す。何度呼んでも成功する。
    fn stop(&mut self) -> Result<(), HarnessError> {
        if self.handle.set(None) {
            Ok(())
        } else {
            Err(HarnessError::new(
                HarnessErrorKind::StopFailed,
                ComponentKind::RpStub,
            ))
        }
    }
}
