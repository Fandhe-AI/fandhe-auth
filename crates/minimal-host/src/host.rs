//! 最小の組込み先の骨組み（起動と停止の流れだけ。`LIB-5`）。
//!
//! 役割: 組込み先を使わずに本体を試験で動かすための入れ物。呼び出し元は試験だけで、
//! it-harness の `HostComponent` が `start`/`stop` の語で包む。
//! 1 つの値は 1 回だけ起動する（試験ごとに作り直す）。停止は進行中の流れを上限つきで待てる（[`MinimalHost::stop_and_wait`]）。
//!
//! 構築時に設定とポート（[`HostPorts`]）を全て受ける。保存先は型引数で、[`MinimalHost::new`] は空の [`MemoryStore`]、
//! [`MinimalHost::with_store`] は渡された値を持つ。この crate は保存先の契約を要求しない。設定は構築の中で
//! [`AuthConfig::validate`] に通し、拒否されたら値を作らないので起動もできない（`HOST-17`）。保持するのは検査を通った [`ValidConfig`]。
//! 登録も読み込む形は [`MinimalHost::with_registrations`] で、件数だけを持ち、流れの判定には渡さない。
//! 流れは受付の値（[`AcceptedFlow`]）を通し、受け付け中だけ受ける。`ports`・`store` は準備と読み返しの口で、状態を見ない。
//! 模擬 Plugin は起動前にだけ明示的に登録する（`PLG-23`）。
//!
//! 範囲外: 実際の組込み先が起動を止めること（実行は組込み先）。設定の読み込み、流れの判定への設定の値の受け渡し。
//! `validate` の `Ok` が保証しないものは [`ValidConfig`] の doc を見る。
//! 〔仮想〕の合格を確定に数えない（`ACPT-7`）。

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use fandhe_auth_core::auth_config::{AuthConfig, ConfigError, ValidConfig};
use fandhe_auth_core::client_registry::{
    LoadedRegistrations, RegistrationEntry, RegistrationLifetimeLimits, RegistrationLoadError,
    load_registrations,
};
use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{PluginRegisterError, PluginRegistry};

use crate::drain::{Gate, Ticket};
use crate::memory_store::MemoryStore;
use crate::mock_plugin::MockPlugin;
use crate::ports::HostPorts;

/// 組込み先の状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostState {
    /// 構築済みで、まだ流れを受け付けない。
    Built,
    /// 起動済みで、流れを受け付ける。
    Accepting,
    /// 停止中。新しい流れは断り、受け付け済みの流れだけ続く。
    Draining,
    /// 停止済み。再起動はできない。
    Stopped,
}

/// 起動・停止・Plugin の登録・流れの開始の誤り。種別（登録簿の拒否の種別を含む）だけを持ち、値や文字列を載せない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostError {
    /// 起動済みの値に、起動か Plugin の登録をした。
    AlreadyStarted,
    /// 起動前に停止するか、流れを始めようとした。
    NotStarted,
    /// 停止済みの値に、起動か Plugin の登録をしたか、流れを始めようとした。
    Stopped,
    /// 停止中の値に、起動か Plugin の登録をしたか、流れを始めようとした。
    Stopping,
    /// 上限までに進行中の流れが 0 件にならなかった。停止は終わっていない。
    DrainTimedOut,
    /// 登録簿が Plugin の登録を拒否した。
    PluginRejected(PluginRegisterError),
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyStarted => "host already started",
            Self::NotStarted => "host not started",
            Self::Stopped => "host stopped",
            Self::Stopping => "host is stopping",
            Self::DrainTimedOut => "host drain timed out",
            Self::PluginRejected(_) => "host rejected plugin registration",
        })
    }
}

impl std::error::Error for HostError {}

/// 登録も読み込む形の組み立ての拒否。どちらの検査の拒否かを分けて持つ。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostBuildError {
    /// 設定の検査の拒否。
    Config(ConfigError),
    /// 登録の読み込みの拒否。
    Registrations(RegistrationLoadError),
}

impl fmt::Display for HostBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Config(_) => "host rejected config",
            Self::Registrations(_) => "host rejected registrations",
        })
    }
}

impl std::error::Error for HostBuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(e) => Some(e),
            Self::Registrations(e) => Some(e),
        }
    }
}

/// 最小の組込み先（試験専用）。認証・承認の判定を持たない。`S` は保存先の型。
pub struct MinimalHost<S = MemoryStore> {
    gate: Arc<Gate>,
    config: ValidConfig,
    ports: HostPorts,
    store: S,
    registry: PluginRegistry,
    mock_plugins: Vec<MockPlugin>,
    registrations: Option<LoadedRegistrations>,
}

/// 保存先の中身も `Debug` も呼ばず、状態だけを出す（`SECR-11`）。
impl<S> fmt::Debug for MinimalHost<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MinimalHost")
            .field("state", &self.gate.state())
            .finish_non_exhaustive()
    }
}

impl MinimalHost {
    /// 空の [`MemoryStore`] を持つ組込み先を作る。検査は [`MinimalHost::with_store`] と同じ。
    /// 登録を読み込まない組込み先の形で、登録の検査は掛からない。
    ///
    /// # Errors
    /// [`AuthConfig::validate`] の拒否をそのまま返す（項目名と種類だけで、設定の値を持たない）。
    pub fn new(config: &AuthConfig, ports: HostPorts) -> Result<Self, ConfigError> {
        Self::with_store(config, ports, MemoryStore::new())
    }
}

impl<S> MinimalHost<S> {
    /// 設定を検査し、通ったときだけ、渡された保存先を持つ構築済み（`Built`）の組込み先を作る。
    /// 登録は読み込まず、登録の検査は掛からない。
    ///
    /// # Errors
    /// [`AuthConfig::validate`] の拒否をそのまま返す。
    pub fn with_store(
        config: &AuthConfig,
        ports: HostPorts,
        store: S,
    ) -> Result<Self, ConfigError> {
        let config = config.validate()?;
        Ok(Self {
            gate: Arc::new(Gate::new()),
            config,
            ports,
            store,
            registry: PluginRegistry::new(),
            mock_plugins: Vec::new(),
            registrations: None,
        })
    }

    /// 設定と登録の両方を検査し、両方が通ったときだけ、渡された保存先を持つ組込み先を作る。
    ///
    /// # Errors
    /// どちらかの拒否。値を作らないので起動もできない。
    pub fn with_registrations(
        config: &AuthConfig,
        ports: HostPorts,
        store: S,
        limits: RegistrationLifetimeLimits,
        entries: Vec<RegistrationEntry>,
    ) -> Result<Self, HostBuildError> {
        let mut host = Self::with_store(config, ports, store).map_err(HostBuildError::Config)?;
        let loaded = load_registrations(&host.config, limits, entries)
            .map_err(HostBuildError::Registrations)?;
        host.registrations = Some(loaded);
        Ok(host)
    }

    /// 構築時に検査を通った設定。
    #[must_use]
    pub fn config(&self) -> &ValidConfig {
        &self.config
    }

    /// 読み込んだ登録の件数。登録を読み込まない形では `None`。
    #[must_use]
    pub fn registration_count(&self) -> Option<usize> {
        self.registrations.as_ref().map(LoadedRegistrations::len)
    }

    /// 構築時に受けたポート。
    #[must_use]
    pub fn ports(&self) -> &HostPorts {
        &self.ports
    }

    /// 保存先（[`MinimalHost::new`] ではストレージ契約のメモリ実装）。
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// 起動前（`Built`）に模擬 Plugin を登録する。失敗時は登録済みの集合を変えない。
    ///
    /// # Errors
    /// 起動後は `AlreadyStarted`、停止中は `Stopping`、停止後は `Stopped`、登録簿の拒否は `PluginRejected`。
    pub fn register_plugin(&mut self, plugin: MockPlugin) -> Result<(), HostError> {
        self.gate.require_built()?;
        self.registry
            .register(plugin.descriptor())
            .map_err(HostError::PluginRejected)?;
        self.mock_plugins.push(plugin);
        Ok(())
    }

    /// Plugin の登録簿。
    #[must_use]
    pub fn plugins(&self) -> &PluginRegistry {
        &self.registry
    }

    /// 登録済みの模擬 Plugin。未登録なら `None`。
    #[must_use]
    pub fn plugin(&self, id: &PluginId) -> Option<&MockPlugin> {
        self.mock_plugins.iter().find(|p| p.plugin_id() == id)
    }

    /// 今の状態。
    #[must_use]
    pub fn state(&self) -> HostState {
        self.gate.state()
    }

    /// 流れを受け付けるときだけ `true`。
    #[must_use]
    pub fn is_accepting(&self) -> bool {
        self.gate.state() == HostState::Accepting
    }

    /// 進行中の流れ（手放していない [`AcceptedFlow`]）の件数。
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.gate.in_flight()
    }

    /// 受け付け中のときだけ、1 件数えて受付の値を返す。認証・承認の判定ではない。
    ///
    /// # Errors
    /// 起動前は `NotStarted`、停止中は `Stopping`、停止後は `Stopped`。
    pub fn accept(&self) -> Result<AcceptedFlow<&Self>, HostError> {
        let ticket = self.gate.admit()?;
        Ok(AcceptedFlow {
            host: self,
            _ticket: ticket,
        })
    }

    /// [`MinimalHost::accept`] と同じ判定で、組込み先の共有を持つ受付の値を返す（spawn した流れ向け）。
    ///
    /// # Errors
    /// [`MinimalHost::accept`] と同じ。
    pub fn accept_shared(self: &Arc<Self>) -> Result<AcceptedFlow<Arc<Self>>, HostError> {
        let ticket = self.gate.admit()?;
        Ok(AcceptedFlow {
            host: Arc::clone(self),
            _ticket: ticket,
        })
    }

    /// `Built` から `Accepting` へ。失敗時は状態を変えない。
    pub fn start(&mut self) -> Result<(), HostError> {
        self.gate.start()
    }

    /// 新しい受付を閉じる（`Accepting` から `Draining` へ）。停止中・停止済みでは何もせず `Ok`。
    ///
    /// # Errors
    /// 起動前は `NotStarted` で、状態を変えない。
    pub fn begin_stop(&self) -> Result<(), HostError> {
        self.gate.begin_stop()
    }

    /// 受付を閉じ、進行中が 0 件になるまで `limit` まで同期で待って `Stopped` にする。
    ///
    /// - 前提: 非同期の runtime では専用のスレッドで呼ぶ。流れの中から呼ぶと自分を待って時間切れになる。
    /// - 限界: 直接の `store`・`ports` と、流れが複製して持ち出した保存先には、停止後も届く。
    /// - エラー: 起動前は `NotStarted`。時間切れは `DrainTimedOut` で `Draining` のまま（待ち直せる）。
    ///   残る流れの操作は続きうるので、合格に数えない。
    pub fn stop_and_wait(&self, limit: Duration) -> Result<(), HostError> {
        self.gate.stop_and_wait(limit)
    }

    /// 待たない [`MinimalHost::stop_and_wait`]。停止済みからは何もせず `Ok`（冪等）。
    pub fn stop(&mut self) -> Result<(), HostError> {
        self.stop_and_wait(Duration::ZERO)
    }
}

/// 受け付けた流れ 1 件。手放すまで進行中に数え、停止の開始後も本体の呼び出しを続けられる。
///
/// ```
/// # use fandhe_auth_minimal_host::{HostError, MinimalHost};
/// fn use_then_drop(host: &MinimalHost) -> Result<(), HostError> {
///     let flow = host.accept()?;
///     let store = flow.store();
///     std::hint::black_box(store);
///     drop(flow);
///     Ok(())
/// }
/// ```
///
/// 保存先の参照は、受付の値より長く持てない。
///
/// ```compile_fail
/// # use fandhe_auth_minimal_host::{HostError, MinimalHost};
/// fn use_after_drop(host: &MinimalHost) -> Result<(), HostError> {
///     let flow = host.accept()?;
///     let store = flow.store();
///     drop(flow);
///     std::hint::black_box(store);
///     Ok(())
/// }
/// ```
#[must_use = "dropping the value ends the flow"]
pub struct AcceptedFlow<H> {
    // この順で宣言する: 組込み先を先に手放し、件数が 0 になった時点で流れが共有を持たないようにする。
    pub(crate) host: H,
    _ticket: Ticket,
}

impl<H: Deref> Deref for AcceptedFlow<H> {
    type Target = H::Target;

    fn deref(&self) -> &H::Target {
        &self.host
    }
}

/// 組込み先の表示（状態だけ）に委ねる（`SECR-11`）。
impl<H: fmt::Debug> fmt::Debug for AcceptedFlow<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.host, f)
    }
}
