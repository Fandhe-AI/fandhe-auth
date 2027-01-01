//! passkey の E2E ハーネスの枠を置く crate（TASK-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: passkey の登録と認証（`api-passkey.md`・PKEY）の 2 操作を、Chrome・Firefox の WebDriver の
//! 仮想 authenticator で通す E2E の、範囲・構成要素の起動と停止の入口・「仮想は実機に数えない」印の型を 1 か所に置く。
//! 呼び出し元は E2E の試験（試験ビルド）だけ。実体（ブラウザのドライバ・RP 側）は [`E2eComponent`] を実装して置く。
//!
//! handle なしのログインと resident key の登録の手順（`handle_less`。TASK-33 2/8）も置く。
//!
//! 招待の開始の送信の手順（`invite_start`。TASK-246 6/6）も置く。観測だけで、判定は試験側の受付が持つ。
//! その後の登録と完了の送信の手順（`invite_register`。TASK-247 7/8）も置く。同じく観測だけ。
//!
//! 範囲外: 画面の E2E と画面の識別子・適合性試験の suite の起動と実行環境（組込み先の担当。
//! 通常のログイン画面を操作する部品は `TASK-675` の [`conformance_login`] に置く）、Safari と実機（`TASK-784`・`TASK-75`〜`78`）、
//! 結合試験（`TASK-10`。it-harness）、計測と負荷（`TASK-12`）。
//!
//! 依存の向き: どの crate もこの crate に依存しない（LIB-2・LIB-4）。段階 1 のリリースのメンバーではない
//! （LIB-14・LIB-15）。名前・置き場は仮称で、人が確定する。外部依存は `serde_json` だけ（2026-11-20 の利用者の決定。
//! 試験専用の crate に限り直接依存として採用）。
//!
//! 安全: 検証を外す意味の分岐・feature は作らない（DPOL-30〜32）。誤りの値に秘密値・URL・パスを載せない
//! （SECR-11・SECR-23）。仮想 authenticator の合格を実機・Safari の合格に数えない（ACPT-7・ACPT-8）。
//!
//! 実体: ブラウザのドライバ（chromedriver・geckodriver）の起動・停止と登録・認証 1 件の手順は、ドライバを新しい
//! プロセスグループで起動して配下のブラウザごと止めるため unix に限る（`cfg(unix)`）。結果は〔仮想〕で、
//! サーバー側の検証と RP 側の実体は `TASK-716` 待ち。実行の記録はブラウザの版を検査した主番号の数値だけで持つ（形式と構成の下書きは `docs/harness/e2e.md`）。

#![forbid(unsafe_code)]

#[cfg(unix)]
pub mod authentication;
pub mod browser;
#[cfg(unix)]
pub mod chrome;
pub mod component;
#[cfg(unix)]
pub mod conformance_login;
#[cfg(unix)]
pub mod conformance_modules;
#[cfg(unix)]
pub mod driver_process;
#[cfg(unix)]
pub mod firefox;
#[cfg(unix)]
pub mod handle_less;
pub mod harness;
#[cfg(unix)]
pub mod invite_register;
#[cfg(unix)]
pub mod invite_start;
pub mod record;
#[cfg(unix)]
pub mod registration;
pub mod scope;
pub mod virtual_authenticator;
pub mod webauthn_error;
pub mod webdriver;

#[cfg(unix)]
pub use authentication::{AuthenticationOutcome, authenticate_once};
pub use browser::{AuthenticatorKind, Browser, Evidence};
#[cfg(unix)]
pub use chrome::{ChromeDriverComponent, ChromeDriverConfig, ChromeHandle};
pub use component::{E2eComponent, E2eComponentKind};
#[cfg(unix)]
pub use conformance_login::{
    AllowedOrigins, CallbackMatcher, LoginAction, LoginOutcome, LoginPlan, LoginSelectors,
    LoginTarget, login_once,
};
#[cfg(unix)]
pub use conformance_modules::{
    MAX_MODULES, MAX_STEPS, MODULE_RECORD_FORMAT, ModuleOutcome, ModuleRunRecord, StepSupply,
    TargetKind, run_modules,
};
#[cfg(unix)]
pub use driver_process::DriverHandle;
#[cfg(unix)]
pub use firefox::{FirefoxHandle, GeckoDriverComponent, GeckoDriverConfig};
#[cfg(unix)]
pub use handle_less::{
    HandleLessDiagnostics, HandleLessOutcome, Mediation, ResidentKeyRequirement,
    authenticate_handle_less_once, diagnose_once, register_resident_once,
};
pub use harness::{E2eConfig, E2eError, E2eErrorKind, E2eHarness, RunningE2e};
#[cfg(unix)]
pub use invite_register::{
    InvitedRegistrationOutcome, RegisterFinishObservation, register_invited_once,
};
#[cfg(unix)]
pub use invite_start::{InviteStartObservation, post_invite_start_once};
pub use record::{BrowserVersion, E2eRunRecord, MAX_RUNS, RECORD_FORMAT, RecordError, RunResult};
#[cfg(unix)]
pub use registration::{RegistrationErrorName, RegistrationOutcome, register_once};
pub use scope::PasskeyOperation;
pub use virtual_authenticator::{Protocol, Transport, VirtualAuthenticatorOptions};
pub use webauthn_error::WebAuthnErrorName;
pub use webdriver::{
    AuthenticatorId, CredentialRef, CredentialSummary, CurrentUrl, ElementRef, WebDriverClient,
    WebDriverSession, WindowHandle,
};
