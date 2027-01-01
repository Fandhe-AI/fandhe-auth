//! 設定の型と既定値の骨組み（TASK-726 の 1/10。`HOST-17`〜`HOST-20`）。
//!
//! 本体は設定の既定値と、緩めてはいけない境界・関係式を持つ。組込み先が起動時に検査関数
//! （仮称 [`AuthConfig::validate`]）を呼ぶ。実際の値の保持と読み込み（環境変数・ファイル）は組込み先の担当で、本体は行わない
//! （`HOST-17`・`HOST-22`・`A-2026-10-30-6`・`D-2026-10-30-1`・`LIB-1`）。
//! 本体に置く数値は、出典が本体の各領域の ID を持つものだけ（`HOST-17` の線引き）。想定する最大の分断の長さ B は
//! 組込み先の値で複製しない（`HOST-19`）。組込み先や RP の側の値と未決の値（`RVPG-62` の周期と有効期間・
//! `PLG-4`・`AUDB-23` の期限・RP の受理側の許容）と、組込み先の値の `IDLK-22` の期限は、既定値を置かず未設定（`None`）で表し、
//! 未設定のまま検査に渡れば拒否される。
//! 自社の発行者（`provider_issuer`。`DPOL-48`）だけは、未設定でも検査を通る（Provider を使わない組込み先がある）。
//!
//! この型の値は検証前のデータで、境界の合格を意味しない。秘密値は持たず、接続 ID などの参照で表して
//! `SecretProvider`（仮称）が解決する。この型に秘密の欄を足さない（`HOST-20`）。
//! 名前（`AuthConfig`・各欄）・置き場（`fandhe-auth-core` の `auth_config` module）・時間の表し方
//! （`std::time::Duration`）は仮称・〔提案〕で、人の確認待ち（spec に定めが無い）。根拠の行は検討中のものを含み、
//! この型があることは各行を満たしたことを意味しない（`ACPT-7`）。
//!
//! 境界と関係式を持つ全項目の一覧（`HOST-18`）は `docs/records/task-726-config-items.md`。使い方は `docs/records/task-726-usage.md`。
//! 初期値の照合（`HOST-19`）は `docs/records/` の TASK-726 の `-checks` の記録の 13 章。
//! 秘密の欄が無いことの走査（`HOST-20`）は `tests/config_secret_field_scan.rs`。
//! ```
//! use std::time::Duration;
//! use fandhe_auth_core::auth_config::AuthConfig;
//!
//! let c = AuthConfig::new().with_max_partition(Duration::from_secs(60));
//! assert_eq!(c.max_partition(), Some(Duration::from_secs(60)));
//! assert_eq!(c.first_passkey_grant_ttl(), None);
//! ```
//! 欄は非公開で構造体リテラルから作れない。次の `compile_fail` は 37 欄すべてを書き、落ちる理由を欄の非公開（E0451）
//! だけにしてある。ただし誤りの番号は照合されず、別の理由の誤りでも通る弱い確認なので、欄の名前・型を変えたらこの例も直す。
//! ```compile_fail
//! use fandhe_auth_core::auth_config::AuthConfig;
//!
//! let _ = AuthConfig {
//!     notice_retry_cutoff: std::time::Duration::ZERO,
//!     change_feed_retention: std::time::Duration::ZERO,
//!     max_partition: None,
//!     first_passkey_grant_ttl: None,
//!     status_probe_interval: None,
//!     status_snapshot_max_age: None,
//!     external_login_flow_ttl: None,
//!     outbox_lease: None,
//!     delivered_code_length: 6,
//!     delivered_code_alphabet: String::new(),
//!     logout_token_lifetime: std::time::Duration::ZERO,
//!     logout_receiver_clock_skew: std::time::Duration::ZERO,
//!     session_absolute_lifetime: std::time::Duration::ZERO,
//!     session_idle_timeout: std::time::Duration::ZERO,
//!     session_touch_interval: std::time::Duration::ZERO,
//!     reauth_window: std::time::Duration::ZERO,
//!     passkey_state_ttl: std::time::Duration::ZERO,
//!     pending_authz_ttl: std::time::Duration::ZERO,
//!     clock_skew: std::time::Duration::ZERO,
//!     rp_iat_future_tolerance: None,
//!     pending_authz_capacity: 1,
//!     authz_requests_per_source: 1,
//!     delivered_code_max_failures: 1,
//!     session_country_retention: std::time::Duration::ZERO,
//!     auth_code_ttl: std::time::Duration::ZERO,
//!     client_assertion_max_lifetime: None,
//!     rp_jwks_max_stale: std::time::Duration::ZERO,
//!     delivered_code_ttl: std::time::Duration::ZERO,
//!     device_code_expires_in: std::time::Duration::ZERO,
//!     device_poll_interval: std::time::Duration::ZERO,
//!     api_key_default_lifetime: std::time::Duration::ZERO,
//!     api_key_max_lifetime: std::time::Duration::ZERO,
//!     phone_only_invitation: fandhe_auth_core::db_contract::PhoneOnlyInvitation::Reject,
//!     ledger_mark_interval: std::time::Duration::ZERO,
//!     invitation_ttl: std::time::Duration::ZERO,
//!     outbound_timeout: std::time::Duration::ZERO,
//!     issuance_transfer_wait: std::time::Duration::ZERO,
//!     provider_issuer: None,
//! };
//! ```
//! 検査を通った [`ValidConfig`] は [`AuthConfig::validate`] でしか作れない（`HOST-17`）。
//! ```
//! use std::time::Duration;
//! use fandhe_auth_core::auth_config::{AuthConfig, ValidConfig};
//!
//! let minute = Duration::from_secs(60);
//! let config = AuthConfig::new()
//!     .with_max_partition(minute)
//!     .with_first_passkey_grant_ttl(minute * 10)
//!     .with_status_probe_interval(minute)
//!     .with_status_snapshot_max_age(minute * 2)
//!     .with_external_login_flow_ttl(minute * 5)
//!     .with_outbox_lease(minute)
//!     .with_rp_iat_future_tolerance(minute)
//!     .with_client_assertion_max_lifetime(minute)
//!     .with_provider_issuer("https://issuer.example.test");
//! let valid: ValidConfig = config.validate().expect("all items are set");
//! assert_eq!(valid.config(), &config);
//! assert!(AuthConfig::new().validate().is_err());
//! ```
//! ```compile_fail
//! use fandhe_auth_core::auth_config::{AuthConfig, ValidConfig};
//!
//! let _ = ValidConfig { config: AuthConfig::new() };
//! ```
//! ```compile_fail
//! use fandhe_auth_core::auth_config::ValidConfig;
//!
//! let _ = ValidConfig::default();
//! ```

mod limit_rules;
mod time_rules;
mod validate;

use std::time::Duration;

use crate::api_key::{API_KEY_LIFETIME_LIMIT, DEFAULT_API_KEY_LIFETIME};
use crate::clock_offset::TSkew;
use crate::db_contract::PhoneOnlyInvitation;
use crate::issuer::IssuerSetting;

pub use validate::{ConfigError, ConfigErrorKind, ValidConfig};

/// 再送の打ち切り R と変更のフィードの保持期間 F の既定値（7 日）。
/// 出典は `RVPG-30` の 2026-10-30 の追記（`D-2026-10-27-3`・`D-2026-10-27-4`・`A-2026-10-30-6`）。
const DEFAULT_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// メール・SMS で届けるコードの長さの既定値（6 桁）。出典は `AMTH-8` の 2026-12-19 の追記と `LIFE-63`
/// （`D-2026-12-19-5` の (3)(c)）。受ける範囲（6〜10）は `CodeFormat::from_config` が検査する。
const DEFAULT_DELIVERED_CODE_LENGTH: u8 = 6;

/// 届けるコードの文字集合の既定値（数字だけ。同上）。
const DEFAULT_DELIVERED_CODE_ALPHABET: &str = "0123456789";

/// `logout_token` の `exp − iat` の既定値で、上限でもある（120 秒。`RVPG-9`・`D-2026-10-17-48`）。
///
/// 初期値で、要件の値として確かめたものではない。本番の開始から 3 か月の後に見直し、
/// 受け手の時計のずれの許容幅との関係式（期限 ≥ 許容幅 × 2）も同時に見直す（`D-2026-12-08-8`）。
pub(crate) const DEFAULT_LOGOUT_TOKEN_LIFETIME: Duration = Duration::from_secs(120);

const _: () =
    assert!(DEFAULT_LOGOUT_TOKEN_LIFETIME.as_secs() * 1_000 >= 2 * TSkew::INITIAL.as_millis());

/// 認証セッションの絶対期限の長さ S_max の既定値で、今は上限でもある（24 時間。`SESS-18`・`D-2026-12-08-3`）。
/// 行を作る関数（`SessionRecord::at_login`）も同じ定数で上限を確かめる。
///
/// 初期値で、要件の値として確かめたものではない。本番の開始から 3 か月の後に、人のセキュリティレビューを経て
/// 見直す（`D-2026-12-03-16`）。
pub(crate) const DEFAULT_SESSION_ABSOLUTE_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

// 次の 6 つは初期値で、要件の値として確かめたものではない。今は上限でもある（締める側だけを受ける）。
/// 無操作の期限（`SESS-19`）。行を作る関数（`SessionRecord::at_login`）も同じ定数で上限を確かめる。
pub(crate) const DEFAULT_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// 最後の操作の時刻の更新の間引き T_touch（`SESS-20`）。
pub(crate) const DEFAULT_SESSION_TOUCH_INTERVAL: Duration = Duration::from_secs(60);
/// 重要な操作の再認証の窓 W（`SESS-39`・`SESS-47`）。
pub(crate) const DEFAULT_REAUTH_WINDOW: Duration = Duration::from_secs(5 * 60);
/// passkey の state の有効期間（`PKEY-12`）。
const DEFAULT_PASSKEY_STATE_TTL: Duration = Duration::from_secs(5 * 60);
/// 保留した認可要求の有効期間 T（`OPRV-24`）。
const DEFAULT_PENDING_AUTHZ_TTL: Duration = Duration::from_secs(10 * 60);
/// 時計のずれの許容 T_skew（`CLM-20`）。
const DEFAULT_CLOCK_SKEW: Duration = Duration::from_millis(TSkew::INITIAL.as_millis());

// 次の 3 つは初期値で、要件の値として確かめたものではない。今は上限でもある（下げる側だけを受ける）。
/// 保留した認可要求の件数の上限（全体。`OPRV-24`・`D-2026-12-23-3` の (3)(e)）。
const DEFAULT_PENDING_AUTHZ_CAPACITY: u32 = 60_000;
/// 認可要求の送信元ごとの上限（`OPRV-24`・`THRT-30`・`D-2026-12-23-3` の (3)(e)）。
const DEFAULT_AUTHZ_REQUESTS_PER_SOURCE: u32 = 1_000;
/// 届けるコード 1 つを無効にする失敗の回数（`AMTH-9`・`LIFE-63`）。
const DEFAULT_DELIVERED_CODE_MAX_FAILURES: u32 = 5;

// 次の 6 つは初期値で、要件の値として確かめたものではない。
/// セッションの国の保持期間。上限でもある（`UISF-9`・`UISF-39`・`D-2026-12-08-5` の (3)(e)）。
const DEFAULT_SESSION_COUNTRY_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// 認可コードの有効期間。上限でもある（`OPRV-36`・`D-2026-12-08-3` の (3)(g)）。
const DEFAULT_AUTH_CODE_TTL: Duration = Duration::from_secs(60);
/// 自社 RP の鍵の取得に失敗した間、鍵を使い続ける上限。上限でもある（`OCL-34`・`D-2026-12-09-2` の (3)(V-09)）。
const DEFAULT_RP_JWKS_MAX_STALE: Duration = Duration::from_secs(60 * 60);
/// 届けるコードの期限。上限でもある（`AMTH-9`・`LIFE-63`・`D-2026-12-19-5` の (3)(c)）。
pub(crate) const DEFAULT_DELIVERED_CODE_TTL: Duration = Duration::from_secs(10 * 60);
/// 端末認可の `expires_in`。上限でもある（`DGRT-21`・`D-2026-12-08-4` の (3)(d)）。
const DEFAULT_DEVICE_CODE_EXPIRES_IN: Duration = Duration::from_secs(600);
/// 端末認可の `interval`。下限でもある（同上）。
const DEFAULT_DEVICE_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// 新しい本人への招待の有効期間の既定値（24 時間。`LIFE-17`）。再招待と bootstrap には使わない。
pub(crate) const DEFAULT_INVITATION_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// 同じ有効期間の上限（7 日。ちょうどは受ける）。既定値より長い側も受ける（`D-2026-12-28-1` の (3)(l)）。
pub(crate) const MAX_INVITATION_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// 外向き通信 1 回の打ち切り時間の既定値（10 秒。`D-2026-12-28-2`）。
const DEFAULT_OUTBOUND_TIMEOUT: Duration = Duration::from_secs(10);
/// 同じ時間の上限（30 秒。ちょうどは受ける。同上）。
pub(crate) const MAX_OUTBOUND_TIMEOUT: Duration = Duration::from_secs(30);
/// 発行の記録の転送の完了を待つ上限の既定値（`AAUD-11`。値は仮で人の確認待ち）。
const DEFAULT_ISSUANCE_TRANSFER_WAIT: Duration = Duration::from_secs(5);
/// 同じ時間の下限と上限（ちょうどは受ける）。
pub(crate) const MIN_ISSUANCE_TRANSFER_WAIT: Duration = Duration::from_secs(1);
pub(crate) const MAX_ISSUANCE_TRANSFER_WAIT: Duration = Duration::from_secs(30);

/// 台帳の印の周期の既定値で、今は上限でもある（1 分。`AUDB-70`・`D-2026-10-17-25` の (2)）。
///
/// 初期値で、本番の開始から 3 か月の後に見直す。
const DEFAULT_LEDGER_MARK_INTERVAL: Duration = Duration::from_secs(60);

/// 本体の設定（仮称）。組込み先が起動時に値を入れ、[`AuthConfig::validate`] で検査する。
///
/// 欄は非公開で、`#[non_exhaustive]` は付けない（`LIB-22` が付けない型に求める理由）。
/// 構造体リテラルで作れないため、欄を足しても組込み先の作り方は壊れない。
/// 未設定の欄は `None` で、既定値・`new`・`Default` のどれも埋めない（fail-closed）。
/// 検査だけがあり、値を使う処理が未実装の欄がある。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthConfig {
    notice_retry_cutoff: Duration,
    change_feed_retention: Duration,
    max_partition: Option<Duration>,
    first_passkey_grant_ttl: Option<Duration>,
    status_probe_interval: Option<Duration>,
    status_snapshot_max_age: Option<Duration>,
    external_login_flow_ttl: Option<Duration>,
    outbox_lease: Option<Duration>,
    delivered_code_length: u8,
    delivered_code_alphabet: String,
    logout_token_lifetime: Duration,
    logout_receiver_clock_skew: Duration,
    session_absolute_lifetime: Duration,
    session_idle_timeout: Duration,
    session_touch_interval: Duration,
    reauth_window: Duration,
    passkey_state_ttl: Duration,
    pending_authz_ttl: Duration,
    clock_skew: Duration,
    rp_iat_future_tolerance: Option<Duration>,
    pending_authz_capacity: u32,
    authz_requests_per_source: u32,
    delivered_code_max_failures: u32,
    session_country_retention: Duration,
    auth_code_ttl: Duration,
    client_assertion_max_lifetime: Option<Duration>,
    rp_jwks_max_stale: Duration,
    delivered_code_ttl: Duration,
    device_code_expires_in: Duration,
    device_poll_interval: Duration,
    api_key_default_lifetime: Duration,
    api_key_max_lifetime: Duration,
    phone_only_invitation: PhoneOnlyInvitation,
    ledger_mark_interval: Duration,
    invitation_ttl: Duration,
    outbound_timeout: Duration,
    issuance_transfer_wait: Duration,
    provider_issuer: Option<IssuerSetting>,
}

impl AuthConfig {
    /// 既定値の設定を返す。R・F は 7 日、コードは 6 桁の数字、`logout_token` の期限は 120 秒、受け手の許容幅は
    /// T_skew の初期値、認証セッションの絶対期限は 24 時間、無操作の期限は 1 時間、T_touch は 1 分、再認証の窓と
    /// passkey の state は 5 分、保留の認可要求は 10 分、時計のずれの許容は T_skew の初期値。件数は保留の認可要求が
    /// 60,000、送信元ごとが 1,000、コードの失敗が 5 回。国の保持は 30 日、認可コードは 60 秒、RP の鍵の継続利用は
    /// 1 時間、届けるコードは 10 分、端末認可の期限と間隔は 600 秒と 5 秒、API Key は 30 日と 366 日、台帳の印の周期は 1 分。
    /// 新しい本人への招待の有効期間は 24 時間。外向き通信の打ち切りは 10 秒。電話番号だけの招待は拒否。他の 9 欄は未設定
    /// （`RVPG-30`・`HOST-19`・`IDLK-22`・`RVPG-62`・`PLG-4`・`AUDB-23`・`CLM-20`・`OCL-25`・`DPOL-48`）。
    /// 未設定の欄のうち `provider_issuer` だけは、[`AuthConfig::validate`] が未設定を通す。
    #[must_use]
    pub fn new() -> Self {
        Self {
            notice_retry_cutoff: DEFAULT_RETENTION,
            change_feed_retention: DEFAULT_RETENTION,
            max_partition: None,
            first_passkey_grant_ttl: None,
            status_probe_interval: None,
            status_snapshot_max_age: None,
            external_login_flow_ttl: None,
            outbox_lease: None,
            delivered_code_length: DEFAULT_DELIVERED_CODE_LENGTH,
            delivered_code_alphabet: DEFAULT_DELIVERED_CODE_ALPHABET.to_owned(),
            logout_token_lifetime: DEFAULT_LOGOUT_TOKEN_LIFETIME,
            logout_receiver_clock_skew: Duration::from_millis(TSkew::INITIAL.as_millis()),
            session_absolute_lifetime: DEFAULT_SESSION_ABSOLUTE_LIFETIME,
            session_idle_timeout: DEFAULT_SESSION_IDLE_TIMEOUT,
            session_touch_interval: DEFAULT_SESSION_TOUCH_INTERVAL,
            reauth_window: DEFAULT_REAUTH_WINDOW,
            passkey_state_ttl: DEFAULT_PASSKEY_STATE_TTL,
            pending_authz_ttl: DEFAULT_PENDING_AUTHZ_TTL,
            clock_skew: DEFAULT_CLOCK_SKEW,
            rp_iat_future_tolerance: None,
            pending_authz_capacity: DEFAULT_PENDING_AUTHZ_CAPACITY,
            authz_requests_per_source: DEFAULT_AUTHZ_REQUESTS_PER_SOURCE,
            delivered_code_max_failures: DEFAULT_DELIVERED_CODE_MAX_FAILURES,
            session_country_retention: DEFAULT_SESSION_COUNTRY_RETENTION,
            auth_code_ttl: DEFAULT_AUTH_CODE_TTL,
            client_assertion_max_lifetime: None,
            rp_jwks_max_stale: DEFAULT_RP_JWKS_MAX_STALE,
            delivered_code_ttl: DEFAULT_DELIVERED_CODE_TTL,
            device_code_expires_in: DEFAULT_DEVICE_CODE_EXPIRES_IN,
            device_poll_interval: DEFAULT_DEVICE_POLL_INTERVAL,
            api_key_default_lifetime: DEFAULT_API_KEY_LIFETIME,
            api_key_max_lifetime: API_KEY_LIFETIME_LIMIT,
            phone_only_invitation: PhoneOnlyInvitation::Reject,
            ledger_mark_interval: DEFAULT_LEDGER_MARK_INTERVAL,
            invitation_ttl: DEFAULT_INVITATION_TTL,
            outbound_timeout: DEFAULT_OUTBOUND_TIMEOUT,
            issuance_transfer_wait: DEFAULT_ISSUANCE_TRANSFER_WAIT,
            provider_issuer: None,
        }
    }

    /// 自社の Provider の発行者の識別子 `iss`（`DPOL-48`）を設定する。外部 IdP の issuer ではない。既定値は無い。
    ///
    /// - 形は https で末尾 `/` なし。この関数では拒否せず、[`AuthConfig::validate`] が不正な形（空文字を含む）を拒否する。
    /// - 未設定は `validate` を通る（Provider を使わない場合は設定しない）。未設定の拒否は発行者を使う側が持つ約束で、
    ///   発行・検証への結線はまだ無い。Provider を使う組込み先は [`AuthConfig::provider_issuer`] が `Some` かを自分でも確かめる。
    /// - 秘密を渡さない。`AuthConfig` と [`ValidConfig`] の `Debug` はこの値を出さない（[`AuthConfig::provider_issuer`] は返す）。
    /// - 名前は仮称で人の確認待ち。
    #[must_use]
    pub fn with_provider_issuer(mut self, value: impl Into<String>) -> Self {
        self.provider_issuer = Some(IssuerSetting::new(value.into()));
        self
    }

    /// 電話番号だけの招待を許すかを設定する。既定は拒否（`D-2026-12-27-2` の (3)(e)）。
    ///
    /// `Allow` は SMS の確認コードを有効にすることではない（`AMTH-28`〜`AMTH-32`）。
    /// SMS を使わない構成で許すと、招待された本人は復旧できない。
    #[must_use]
    pub fn with_phone_only_invitation(mut self, value: PhoneOnlyInvitation) -> Self {
        self.phone_only_invitation = value;
        self
    }

    /// 新しい本人への招待の有効期間（`LIFE-17`）を設定する。既定は 24 時間、上限は 7 日。
    ///
    /// - この関数では拒否しない。7 日を超える値と、ミリ秒で 0 になる値は [`AuthConfig::validate`] が拒否する。
    /// - 再招待と bootstrap には使わない。
    /// - 延ばすほど、招待の値が漏れたときに使える期間が広がる（管理者の招待も同じ上限）。
    #[must_use]
    pub fn with_invitation_ttl(mut self, value: Duration) -> Self {
        self.invitation_ttl = value;
        self
    }

    /// 新しい本人への招待の有効期間（[`AuthConfig::with_invitation_ttl`]）。
    #[must_use]
    pub fn invitation_ttl(&self) -> Duration {
        self.invitation_ttl
    }

    /// 外向き通信 1 回の打ち切り時間（`HOST-7`）を設定する。既定は 10 秒、上限は 30 秒。名前は仮称で人の確認待ち。
    ///
    /// - 本体はタイマーを持たない（`LIB-2`）。組込み先が [`OutboundHttp`](crate::outbound_http::OutboundHttp) の実装へ渡さないと効かない。
    /// - 失効の通知の送出と公開鍵（JWKS）の取得には当てない。そちらは固定の
    ///   [`NOTICE_AND_JWKS_TIMEOUT`](crate::outbound_http::NOTICE_AND_JWKS_TIMEOUT)。
    /// - この関数では拒否しない。30 秒を超える値と、ミリ秒で 0 になる値は [`AuthConfig::validate`] が拒否する。
    /// - `outbox_lease` が、この値と 2 秒の長い方以下の設定も拒否する（項目名は `outbox_lease`。2 秒の側は利用者の答え。2026-12-28。仕様への記録は次の回）。
    /// - SAML のメタデータの取得は、この値に従う（利用者の答え。2026-12-29）。
    #[must_use]
    pub fn with_outbound_timeout(mut self, value: Duration) -> Self {
        self.outbound_timeout = value;
        self
    }

    /// 外向き通信 1 回の打ち切り時間（[`AuthConfig::with_outbound_timeout`]）。
    /// 失効の通知の送出と公開鍵（JWKS）の取得には使わない。
    ///
    /// ここは検査の前の値も返す。実装へ渡す値は [`ValidConfig::config`] から取る。
    #[must_use]
    pub fn outbound_timeout(&self) -> Duration {
        self.outbound_timeout
    }

    /// 発行の記録が保存先に届くのを待つ上限（`AAUD-11`）を設定する。既定は 5 秒、範囲は 1〜30 秒。名前は仮称で人の確認待ち。
    ///
    /// - 読むのは転送の完了を待つ実装だけ。本体はタイマーを持たず（`LIB-2`）、別の方式の組込み先には効かない。
    /// - この関数では拒否しない。範囲の外（0 を含む）は [`AuthConfig::validate`] が拒否する。
    /// - この上限を使う実装の `Unknown` は commit 済みかもしれない。呼び出し元は渡したトークンを捨て、端末へ返さない。
    ///   同じコード・refresh で呼び直すと再提示になり、系列（登録が持ち主なら登録も）が失効する。
    ///   呼び直さない場合、使われない refresh は期限か失効まで DB に残る。
    #[must_use]
    pub fn with_issuance_transfer_wait(mut self, value: Duration) -> Self {
        self.issuance_transfer_wait = value;
        self
    }

    /// 発行の記録の転送を待つ上限（[`AuthConfig::with_issuance_transfer_wait`]）。
    ///
    /// ここは検査の前の値も返す。実装へ渡す値は [`ValidConfig::config`] から取る。
    #[must_use]
    pub fn issuance_transfer_wait(&self) -> Duration {
        self.issuance_transfer_wait
    }

    /// 再送の打ち切りの時間 R を設定する（`RVPG-30`）。長くすると識別子を持つ期間も延びる（`D-2026-12-08-7`）。
    #[must_use]
    pub fn with_notice_retry_cutoff(mut self, value: Duration) -> Self {
        self.notice_retry_cutoff = value;
        self
    }

    /// 変更のフィードの保持期間 F を設定する（`RVPG-30`）。長くすると識別子を持つ期間も延びる（`D-2026-12-08-7`）。
    #[must_use]
    pub fn with_change_feed_retention(mut self, value: Duration) -> Self {
        self.change_feed_retention = value;
        self
    }

    /// 想定する最大の分断の長さ B（組込み先の値。`HOST-19`）を設定する。
    #[must_use]
    pub fn with_max_partition(mut self, value: Duration) -> Self {
        self.max_partition = Some(value);
        self
    }

    /// 最初の passkey の登録の許可の期限（`IDLK-22`）を設定する。
    /// 既定値は無く、未設定は検査が拒否する。5 分未満・1 時間超（両端ちょうどは受ける）と、
    /// passkey の state の有効期間（`passkey_state_ttl`）より短い値も拒否する。
    #[must_use]
    pub fn with_first_passkey_grant_ttl(mut self, value: Duration) -> Self {
        self.first_passkey_grant_ttl = Some(value);
        self
    }

    /// 観測の写しの確認の周期（`RVPG-62`）を設定する。
    #[must_use]
    pub fn with_status_probe_interval(mut self, value: Duration) -> Self {
        self.status_probe_interval = Some(value);
        self
    }

    /// 観測の写しの有効期間（`RVPG-62`）を設定する。
    #[must_use]
    pub fn with_status_snapshot_max_age(mut self, value: Duration) -> Self {
        self.status_snapshot_max_age = Some(value);
        self
    }

    /// 外部ログインの進行中の状態の期限の長さ（`PLG-4`）を設定する。既定値は無く、15 分を超える値は検査で拒否される（15 分ちょうどは受ける）。
    #[must_use]
    pub fn with_external_login_flow_ttl(mut self, value: Duration) -> Self {
        self.external_login_flow_ttl = Some(value);
        self
    }

    /// outbox の貸出の期限の長さ（`AUDB-22`・`AUDB-23`）を設定する。値は組込み先が設定で渡し、既定値は無い
    /// （可用性の目標と失効の伝播の条件から決める。`HOST-17`・`HOST-19`）。
    /// [`AuthConfig::outbound_timeout`] と 2 秒の長い方より長くないと検査で拒否される（2 秒の側は利用者の答え。2026-12-28。仕様への記録は次の回）。
    #[must_use]
    pub fn with_outbox_lease(mut self, value: Duration) -> Self {
        self.outbox_lease = Some(value);
        self
    }

    /// 届けるコードの長さを設定する（`AMTH-8`・`LIFE-63`）。6〜10 の外は検査で拒否される。
    #[must_use]
    pub fn with_delivered_code_length(mut self, value: u8) -> Self {
        self.delivered_code_length = value;
        self
    }

    /// 届けるコードの文字集合の指定を設定する（`AMTH-8`）。数字（`0123456789`）以外は検査で拒否される。
    /// 組込み先が渡す生の指定で、秘密値ではない。
    #[must_use]
    pub fn with_delivered_code_alphabet(mut self, value: impl Into<String>) -> Self {
        self.delivered_code_alphabet = value.into();
        self
    }

    /// `logout_token` の `exp − iat` を設定する（`RVPG-9`）。
    /// 120 秒超・秒未満の端数・許容幅の 2 倍未満は検査で拒否される。
    #[must_use]
    pub fn with_logout_token_lifetime(mut self, value: Duration) -> Self {
        self.logout_token_lifetime = value;
        self
    }

    /// `logout_token` の受け手の時計のずれの許容幅を設定する（`RVPG-9`・`CLM-20`）。
    /// T_skew の初期値より短い値と、2 倍が期限を超える値は検査で拒否される。本体の検証の判定には使わない。
    #[must_use]
    pub fn with_logout_receiver_clock_skew(mut self, value: Duration) -> Self {
        self.logout_receiver_clock_skew = value;
        self
    }

    /// 認証セッションの絶対期限の長さ S_max を設定する（`SESS-18`）。
    ///
    /// - この関数では拒否しない。24 時間を超える値と、ミリ秒で 0 になる値は [`AuthConfig::validate`] が拒否する。
    /// - 変更は、変更の後に作るセッションだけに当たる（`SESS-24`）。
    /// - 組込み先の値はこの設定で受け、本体には複製しない（`HOST-19`）。
    /// - 組込み先の ID は引かず、`SESS-18`・`SESS-24` で引く。
    /// - 組込み先が別に持つ値との一致は、本体では検査しない。
    #[must_use]
    pub fn with_session_absolute_lifetime(mut self, value: Duration) -> Self {
        self.session_absolute_lifetime = value;
        self
    }

    /// 無操作の期限（`SESS-19`）を設定する。1 時間を超える値と T_touch 以下の値は検査で拒否される。
    ///
    /// - 値は行を作るときに行へ書き、判定は行の値で行う。変更は後に作るセッションだけに当たる（`SESS-24`）。
    /// - 短くしても既にあるセッションにはすぐ効かない。急ぐときは失効を使う。
    /// - 行の値の期限が切れた行を拒む操作は、各 store の契約が定める（復旧の開始と完了などは、まだ見ない。#8096）。
    #[must_use]
    pub fn with_session_idle_timeout(mut self, value: Duration) -> Self {
        self.session_idle_timeout = value;
        self
    }

    /// 最後の操作の時刻の更新の間引き T_touch（`SESS-20`）を設定する。上限は 1 分。
    #[must_use]
    pub fn with_session_touch_interval(mut self, value: Duration) -> Self {
        self.session_touch_interval = value;
        self
    }

    /// 台帳の印を追記する周期（`AUDB-70`・`ORST-21`）を設定する。上限は 1 分。
    ///
    /// 本体は周期を回さない。周期ごとに印を追記するのは組込み先の担当だが、追記の公開の入口はまだ無く、
    /// この値を設定しても印は追記されない。
    #[must_use]
    pub fn with_ledger_mark_interval(mut self, value: Duration) -> Self {
        self.ledger_mark_interval = value;
        self
    }

    /// 重要な操作の再認証の窓 W を設定する。承認の窓と同じ 1 つの値（`SESS-39`・`SESS-47`）。上限は 5 分。
    ///
    /// 窓は `auth_time` からの経過で測る。1 ms 未満と 5 分超は起動時の検査で拒否する。
    #[must_use]
    pub fn with_reauth_window(mut self, value: Duration) -> Self {
        self.reauth_window = value;
        self
    }

    /// passkey の state の有効期間（4 種で同じ値。`PKEY-12`）を設定する。`options.timeout` もここから出す予定（`PKEY-12`）。
    /// 上限は 5 分。5 分より締めると WebAuthn の推奨範囲の外になる（`D-2026-12-09-2` の (3)(V-06)）。
    #[must_use]
    pub fn with_passkey_state_ttl(mut self, value: Duration) -> Self {
        self.passkey_state_ttl = value;
        self
    }

    /// 保留した認可要求の有効期間 T（`OPRV-24`）を設定する。上限は 10 分で、passkey の state より短くできない。
    #[must_use]
    pub fn with_pending_authz_ttl(mut self, value: Duration) -> Self {
        self.pending_authz_ttl = value;
        self
    }

    /// 時計のずれの許容 T_skew（`CLM-20`）を設定する。初期値を超える値は検査で拒否される。
    /// 警報の閾値はこの半分（`AVLB-31`）。
    #[must_use]
    pub fn with_clock_skew(mut self, value: Duration) -> Self {
        self.clock_skew = value;
        self
    }

    /// RP の受理側の `iat` の未来側の許容（`CLM-20`。RP の側の値で `HOST-19`）を設定する。T_skew より短い値と、300 秒を超える値は
    /// 検査で拒否される（300 秒ちょうどは受ける。`PLG-10`）。
    #[must_use]
    pub fn with_rp_iat_future_tolerance(mut self, value: Duration) -> Self {
        self.rp_iat_future_tolerance = Some(value);
        self
    }

    /// 保留した認可要求の件数の上限（全体。`OPRV-24`）を設定する。期限切れで未掃除の行を含む保存済みの行数を数える。
    /// 0 と 60,000 を超える値は検査で拒否される。
    #[must_use]
    pub fn with_pending_authz_capacity(mut self, value: u32) -> Self {
        self.pending_authz_capacity = value;
        self
    }

    /// 認可要求の送信元ごとの上限（`OPRV-24`・`THRT-30`）を設定する。0 と 1,000 を超える値は検査で拒否される。
    /// 数える幅は 10 分で、設定にしない（`D-2026-12-23-4` の (3)(g)）。本体に数える実装は無く、
    /// 計数は組込み先の前段が行う。この値があることを前段の制限があることと読まない（`HOST-26`）。
    #[must_use]
    pub fn with_authz_requests_per_source(mut self, value: u32) -> Self {
        self.authz_requests_per_source = value;
        self
    }

    /// 届けるコード 1 つを無効にする失敗の回数（`AMTH-9`・`LIFE-63`）を設定する。0 と 5 を超える値は検査で拒否される。
    /// コードごとの回数で、単位ごとの上限（`THRT-26`）の代わりにならない。
    #[must_use]
    pub fn with_delivered_code_max_failures(mut self, value: u32) -> Self {
        self.delivered_code_max_failures = value;
        self
    }

    /// セッションの国の保持期間（`UISF-9`・`UISF-39`）を設定する。30 日を超える値と 0 は検査で拒否される。下限は未決。
    #[must_use]
    pub fn with_session_country_retention(mut self, value: Duration) -> Self {
        self.session_country_retention = value;
        self
    }

    /// 認可コードの有効期間（`OPRV-36`）を設定する。60 秒を超える値と 0 は検査で拒否される。
    #[must_use]
    pub fn with_auth_code_ttl(mut self, value: Duration) -> Self {
        self.auth_code_ttl = value;
        self
    }

    /// client assertion の `exp − iat` の上限（`OCL-25`。自社 RP の値で `HOST-19`）を設定する。既定値は無い。
    /// 未設定・0（1 ミリ秒未満を含む）・1 時間以上（1 時間ちょうどを含む）の値は検査で拒否される。
    /// 検査は設定値だけを見る。assertion の実行時の検査は含まない。
    #[must_use]
    pub fn with_client_assertion_max_lifetime(mut self, value: Duration) -> Self {
        self.client_assertion_max_lifetime = Some(value);
        self
    }

    /// 自社 RP の鍵の取得に失敗した間、鍵を使い続ける上限（`OCL-34`）を設定する。1 時間を超える値と 0 は検査で拒否される。
    #[must_use]
    pub fn with_rp_jwks_max_stale(mut self, value: Duration) -> Self {
        self.rp_jwks_max_stale = value;
        self
    }

    /// メール・SMS で届けるコードの期限（`AMTH-9`・`LIFE-63`）を設定する。10 分を超える値と 0 は検査で拒否される。
    #[must_use]
    pub fn with_delivered_code_ttl(mut self, value: Duration) -> Self {
        self.delivered_code_ttl = value;
        self
    }

    /// 端末認可の `expires_in`（`DGRT-21`）を設定する。600 秒を超える値・0・秒未満の端数は検査で拒否される。下限は未決。
    /// 短くしたときの、時間あたりに試せる回数と確率（`DGRT-17`・`DGRT-19`）への影響は未決（`D-2026-12-08-4` の (5)(d)）で、
    /// [`Self::validate`] の `Ok` はそれを保証しない。
    #[must_use]
    pub fn with_device_code_expires_in(mut self, value: Duration) -> Self {
        self.device_code_expires_in = value;
        self
    }

    /// 端末認可の `interval`（`DGRT-21`）を設定する。5 秒未満と秒未満の端数は検査で拒否される。上限は未決。
    #[must_use]
    pub fn with_device_poll_interval(mut self, value: Duration) -> Self {
        self.device_poll_interval = value;
        self
    }

    /// API Key／PAT の期限の既定（`AMTH-19`）を設定する。0 と、上限（[`Self::api_key_max_lifetime`]）を超える値は検査で拒否される。
    #[must_use]
    pub fn with_api_key_default_lifetime(mut self, value: Duration) -> Self {
        self.api_key_default_lifetime = value;
        self
    }

    /// API Key／PAT の期限の上限（`AMTH-19`）を設定する。366 日を超える値と 0 は検査で拒否される。
    #[must_use]
    pub fn with_api_key_max_lifetime(mut self, value: Duration) -> Self {
        self.api_key_max_lifetime = value;
        self
    }

    /// 電話番号だけの招待の扱い。
    #[must_use]
    pub fn phone_only_invitation(&self) -> PhoneOnlyInvitation {
        self.phone_only_invitation
    }

    /// 再送の打ち切りの時間 R。
    #[must_use]
    pub fn notice_retry_cutoff(&self) -> Duration {
        self.notice_retry_cutoff
    }

    /// 変更のフィードの保持期間 F。
    #[must_use]
    pub fn change_feed_retention(&self) -> Duration {
        self.change_feed_retention
    }

    /// 想定する最大の分断の長さ B。未設定は `None`。
    #[must_use]
    pub fn max_partition(&self) -> Option<Duration> {
        self.max_partition
    }

    /// 最初の passkey の登録の許可の期限。未設定は `None`。
    #[must_use]
    pub fn first_passkey_grant_ttl(&self) -> Option<Duration> {
        self.first_passkey_grant_ttl
    }

    /// 観測の写しの確認の周期。未設定は `None`。
    #[must_use]
    pub fn status_probe_interval(&self) -> Option<Duration> {
        self.status_probe_interval
    }

    /// 観測の写しの有効期間。未設定は `None`。
    #[must_use]
    pub fn status_snapshot_max_age(&self) -> Option<Duration> {
        self.status_snapshot_max_age
    }

    /// 外部ログインの進行中の状態の期限の長さ。未設定は `None`。
    #[must_use]
    pub fn external_login_flow_ttl(&self) -> Option<Duration> {
        self.external_login_flow_ttl
    }

    /// outbox の貸出の期限の長さ。未設定は `None`。
    #[must_use]
    pub fn outbox_lease(&self) -> Option<Duration> {
        self.outbox_lease
    }

    /// 届けるコードの長さ。
    #[must_use]
    pub fn delivered_code_length(&self) -> u8 {
        self.delivered_code_length
    }

    /// 届けるコードの文字集合の指定。
    #[must_use]
    pub fn delivered_code_alphabet(&self) -> &str {
        &self.delivered_code_alphabet
    }

    /// `logout_token` の `exp − iat`。
    #[must_use]
    pub fn logout_token_lifetime(&self) -> Duration {
        self.logout_token_lifetime
    }

    /// `logout_token` の受け手の時計のずれの許容幅。
    #[must_use]
    pub fn logout_receiver_clock_skew(&self) -> Duration {
        self.logout_receiver_clock_skew
    }

    /// 認証セッションの絶対期限の長さ S_max。既定の 24 時間は初期値で、本番の開始から 3 か月の後に、
    /// 人のセキュリティレビューを経て見直す（`SESS-18`・`D-2026-12-03-16`）。
    #[must_use]
    pub fn session_absolute_lifetime(&self) -> Duration {
        self.session_absolute_lifetime
    }

    /// 無操作の期限。
    #[must_use]
    pub fn session_idle_timeout(&self) -> Duration {
        self.session_idle_timeout
    }

    /// 最後の操作の時刻の更新の間引き T_touch。
    #[must_use]
    pub fn session_touch_interval(&self) -> Duration {
        self.session_touch_interval
    }

    /// 台帳の印を追記する周期。
    #[must_use]
    pub fn ledger_mark_interval(&self) -> Duration {
        self.ledger_mark_interval
    }

    /// 重要な操作の再認証の窓 W（承認の窓と同じ）。
    #[must_use]
    pub fn reauth_window(&self) -> Duration {
        self.reauth_window
    }

    /// passkey の state の有効期間。
    #[must_use]
    pub fn passkey_state_ttl(&self) -> Duration {
        self.passkey_state_ttl
    }

    /// 保留した認可要求の有効期間 T。
    #[must_use]
    pub fn pending_authz_ttl(&self) -> Duration {
        self.pending_authz_ttl
    }

    /// 時計のずれの許容 T_skew。
    #[must_use]
    pub fn clock_skew(&self) -> Duration {
        self.clock_skew
    }

    /// RP の受理側の `iat` の未来側の許容。未設定は `None`。
    #[must_use]
    pub fn rp_iat_future_tolerance(&self) -> Option<Duration> {
        self.rp_iat_future_tolerance
    }

    /// 保留した認可要求の件数の上限（全体）。
    #[must_use]
    pub fn pending_authz_capacity(&self) -> u32 {
        self.pending_authz_capacity
    }

    /// 認可要求の送信元ごとの上限（10 分あたり。数える実装は本体に無い）。
    #[must_use]
    pub fn authz_requests_per_source(&self) -> u32 {
        self.authz_requests_per_source
    }

    /// 届けるコード 1 つを無効にする失敗の回数。
    #[must_use]
    pub fn delivered_code_max_failures(&self) -> u32 {
        self.delivered_code_max_failures
    }

    /// セッションの国の保持期間。
    #[must_use]
    pub fn session_country_retention(&self) -> Duration {
        self.session_country_retention
    }

    /// 認可コードの有効期間。
    #[must_use]
    pub fn auth_code_ttl(&self) -> Duration {
        self.auth_code_ttl
    }

    /// client assertion の `exp − iat` の上限。未設定は `None`。
    #[must_use]
    pub fn client_assertion_max_lifetime(&self) -> Option<Duration> {
        self.client_assertion_max_lifetime
    }

    /// 自社 RP の鍵の継続利用の上限。
    #[must_use]
    pub fn rp_jwks_max_stale(&self) -> Duration {
        self.rp_jwks_max_stale
    }

    /// 届けるコードの期限。
    #[must_use]
    pub fn delivered_code_ttl(&self) -> Duration {
        self.delivered_code_ttl
    }

    /// 端末認可の `expires_in`。
    #[must_use]
    pub fn device_code_expires_in(&self) -> Duration {
        self.device_code_expires_in
    }

    /// 端末認可の `interval`。
    #[must_use]
    pub fn device_poll_interval(&self) -> Duration {
        self.device_poll_interval
    }

    /// API Key／PAT の期限の既定。
    #[must_use]
    pub fn api_key_default_lifetime(&self) -> Duration {
        self.api_key_default_lifetime
    }

    /// API Key／PAT の期限の上限。
    #[must_use]
    pub fn api_key_max_lifetime(&self) -> Duration {
        self.api_key_max_lifetime
    }

    /// 自社の Provider の発行者の識別子。未設定は `None`。
    #[must_use]
    pub fn provider_issuer(&self) -> Option<&str> {
        self.provider_issuer.as_ref().map(IssuerSetting::as_str)
    }
}

/// `new` に委ねる。未設定の欄は埋めない（clippy の `new_without_default` のための実装）。
impl Default for AuthConfig {
    fn default() -> Self {
        Self::new()
    }
}
