//! 静的な設定からの登録の読み込み（`OCL-1`・`OCL-3`）。名前・形はすべて仮称（人が決める）。
//!
//! 組込み先が設定を読み、項目名と値の組へ詰めて渡す。この module はファイル・環境変数・書式を扱わない（`HOST-22`）。
//! 結果は不変で、登録を変える口を持たない（`OCL-2`・`OCL-8`）。公開の入口は検査済みの設定を必須にした
//! [`load_registrations`] の 1 つで、一部でも拒否すれば全体を拒否する。
//! 誤りは位置・項目名・種類だけを持ち、入力の値を載せない。一覧に無い項目の名前は入力そのものなので、
//! `UnknownItem` は名前を保持も出力もせず、登録の中の位置だけを返す。

use std::collections::BTreeSet;

use fandhe_auth_secret::SecretString;

use super::backchannel_logout::{BackchannelLogoutRejected, check_backchannel_logout_uri};
use super::client_name::{RegistrationRejected, check_client_name};
use super::client_secret::{ClientSecretFormRejected, check_client_secret_storage};
use super::credentials::{CombinationRejected, check_credentials};
use super::lifetime_limit::{
    LifetimeLimitRejected, RegistrationLifetimeLimits, check_first_party_rp_lifetime,
    check_lifetime_limit, check_session_bound_lifetime, check_stateless_exception_lifetime,
    check_unmarked_lifetime,
};
use super::redirect_uri::{RedirectUriRejected, check_redirect_uris};
use super::{
    CLIENT_REGISTRATION_ITEM_NAMES, ClientId, ClientName, ClientRegistration, ClientType,
    LifetimeSecs, RedirectUri, SectorId, TokenEndpointAuthMethod, VerificationKey,
};
use crate::auth_config::ValidConfig;
use crate::provider_profile::ProviderProfile;
use crate::session_value::lifetime::SessionAbsoluteLifetime;
use crate::signing_alg::SigningAlg;

/// 項目の値。型は項目ごとに決まり、合わなければ拒否する。
#[non_exhaustive]
pub enum RegistrationValue {
    /// 文字列。
    Text(String),
    /// 整数（秒数の項目）。
    Integer(i64),
    /// 真偽値。
    Flag(bool),
    /// 文字列の一覧。
    TextList(Vec<String>),
    /// `id_token_alg` だけが受ける。
    // TODO(#3700): 文字列からの変換。
    Alg(SigningAlg),
    /// `client_secret_hash` だけが受ける（`SECR-30`・`HOST-20`）。
    Secret(SecretString),
}

// 誤って `Text` に入った秘密値を出さないため、値は出さない固定の表示にする。
impl std::fmt::Debug for RegistrationValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RegistrationValue(<redacted>)")
    }
}

/// 1 クライアント分の入力。項目名と値の組を渡された順に持つ（二重指定を見つけるため、マップにしない）。
///
/// 受ける項目名と、項目ごとの値の種類・綴りは [`load_registrations`] の説明に書く。
pub struct RegistrationEntry {
    items: Vec<(String, RegistrationValue)>,
}

impl RegistrationEntry {
    /// 項目名と値の組から作る。検査は読み込みで行う。
    #[must_use]
    pub fn new(items: Vec<(String, RegistrationValue)>) -> Self {
        Self { items }
    }
}

impl std::fmt::Debug for RegistrationEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RegistrationEntry(<redacted>)")
    }
}

/// 一覧に無い項目の位置（その登録の中で 0 始まり）だけ。
/// 名前は入力そのもので、値とキーを取り違えた秘密値が混じりうる（SECR-11・SECR-23）ため、
/// 保持も出力もしない。欄は非公開で、作る口は `new` の 1 つ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnknownItem {
    position: usize,
}

impl UnknownItem {
    pub(crate) fn new(position: usize) -> Self {
        Self { position }
    }
    pub(crate) fn position(&self) -> usize {
        self.position
    }
}

/// 拒否の理由。入力の値は持たない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoadFailure {
    /// 一覧の項目が無い。
    MissingItem(&'static str),
    /// 値の種類・範囲・綴りが合わない。
    InvalidItem(&'static str),
    /// 同じ項目が 2 回ある。
    RepeatedItem(&'static str),
    /// 一覧に無い項目。位置だけを持ち、名前は持たない。
    UnknownItem(UnknownItem),
    /// 同じ `client_id` の登録が 2 件ある（仮の扱い）。
    RepeatedClientId,
    /// 項目ごとの検査を通らない。項目名と理由だけを持つ。
    RejectedItem(RegistrationRejected),
    /// 種別・認証方式・資格情報の組み合わせが合わない。項目名と理由だけを持つ。
    RejectedCombination(CombinationRejected),
    /// client secret の保存値が argon2id の PHC 文字列の形でない（`SECR-8`）。項目名と理由だけを持つ。
    RejectedClientSecretForm(ClientSecretFormRejected),
    /// `redirect_uris` の検査を通らない（`OPRV-73`・`OPRV-8`）。項目名と理由だけを持つ。
    RejectedRedirectUri(RedirectUriRejected),
    /// `backchannel_logout_uri` の検査を通らない（`OCL-13`）。項目名と理由だけを持つ。
    RejectedBackchannelLogoutUri(BackchannelLogoutRejected),
    /// 寿命の検査を通らない（`OCL-7`・`OCL-9`・`OCL-10`・`SESS-25`）。項目名と理由だけを持つ。
    RejectedLifetime(LifetimeLimitRejected),
    /// `allow_post` が真（`OCL-19`・`OPRV-73`）。
    ClientSecretPostNotAllowed,
    /// 登録ではなく設定の側の失敗。項目名だけを持つ。
    InvalidConfig(&'static str),
}

/// 読み込みの失敗の種類。理由の詳細は [`RegistrationLoadError`] の表示の文が持つ。
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationLoadErrorKind {
    /// 必須の項目が無い。
    MissingItem,
    /// 値の種類・範囲・綴りが合わない。
    InvalidItem,
    /// 同じ項目が 2 回ある。
    RepeatedItem,
    /// 一覧に無い項目がある。
    UnknownItem,
    /// 同じ `client_id` の登録が 2 件ある。
    RepeatedClientId,
    /// 項目の値が検査を通らない。
    RejectedValue,
    /// 種別・認証方式・資格情報の組み合わせが合わない。
    RejectedCombination,
    /// 寿命が上限（認証セッションの絶対期限を含む）を超える。
    ExceedsLifetimeLimit,
    /// 設定の側の失敗。
    InvalidConfig,
}

/// 読み込みの失敗。位置・項目名・種類だけを持ち、入力の値を載せない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationLoadError {
    index: Option<usize>,
    failure: LoadFailure,
}

impl RegistrationLoadError {
    /// 拒否した登録の位置（0 始まり）。設定の側の失敗は `None`。
    #[must_use]
    pub fn index(&self) -> Option<usize> {
        self.index
    }

    /// 拒否した項目名。一覧に無い項目は名前を持たず `None`。
    #[must_use]
    pub fn item(&self) -> Option<&'static str> {
        match &self.failure {
            LoadFailure::MissingItem(n)
            | LoadFailure::InvalidItem(n)
            | LoadFailure::RepeatedItem(n)
            | LoadFailure::InvalidConfig(n) => Some(n),
            LoadFailure::UnknownItem(_) => None,
            LoadFailure::RepeatedClientId => Some("client_id"),
            LoadFailure::ClientSecretPostNotAllowed => Some("allow_post"),
            LoadFailure::RejectedItem(r) => Some(r.item()),
            LoadFailure::RejectedCombination(r) => Some(r.item()),
            LoadFailure::RejectedClientSecretForm(r) => Some(r.item()),
            LoadFailure::RejectedRedirectUri(r) => Some(r.item()),
            LoadFailure::RejectedBackchannelLogoutUri(r) => Some(r.item()),
            LoadFailure::RejectedLifetime(r) => Some(r.item()),
        }
    }

    /// 失敗の種類。
    #[must_use]
    pub fn kind(&self) -> RegistrationLoadErrorKind {
        use RegistrationLoadErrorKind as Kind;
        match &self.failure {
            LoadFailure::MissingItem(_) => Kind::MissingItem,
            LoadFailure::InvalidItem(_) => Kind::InvalidItem,
            LoadFailure::RepeatedItem(_) => Kind::RepeatedItem,
            LoadFailure::UnknownItem(_) => Kind::UnknownItem,
            LoadFailure::RepeatedClientId => Kind::RepeatedClientId,
            LoadFailure::RejectedItem(_)
            | LoadFailure::RejectedClientSecretForm(_)
            | LoadFailure::RejectedRedirectUri(_)
            | LoadFailure::RejectedBackchannelLogoutUri(_)
            | LoadFailure::ClientSecretPostNotAllowed => Kind::RejectedValue,
            LoadFailure::RejectedCombination(_) => Kind::RejectedCombination,
            LoadFailure::RejectedLifetime(_) => Kind::ExceedsLifetimeLimit,
            LoadFailure::InvalidConfig(_) => Kind::InvalidConfig,
        }
    }

    #[cfg(test)]
    pub(crate) fn failure(&self) -> &LoadFailure {
        &self.failure
    }
}

impl std::fmt::Display for RegistrationLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 位置が無いのは設定の側の失敗だけで、登録を名指さない文にする。
        if let Some(i) = self.index {
            write!(f, "registration {i}: ")?;
        }
        match &self.failure {
            LoadFailure::MissingItem(n) => write!(f, "missing item {n}"),
            LoadFailure::InvalidItem(n) => write!(f, "invalid item {n}"),
            LoadFailure::RepeatedItem(n) => write!(f, "repeated item {n}"),
            LoadFailure::UnknownItem(u) => write!(
                f,
                "unknown item at position {} (name withheld)",
                u.position()
            ),
            LoadFailure::RepeatedClientId => f.write_str("duplicate client_id"),
            LoadFailure::ClientSecretPostNotAllowed => {
                f.write_str("rejected item allow_post: client_secret_post is not allowed")
            }
            LoadFailure::RejectedItem(r) => write!(f, "rejected item {r}"),
            LoadFailure::RejectedCombination(r) => write!(f, "rejected combination {r}"),
            LoadFailure::RejectedClientSecretForm(r) => write!(f, "rejected item {r}"),
            LoadFailure::RejectedRedirectUri(r) => write!(f, "rejected item {r}"),
            LoadFailure::RejectedBackchannelLogoutUri(r) => write!(f, "rejected item {r}"),
            LoadFailure::RejectedLifetime(r) => write!(f, "rejected item {r}"),
            LoadFailure::InvalidConfig(n) => write!(f, "invalid config item {n}"),
        }
    }
}

impl std::error::Error for RegistrationLoadError {}

/// 読み込んだ登録の不変の写し。[`load_registrations`] の戻り値だけで得る。
///
/// 外に出すのは件数だけで、変更・再読み込みの口と内部可変性は持たない。
///
/// ```compile_fail
/// let _ = fandhe_auth_core::client_registry::LoadedRegistrations { items: Vec::new() };
/// ```
/// ```compile_fail
/// let _ = fandhe_auth_core::client_registry::LoadedRegistrations::default();
/// ```
/// ```compile_fail
/// let _ = fandhe_auth_core::client_registry::LoadedRegistrations::new();
/// ```
/// ```compile_fail
/// fn f(r: &fandhe_auth_core::client_registry::LoadedRegistrations) {
///     let _ = r.get("a");
/// }
/// ```
/// ```compile_fail
/// fn f(r: &fandhe_auth_core::client_registry::LoadedRegistrations) {
///     let _ = r.iter();
/// }
/// ```
/// ```compile_fail
/// use fandhe_auth_core::client_registry::ClientRegistration;
/// ```
/// ```
/// fn f(r: &fandhe_auth_core::client_registry::LoadedRegistrations) {
///     let _ = (r.len(), r.is_empty());
/// }
/// ```
pub struct LoadedRegistrations {
    items: Vec<ClientRegistration>,
}

impl LoadedRegistrations {
    /// `client_id` の完全一致で探す。
    pub(crate) fn get(&self, client_id: &str) -> Option<&ClientRegistration> {
        self.items
            .iter()
            .find(|c| c.client_id().as_str() == client_id)
    }
    /// 入力の順に返す。
    pub(crate) fn iter(&self) -> impl Iterator<Item = &ClientRegistration> {
        self.items.iter()
    }
    /// 読み込んだ登録の件数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }
    /// 登録が 0 件か。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

impl std::fmt::Debug for LoadedRegistrations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LoadedRegistrations {{ len: {} }}", self.items.len())
    }
}

/// 検査済みの設定を受けて、登録を読み込む。`SESS-25` を含む全ての検査を通ったときだけ `Ok`。
///
/// 起動時に [`AuthConfig::validate`](crate::auth_config::AuthConfig::validate) とこの関数の両方を呼び、
/// どちらかが拒否したら受付を始めないこと。呼び忘れは型で防げない。この関数に渡した設定と実行に使う設定が
/// 同じことも、型では縛れない。開発の区分は選べず、本番の区分で検査する。
///
/// # 項目名と値
///
/// 項目ごとに受ける [`RegistrationValue`] の種類は 1 つで、違う種類は拒否する。
///
/// 必須の項目:
///
/// | 項目名 | 種類 | 値 |
/// | --- | --- | --- |
/// | `client_id` | `Text` | 識別子。登録どうしで重複させない |
/// | `client_name` | `Text` | 表示名。1〜64 文字の NFC。前後の空白と、制御文字などの拒否する符号位置は不可 |
/// | `client_type` | `Text` | `"public"` か `"confidential"` |
/// | `redirect_uris` | `TextList` | https の redirect URI の一覧。loopback の http と独自 scheme は不可 |
/// | `default_scopes` | `TextList` | 既定の scope |
/// | `grantable_scopes` | `TextList` | 付与できる scope |
/// | `token_lifetime_secs` | `Integer` | 寿命の秒数。1 以上 |
/// | `declared_max_lifetime_secs` | `Integer` | 宣言する寿命の上限の秒数。`token_lifetime_secs` 以上 |
/// | `dpop_required` | `Flag` | DPoP を必須にするか |
/// | `first_party_rp` | `Flag` | 自社 RP 向けか |
/// | `stateless_verification_only` | `Flag` | ステートレス検証のみか |
///
/// 任意の項目:
///
/// | 項目名 | 種類 | 値 |
/// | --- | --- | --- |
/// | `backchannel_logout_uri` | `Text` | バックチャネルログアウトの宛先の https の URI。フラグメント（`#`）つきは不可 |
/// | `id_token_alg` | `Alg` | [`SigningAlg`]。`Text` は拒否する |
/// | `token_endpoint_auth_method` | `Text` | `"private_key_jwt"` か `"client_secret_basic"` |
/// | `verification_keys` | `TextList` | 公開鍵の JWK の文字列の一覧 |
/// | `client_secret_hash` | `Secret` | client secret の argon2id の PHC 文字列（`$argon2id$v=19$m=…,t=…,p=…$salt$hash`）。平文は不可 |
/// | `sector_identifier` | `Text` | sector の識別子 |
/// | `introspect_audiences` | `TextList` | introspection の宛先の一覧 |
/// | `allow_post` | `Flag` | `client_secret_post` の許可（`OCL-19`）。省略は偽。本番では許さないので、真を書いた登録は拒否する |
///
/// これ以外の項目（`jwks_uri` など）を書いた登録は拒否する。
///
/// 資格情報の 3 項目の組み合わせは、次の 3 通りだけを受ける。
///
/// - `"public"`: `token_endpoint_auth_method`・`client_secret_hash` を書かず、空でない `verification_keys` を書かない
/// - `"confidential"` と `"private_key_jwt"`: 空でない `verification_keys` を書き、`client_secret_hash` は書かない
/// - `"confidential"` と `"client_secret_basic"`: `client_secret_hash` を書き、空でない `verification_keys` は書かない
///
/// # `Ok` が保証しないこと
///
/// - `client_id` の文字種・長さと、自社 RP 用の sector の件数の上限（`OCL-41`）
/// - `default_scopes`・`grantable_scopes` の中身（使える文字の範囲・空）。不備は読み込みでは現れず、
///   scope を付与する時点で拒否になる
/// - sector と「自社 RP 向け」の印の一致、sector の変更の拒否、sector の受け口（`OCL-39`・`OCL-40`・`OCL-42`）
/// - `introspect_audiences` の検査。public クライアントが持つ登録も、登録に無い宛先を含む登録も通る（`OCL-58`）
/// - `backchannel_logout_uri` の宛先ごとの許すネットワーク。項目が無く、範囲の無い宛先が通る（`OCL-13`）
/// - 載せる署名方式の現行の署名鍵がそろっていること（`OCL-15`）
/// - `redirect_uris` のうち、フラグメントつき・ユーザー情報つきの https と、host 以外の `*`（`OPRV-7`）。
///   空の一覧も通るので、書き忘れは起動時に見つからない
/// - 検証鍵が鍵として読めること（`OCL-17`・`OCL-23`）
/// - 自社 RP の認証方式が `private_key_jwt` であること（`OCL-29`）
/// - エージェント用の refresh の寿命と絶対期限（`AGCR-6`）
/// - 渡した 3 つの上限の値が妥当であること。大きすぎる値では、宣言した上限と共通の上限の比較（`OCL-7`）・
///   `OCL-9`・`OCL-10` の検査が効かない
///
/// 後から項目・検査・引数を足すと、`Ok` だった登録が拒否になるなど、破壊的変更になりうる。
///
/// # Errors
///
/// 1 件でも拒否したら全体を拒否し、一部だけの結果は返さない。空の入力は空の結果を返す。
///
/// 引数の型は検査済みの設定だけを受ける。
///
/// ```
/// use fandhe_auth_core::auth_config::ValidConfig;
/// use fandhe_auth_core::client_registry::{RegistrationLifetimeLimits, load_registrations};
/// fn f(config: &ValidConfig, limits: RegistrationLifetimeLimits) {
///     let _ = load_registrations(config, limits, Vec::new());
/// }
/// ```
/// ```compile_fail
/// use fandhe_auth_core::auth_config::AuthConfig;
/// use fandhe_auth_core::client_registry::{RegistrationLifetimeLimits, load_registrations};
/// fn f(config: &AuthConfig, limits: RegistrationLifetimeLimits) {
///     let _ = load_registrations(config, limits, Vec::new());
/// }
/// ```
/// ```compile_fail
/// use fandhe_auth_core::provider_profile::ProviderProfile;
/// ```
pub fn load_registrations(
    config: &ValidConfig,
    limits: RegistrationLifetimeLimits,
    entries: Vec<RegistrationEntry>,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    // `ValidConfig` は範囲内だが、失敗しても panic せず拒否できる形にする。
    let session = SessionAbsoluteLifetime::from_config(config.config())
        .map_err(|_| invalid_config("session_absolute_lifetime"))?;
    let loaded = convert_and_check(entries, ProviderProfile::Production, limits)?;
    for (index, reg) in loaded.iter().enumerate() {
        check_session_bound_lifetime(reg, session).map_err(|r| RegistrationLoadError {
            index: Some(index),
            failure: LoadFailure::RejectedLifetime(r),
        })?;
    }
    Ok(loaded)
}

fn invalid_config(item: &'static str) -> RegistrationLoadError {
    RegistrationLoadError {
        index: None,
        failure: LoadFailure::InvalidConfig(item),
    }
}

/// 変換と登録ごとの検査。`SESS-25` は見ないので、本番の呼び出し元は [`load_registrations`] だけにする。
fn convert_and_check(
    entries: Vec<RegistrationEntry>,
    profile: ProviderProfile,
    limits: RegistrationLifetimeLimits,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    let mut items: Vec<ClientRegistration> = Vec::with_capacity(entries.len());
    for (index, entry) in entries.into_iter().enumerate() {
        let wrap = |failure| RegistrationLoadError {
            index: Some(index),
            failure,
        };
        let reg = convert(entry).map_err(wrap)?;
        check_client_name(&reg).map_err(|r| wrap(LoadFailure::RejectedItem(r)))?;
        check_credentials(&reg).map_err(|r| wrap(LoadFailure::RejectedCombination(r)))?;
        check_client_secret_storage(&reg)
            .map_err(|r| wrap(LoadFailure::RejectedClientSecretForm(r)))?;
        // `profile` は見ない。開発の区分でも拒否は外さない（`OCL-19`・`OPRV-73`）。
        if reg.allow_post() {
            return Err(wrap(LoadFailure::ClientSecretPostNotAllowed));
        }
        check_redirect_uris(&reg, profile)
            .map_err(|r| wrap(LoadFailure::RejectedRedirectUri(r)))?;
        check_backchannel_logout_uri(&reg, profile)
            .map_err(|r| wrap(LoadFailure::RejectedBackchannelLogoutUri(r)))?;
        check_lifetime_limit(&reg, limits.common)
            .map_err(|r| wrap(LoadFailure::RejectedLifetime(r)))?;
        check_first_party_rp_lifetime(&reg, limits.first_party)
            .map_err(|r| wrap(LoadFailure::RejectedLifetime(r)))?;
        check_unmarked_lifetime(&reg, limits.first_party)
            .map_err(|r| wrap(LoadFailure::RejectedLifetime(r)))?;
        check_stateless_exception_lifetime(&reg, limits.stateless)
            .map_err(|r| wrap(LoadFailure::RejectedLifetime(r)))?;
        if items.iter().any(|c| c.client_id() == reg.client_id()) {
            return Err(wrap(LoadFailure::RepeatedClientId));
        }
        items.push(reg);
    }
    Ok(LoadedRegistrations { items })
}

/// 項目名の一覧の順に値を置く入れ物。
struct Slots(Vec<Option<RegistrationValue>>);

impl Slots {
    fn fill(entry: RegistrationEntry) -> Result<Self, LoadFailure> {
        let mut slots: Vec<Option<RegistrationValue>> = Vec::new();
        slots.resize_with(CLIENT_REGISTRATION_ITEM_NAMES.len(), || None);
        for (position, (name, value)) in entry.items.into_iter().enumerate() {
            let Some(pos) = CLIENT_REGISTRATION_ITEM_NAMES
                .iter()
                .position(|n| *n == name)
            else {
                return Err(LoadFailure::UnknownItem(UnknownItem::new(position)));
            };
            match slots.get_mut(pos) {
                Some(slot @ None) => *slot = Some(value),
                _ => {
                    return Err(LoadFailure::RepeatedItem(
                        CLIENT_REGISTRATION_ITEM_NAMES[pos],
                    ));
                }
            }
        }
        Ok(Self(slots))
    }

    /// 省略なら `None`。あれば `f` で変換し、合わなければ拒否する。
    fn opt<T>(
        &mut self,
        name: &'static str,
        f: impl FnOnce(RegistrationValue) -> Option<T>,
    ) -> Result<Option<T>, LoadFailure> {
        let taken = CLIENT_REGISTRATION_ITEM_NAMES
            .iter()
            .position(|n| *n == name)
            .and_then(|pos| self.0.get_mut(pos))
            .and_then(Option::take);
        match taken {
            None => Ok(None),
            Some(v) => f(v).map(Some).ok_or(LoadFailure::InvalidItem(name)),
        }
    }

    fn req<T>(
        &mut self,
        name: &'static str,
        f: impl FnOnce(RegistrationValue) -> Option<T>,
    ) -> Result<T, LoadFailure> {
        self.opt(name, f)?.ok_or(LoadFailure::MissingItem(name))
    }
}

fn text(v: RegistrationValue) -> Option<String> {
    match v {
        RegistrationValue::Text(s) => Some(s),
        _ => None,
    }
}

fn list(v: RegistrationValue) -> Option<Vec<String>> {
    match v {
        RegistrationValue::TextList(l) => Some(l),
        _ => None,
    }
}

fn flag(v: RegistrationValue) -> Option<bool> {
    match v {
        RegistrationValue::Flag(b) => Some(b),
        _ => None,
    }
}

fn secs(v: RegistrationValue) -> Option<LifetimeSecs> {
    match v {
        RegistrationValue::Integer(n) => u64::try_from(n).ok().map(LifetimeSecs),
        _ => None,
    }
}

/// 発行の寿命。0 は拒否する。宣言した上限（[`secs`]）の 0 は、寿命が 1 以上なので上限の検査で拒否される。
fn token_secs(v: RegistrationValue) -> Option<LifetimeSecs> {
    secs(v).filter(|s| s.get() != 0)
}

fn client_type(v: RegistrationValue) -> Option<ClientType> {
    match text(v)?.as_str() {
        "public" => Some(ClientType::Public),
        "confidential" => Some(ClientType::Confidential),
        _ => None,
    }
}

fn auth_method(v: RegistrationValue) -> Option<TokenEndpointAuthMethod> {
    match text(v)?.as_str() {
        "private_key_jwt" => Some(TokenEndpointAuthMethod::PrivateKeyJwt),
        "client_secret_basic" => Some(TokenEndpointAuthMethod::ClientSecretBasic),
        _ => None,
    }
}

fn alg(v: RegistrationValue) -> Option<SigningAlg> {
    match v {
        RegistrationValue::Alg(a) => Some(a),
        _ => None,
    }
}

fn secret(v: RegistrationValue) -> Option<SecretString> {
    match v {
        RegistrationValue::Secret(s) => Some(s),
        _ => None,
    }
}

fn convert(entry: RegistrationEntry) -> Result<ClientRegistration, LoadFailure> {
    let mut s = Slots::fill(entry)?;
    let set = |l: Vec<String>| l.into_iter().collect::<BTreeSet<String>>();
    Ok(ClientRegistration {
        client_id: ClientId(s.req("client_id", text)?),
        client_name: ClientName(s.req("client_name", text)?),
        client_type: s.req("client_type", client_type)?,
        redirect_uris: s
            .req("redirect_uris", list)?
            .into_iter()
            .map(RedirectUri)
            .collect(),
        default_scopes: set(s.req("default_scopes", list)?),
        grantable_scopes: set(s.req("grantable_scopes", list)?),
        token_lifetime_secs: s.req("token_lifetime_secs", token_secs)?,
        declared_max_lifetime_secs: s.req("declared_max_lifetime_secs", secs)?,
        dpop_required: s.req("dpop_required", flag)?,
        backchannel_logout_uri: s.opt("backchannel_logout_uri", text)?,
        id_token_alg: s.opt("id_token_alg", alg)?,
        token_endpoint_auth_method: s.opt("token_endpoint_auth_method", auth_method)?,
        verification_keys: s
            .opt("verification_keys", list)?
            .unwrap_or_default()
            .into_iter()
            .map(VerificationKey)
            .collect(),
        client_secret_hash: s.opt("client_secret_hash", secret)?,
        sector_identifier: s.opt("sector_identifier", text)?.map(SectorId),
        first_party_rp: s.req("first_party_rp", flag)?,
        stateless_verification_only: s.req("stateless_verification_only", flag)?,
        introspect_audiences: set(s.opt("introspect_audiences", list)?.unwrap_or_default()),
        allow_post: s.opt("allow_post", flag)?.unwrap_or(false),
    })
}

/// 試験用の、`SESS-25` を見ない読み込み。本番のビルドに入れず、feature でも開けない。
#[cfg(test)]
pub(crate) mod unbound {
    use super::super::lifetime_limit::{
        CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax,
    };
    use super::{
        LoadedRegistrations, ProviderProfile, RegistrationEntry, RegistrationLifetimeLimits,
        RegistrationLoadError, convert_and_check,
    };

    pub(crate) fn load_registrations(
        entries: Vec<RegistrationEntry>,
        profile: ProviderProfile,
        common_max: CommonLifetimeMax,
        first_party_max: FirstPartyRpLifetimeMax,
        stateless_max: StatelessExceptionLifetimeMax,
    ) -> Result<LoadedRegistrations, RegistrationLoadError> {
        let limits = RegistrationLifetimeLimits::new(common_max, first_party_max, stateless_max);
        convert_and_check(entries, profile, limits)
    }

    /// 名指しした登録の `allow_post` を真にして返す。公開の読み込みが拒否する形を、試験だけで作る。
    ///
    /// # Panics
    ///
    /// `client_id` が登録に無いとき。
    pub(crate) fn with_allow_post(
        loaded: LoadedRegistrations,
        client_id: &str,
    ) -> LoadedRegistrations {
        let mut items = loaded.items;
        items
            .iter_mut()
            .find(|c| c.client_id().as_str() == client_id)
            .expect("registered client_id")
            .allow_post = true;
        LoadedRegistrations { items }
    }
}

#[cfg(test)]
mod invalid_config_tests {
    use super::{RegistrationLoadErrorKind, invalid_config};

    // `ValidConfig` は検査済みなので公開の入口からは起こせない。写しと文だけを確かめる。
    #[test]
    fn config_side_failure_names_no_registration() {
        let e = invalid_config("session_absolute_lifetime");
        assert_eq!(e.index(), None);
        assert_eq!(e.item(), Some("session_absolute_lifetime"));
        assert_eq!(e.kind(), RegistrationLoadErrorKind::InvalidConfig);
        assert_eq!(
            e.to_string(),
            "invalid config item session_absolute_lifetime"
        );
    }
}
