//! 静的な設定からの登録の読み込み（TASK-296 の 2/8。`OCL-1`・`OCL-3`）。名前・形はすべて仮称（人が決める。提案）。
//!
//! 組込み先が設定を読み、項目名と値の組へ詰めて渡す。この module はファイル・環境変数・書式を扱わない（`HOST-22`）。
//! 結果は不変で、登録を変える口を持たない（`OCL-2`・`OCL-8` の向き）。必須の項目の欠け（#420）・表示名の検査（`OCL-63`）・
//! 種別と認証方式の組み合わせの検査（`OCL-5`）・client secret の保存値の形の検査（`SECR-8`。argon2id の PHC 文字列だけ）・`backchannel_logout_uri` の https 検査と開発プロファイルの localhost の例外（`OCL-13`）・
//! 寿命・宣言した上限・共通の上限の検査（`OCL-7`。DB に触れる前に拒否する）は読み込みの中で必ず行う。一部でも拒否すれば全体を拒否する。
//! 型の誤りは位置と一覧の項目名だけを持ち、入力の値を載せない。一覧に無い項目の名前は入力そのものなので、
//! `UnknownItem` は名前を保持も出力もせず、常にその登録の中の位置だけを返す。

use std::collections::BTreeSet;

use fandhe_auth_secret::SecretString;

use super::backchannel_logout::{BackchannelLogoutRejected, check_backchannel_logout_uri};
use super::client_name::{RegistrationRejected, check_client_name};
use super::client_secret::{ClientSecretFormRejected, check_client_secret_storage};
use super::credentials::{CombinationRejected, check_credentials};
use super::lifetime_limit::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LifetimeLimitRejected,
    StatelessExceptionLifetimeMax, check_first_party_rp_lifetime, check_lifetime_limit,
    check_session_bound_lifetime, check_stateless_exception_lifetime, check_unmarked_lifetime,
};
use super::{
    CLIENT_REGISTRATION_ITEM_NAMES, ClientId, ClientName, ClientRegistration, ClientType,
    LifetimeSecs, RedirectUri, SectorId, TokenEndpointAuthMethod, VerificationKey,
};
use crate::auth_config::ValidConfig;
use crate::provider_profile::ProviderProfile;
use crate::session_value::lifetime::SessionAbsoluteLifetime;
use crate::signing_alg::SigningAlg;

/// 項目の値。型は項目ごとに決まり、合わなければ拒否する。
pub(crate) enum RegistrationValue {
    Text(String),
    Integer(i64),
    Flag(bool),
    TextList(Vec<String>),
    /// `id_token_alg` だけが受ける。文字列からの変換は TODO(#3700)。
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
pub(crate) struct RegistrationEntry {
    items: Vec<(String, RegistrationValue)>,
}

impl RegistrationEntry {
    pub(crate) fn new(items: Vec<(String, RegistrationValue)>) -> Self {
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
    /// `backchannel_logout_uri` の検査を通らない（`OCL-13`）。項目名と理由だけを持つ。
    RejectedBackchannelLogoutUri(BackchannelLogoutRejected),
    /// 寿命の上限の検査を通らない（`OCL-7`・`OCL-9`・`OCL-10`・`SESS-25`）。項目名と理由だけを持つ。
    RejectedLifetime(LifetimeLimitRejected),
}

/// 読み込みの失敗。何件目の登録か（0 始まり）と理由だけを持つ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegistrationLoadError {
    index: usize,
    failure: LoadFailure,
}

impl RegistrationLoadError {
    pub(crate) fn index(&self) -> usize {
        self.index
    }
    pub(crate) fn failure(&self) -> &LoadFailure {
        &self.failure
    }
}

impl std::fmt::Display for RegistrationLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let i = self.index;
        match &self.failure {
            LoadFailure::MissingItem(n) => write!(f, "registration {i}: missing item {n}"),
            LoadFailure::InvalidItem(n) => write!(f, "registration {i}: invalid item {n}"),
            LoadFailure::RepeatedItem(n) => write!(f, "registration {i}: repeated item {n}"),
            LoadFailure::UnknownItem(u) => write!(
                f,
                "registration {i}: unknown item at position {} (name withheld)",
                u.position()
            ),
            LoadFailure::RepeatedClientId => {
                write!(f, "registration {i}: duplicate client_id")
            }
            LoadFailure::RejectedItem(r) => write!(f, "registration {i}: rejected item {r}"),
            LoadFailure::RejectedCombination(r) => {
                write!(f, "registration {i}: rejected combination {r}")
            }
            LoadFailure::RejectedClientSecretForm(r) => {
                write!(f, "registration {i}: rejected item {r}")
            }
            LoadFailure::RejectedBackchannelLogoutUri(r) => {
                write!(f, "registration {i}: rejected item {r}")
            }
            LoadFailure::RejectedLifetime(r) => write!(f, "registration {i}: rejected item {r}"),
        }
    }
}

impl std::error::Error for RegistrationLoadError {}

/// 読み込んだ登録の不変の写し。必須の項目・表示名・組み合わせは検査済み。
/// 変更・再読み込みの口と内部可変性は持たない。
pub(crate) struct LoadedRegistrations {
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
    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

impl std::fmt::Debug for LoadedRegistrations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LoadedRegistrations {{ len: {} }}", self.items.len())
    }
}

/// 入力を登録へ変換する。1 件でも拒否すれば全体を `Err` にし、一部だけの結果は返さない。
/// 空の入力は空の写しを返す（仮の扱い）。
/// 共通の上限・上限 L（自社 RP 向けの登録と、どちらの印も無い登録。`OCL-9`・`OCL-10`）・「ステートレス検証のみ」の例外の上限（`OCL-10`）は必須で、寿命の検査の中で必ず使う。
/// `SESS-25` は見ない。公開の口に結ぶのは [`load_registrations_checked`]。
pub(crate) fn load_registrations(
    entries: Vec<RegistrationEntry>,
    profile: ProviderProfile,
    common_max: CommonLifetimeMax,
    first_party_max: FirstPartyRpLifetimeMax,
    stateless_max: StatelessExceptionLifetimeMax,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    let mut items: Vec<ClientRegistration> = Vec::with_capacity(entries.len());
    for (index, entry) in entries.into_iter().enumerate() {
        let wrap = |failure| RegistrationLoadError { index, failure };
        let reg = convert(entry).map_err(wrap)?;
        check_client_name(&reg).map_err(|r| wrap(LoadFailure::RejectedItem(r)))?;
        check_credentials(&reg).map_err(|r| wrap(LoadFailure::RejectedCombination(r)))?;
        check_client_secret_storage(&reg)
            .map_err(|r| wrap(LoadFailure::RejectedClientSecretForm(r)))?;
        check_backchannel_logout_uri(&reg, profile)
            .map_err(|r| wrap(LoadFailure::RejectedBackchannelLogoutUri(r)))?;
        check_lifetime_limit(&reg, common_max)
            .map_err(|r| wrap(LoadFailure::RejectedLifetime(r)))?;
        check_first_party_rp_lifetime(&reg, first_party_max)
            .map_err(|r| wrap(LoadFailure::RejectedLifetime(r)))?;
        check_unmarked_lifetime(&reg, first_party_max)
            .map_err(|r| wrap(LoadFailure::RejectedLifetime(r)))?;
        check_stateless_exception_lifetime(&reg, stateless_max)
            .map_err(|r| wrap(LoadFailure::RejectedLifetime(r)))?;
        if items.iter().any(|c| c.client_id() == reg.client_id()) {
            return Err(wrap(LoadFailure::RepeatedClientId));
        }
        items.push(reg);
    }
    Ok(LoadedRegistrations { items })
}

/// [`load_registrations`] に、検査済みの設定の絶対期限との関係（`SESS-25`）を全件に足した入口。
///
/// - 戻り値: 1 件でも寿命が絶対期限を超えれば全体を `Err` にする。
/// - 全ての登録に当てる（厳しい側の読み）。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller until the registry loader is published (TODO(TASK-726): #7977)"
    )
)]
pub(crate) fn load_registrations_checked(
    entries: Vec<RegistrationEntry>,
    profile: ProviderProfile,
    common_max: CommonLifetimeMax,
    first_party_max: FirstPartyRpLifetimeMax,
    stateless_max: StatelessExceptionLifetimeMax,
    config: &ValidConfig,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    let loaded = load_registrations(entries, profile, common_max, first_party_max, stateless_max)?;
    // `ValidConfig` は範囲内だが、失敗しても panic せず全件を拒否できる形にする。
    let session = SessionAbsoluteLifetime::from_config(config.config()).map_err(|_| {
        RegistrationLoadError {
            index: 0,
            failure: LoadFailure::InvalidItem("session_absolute_lifetime"),
        }
    })?;
    for (index, reg) in loaded.iter().enumerate() {
        check_session_bound_lifetime(reg, session).map_err(|r| RegistrationLoadError {
            index,
            failure: LoadFailure::RejectedLifetime(r),
        })?;
    }
    Ok(loaded)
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
        token_lifetime_secs: s.req("token_lifetime_secs", secs)?,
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
    })
}
