//! 静的な設定から、登録済みクライアントの登録を読み込む（`OCL-1`・`OCL-3`）。
//!
//! 入口は [`load_registrations`] だけで、検査済みの設定を必須にする。検査が保証しないことは同関数の説明に書く。
//! 1 件でも拒否すれば全体を拒否し、読み込んだ登録を変える口はない。ファイル・環境変数は読まない。
//! 名前（module・型・項目名）はすべて仮称である。根拠の行は検討中のものを含み、この型があることは
//! それらの行を満たしたことを意味しない。

// 内部メモ（TASK-296 ほか）。公開の rustdoc には出さない。
//
// 分担（`D-2026-10-30-1`）: 登録は本体が読み取り専用の契約（仮称 `ClientRegistry`。TASK-297 系）で受け取る。
// 検査（仮称 `AuthConfig::validate`）は本体が持ち、必須の項目と表示名（#420）・型と一覧に無い項目（#421）は `load` が読み込みの中で行い、
// 組み合わせ（#422）は `credentials` が読み込みの中で行う。読み込み（静的な設定の項目名と値の組から登録への変換）は #419 の `load`。起動時の呼び出しは組込み先。
//
// 名前（module・型・項目名）はすべて仮称で、spec に定めが無い（人が決める。提案）。公開するのは読み込みの入口と
// その引数・戻り値の型だけ（`docs/records/task-726-reg-loader.md` の 11 章）。RP 側の設定（`rp_config`）とは別の module・別の型に
// する（〔提案〕）。根拠の行は検討中のものを含み、この型があることは `OCL-1`・`OCL-3`・`OCL-5` を満たしたことを意味しない（`ACPT-7`）。
//
// `sub`・`sid` の単位を切り替える項目は置かない（`OCL-3`・`CLM-9`・`D-2026-10-16-24`）。`sector_identifier` は `sub` の単位を
// 決める登録の値で、切り替えの項目ではない。種別と資格情報の欄は `Option` のまま持ち、誤った組み合わせも値として表せる
// （項目名つきで拒否する検査〔`credentials`。`OCL-5`〕が書けるようにするため。型で不正な状態を消すと検査の対象が無くなる）。
//
// 登録の型（`ClientRegistration`）は crate 内にとどめる（検査を経ない登録を組込み先が作れないようにする）。
// 「ステートレス検証のみ」の印（`OCL-10`）は `stateless_verification_only`。寿命の検査は `lifetime_limit` の `check_stateless_exception_lifetime`（境界の試験は `lifetime_limit` の `stateless_exception_boundary_tests`・`stateless_exception_issued_tests`、#468）。この印も「自社 RP 向け」の印も無い登録には寿命の上限 L が掛かる（`check_unmarked_lifetime`。試験は `unmarked_tests`）。
// 「トークン交換を許す」の印（`OCL-61`。延期、`D-2026-11-06-4`）も入れていない。TODO(#3353)。
// `OCL-3` の 2026-11-30 の追記（`D-2026-11-30-4`）の「クライアントの表示名」`client_name`（必須。`D-2026-12-11-1` の (3)(問5)(i)）は一覧と型にある。
// 名前の検査（`OCL-63`）は `client_name` module の `check_client_name` が持ち、`load::load_registrations` が必ず呼ぶ（TASK-296 の #6292・#420）。
// 名前の検査は `OCL-63` の 2026-12-01 追記・2026-12-11 の注と追記、`D-2026-12-11-1` の (3)(問5)、`D-2026-12-11-3` の (3)(表8) に従い、どれも狭めない。
// 認証セッションの絶対期限との関係（`SESS-25`）は公開の入口 [`load_registrations`] が検査する。
// `backchannel_logout_uri` の https 検査と開発プロファイルの localhost の例外（`OCL-13`。TASK-302 1/4・3/4・4/4）は `backchannel_logout` が持ち、`load` が必ず呼ぶ。
// public の交換の判定（資格情報不要・PKCE 必須。`OCL-5`）は `public_exchange`（#423）。
// 寿命と宣言した上限・共通の上限の起動時の検査（`OCL-7` の (ア)(イ)。TASK-298 の 3/8・4/8）は `lifetime_limit` が持ち、`load` が必ず呼ぶ。自社 RP 向けの寿命の上限 L の検査（`OCL-9`。TASK-299 1/6・#464）も同じ module。
// 再読み込みの口が無いことの走査は `tests/no_config_reload_scan.rs`、列挙は `docs/records/task-298-config-reload.md`（TASK-298 6/8・`OCL-8`）。
// 違反する設定の拒否が旧い写しに影響しないことの試験は `lifetime_limit/old_snapshot_tests.rs`（TASK-298 7/8・#461）。
// scope の付与の規則（省略は既定・明示は既定 ∪ 明示・許可の外は拒否。`OCL-11`）は `scope_grant`（TASK-300 の #427）。
// 登録の寿命から `iat`・`exp` を決める部品は `token_lifetime`（TASK-298 の 1/8。`OCL-6`）。
// エージェント用クライアントの試験用の登録の入力は `agent_clients`（TASK-301。`OCL-12`）。
// DPoP 必須の登録で証明の無い要求を拒否する判定（`OCL-12`。TASK-301 4/4）は `dpop_requirement`。証明の検証には繋げていない。
// client secret を使う登録の判定（`SECR-8`・`OCL-18`。TASK-507 1/4）と、保存値が argon2id の PHC 文字列の形かの検査（2/4）は `client_secret`。
// client secret の認証の規則（basic と、`allow_post` が真の登録の post。`OCL-18`・`OCL-19`。TASK-305）と照合の口は `client_secret_auth`。
// discovery の `token_endpoint_auth_methods_supported` に載せる名前を登録から導くのは `auth_methods_metadata`（TASK-305 5/6）。
// 整合検査の入力の型・(A)(B) の検知・仮称 `check_consistency` は `consistency`（TASK-790。`OCL-62`）。

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller until the discovery response is implemented"
    )
)]
mod auth_methods_metadata;
mod backchannel_logout;
mod client_name;
mod client_secret;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller until the token endpoint is implemented"
    )
)]
mod client_secret_auth;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller until an entry point that consumes registrations is published"
    )
)]
mod consistency;
mod credentials;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller until an entry point that consumes registrations is published"
    )
)]
mod dpop_requirement;
mod lifetime_limit;
mod load;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller until an entry point that consumes registrations is published"
    )
)]
mod public_exchange;
mod scope_grant;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller until an entry point that consumes registrations is published"
    )
)]
mod token_lifetime;

use std::collections::BTreeSet;

pub use lifetime_limit::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, RegistrationLifetimeLimits,
    StatelessExceptionLifetimeMax,
};
pub use load::{
    LoadedRegistrations, RegistrationEntry, RegistrationLoadError, RegistrationLoadErrorKind,
    RegistrationValue, load_registrations,
};
// `SESS-25` を見ない読み込み。crate 内の試験だけが使う。
#[cfg(test)]
pub(crate) use load::unbound;
// 開始の scope の検査（`device_authorization`）が許可の集合との照合に使う。
pub(crate) use scope_grant::{ScopeRejection, check_registered};
// 既定 scope のフローの試験（`access_claims`）が付与を引く。本番のビルドには入らない。
#[cfg(test)]
pub(crate) use scope_grant::grant_scope;

use fandhe_auth_secret::SecretString;

use crate::signing_alg::SigningAlg;

/// 登録の項目名の一覧（仮称。`OCL-3`）。
///
/// #420・#421 が、項目名つきの理由と「一覧に無い項目」の判定に使う唯一の出所である。
/// 順序は `docs/records/` の TASK-296 の記録の表と同じ。
pub(crate) const CLIENT_REGISTRATION_ITEM_NAMES: &[&str] = &[
    "client_id",
    "client_type",
    "redirect_uris",
    "default_scopes",
    "grantable_scopes",
    "token_lifetime_secs",
    "declared_max_lifetime_secs",
    "dpop_required",
    "backchannel_logout_uri",
    "id_token_alg",
    "token_endpoint_auth_method",
    "verification_keys",
    "client_secret_hash",
    "sector_identifier",
    "first_party_rp",
    "introspect_audiences",
    "client_name",
    "stateless_verification_only",
    "allow_post",
];

/// クライアント識別子。文字種・長さの検査は持たない（`OCL-41`。TASK-315 の #2146・#2148）。
///
/// `From<String>`・`Deref`・`Display` は持たない（取り違えの防止。〔提案〕）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct ClientId(String);

impl ClientId {
    /// 登録の値を文字列として返す。
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// クライアントの表示名（`OCL-3`・`OCL-63`）。検査前の登録の値で、検査は `client_name::check_client_name`。
///
/// `From<String>`・`Deref`・`Display` は持たない。`Debug` は値を出さない（ログに表示名を出さない。`D-2026-12-01-1` の (3) の付記）。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ClientName(String);

impl ClientName {
    /// 登録の値を文字列として返す。
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ClientName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientName(..)")
    }
}

/// 登録された redirect URI。正規化しない（完全一致の比較は `OPRV-7`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RedirectUri(String);

impl RedirectUri {
    /// 登録の値を文字列として返す。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// 寿命（整数の秒。`D-2026-10-21-19` の (1)。`OCL-6`・`OCL-7`）。発行への反映は `token_lifetime`。宣言した上限の起動時の検査は `lifetime_limit`（#457）、共通の上限の検査も `lifetime_limit`（#458）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct LifetimeSecs(u64);

impl LifetimeSecs {
    /// 秒数を返す。
    pub(crate) fn get(self) -> u64 {
        self.0
    }
}

/// 検証鍵の仮置きの表現（公開鍵の JWK の文字列。解析しない。`OCL-16`・`OCL-17`）。
///
/// TODO(#3028): 鍵の表現と解析。`jwks_uri` の形（`OCL-16`・`OCL-31`）は #3053。
/// `Debug` の伏せ方は #3028 と合わせて人が決める（今は文字列をそのまま出す導出）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerificationKey(String);

impl VerificationKey {
    /// 保持している文字列を返す。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// sector の識別子（`CLM-9`・`OCL-39`）。検査は #2137。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SectorId(String);

impl SectorId {
    /// 登録の値を文字列として返す。
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// クライアントの種別（`OCL-3`・`OCL-5`）。
///
/// `#[non_exhaustive]` は付けない。列挙子を足すと組み合わせの規則（`OCL-5`）が広がるため、
/// 破壊的変更として組込み先のビルドで気づけるようにする（`LIB-22` が付けない型に求める理由。〔提案〕）。
/// `Default` は持たない（取り違えの防止。〔提案〕）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ClientType {
    /// public。資格情報を持たない（`OCL-5`。検査は `credentials`）。
    Public,
    /// confidential。
    Confidential,
}

/// トークンエンドポイントのクライアント認証方式（`OCL-17`・`OCL-18`・`OCL-19`）。
///
/// `client_secret_post` は入れない（`OCL-19`）。登録ごとの許可の項目は `allow_post` で、真の値は拒否する。
/// `#[non_exhaustive]` は付けない。認証方式が広がる変更を、組込み先のビルドで気づけるようにするため（〔提案〕）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum TokenEndpointAuthMethod {
    /// `private_key_jwt`（`OCL-17`）。
    PrivateKeyJwt,
    /// Basic による client secret（`OCL-18`）。
    ClientSecretBasic,
}

/// 1 クライアントの登録（仮称。`OCL-3`）。
///
/// フィールドは非公開で、読み取りだけを公開する。`Debug` は `client_secret_hash` を出さない
/// （`SecretString` の固定表示。`SECR-11`・`SECR-13`・`SECR-30`）。`Serialize` は実装しない。
/// 値は登録の値であり、検査を通ったことを表さない。
#[derive(Debug, Clone)]
pub(crate) struct ClientRegistration {
    client_id: ClientId,
    client_type: ClientType,
    redirect_uris: Vec<RedirectUri>,
    default_scopes: BTreeSet<String>,
    grantable_scopes: BTreeSet<String>,
    token_lifetime_secs: LifetimeSecs,
    declared_max_lifetime_secs: LifetimeSecs,
    dpop_required: bool,
    backchannel_logout_uri: Option<String>,
    id_token_alg: Option<SigningAlg>,
    token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
    verification_keys: Vec<VerificationKey>,
    client_secret_hash: Option<SecretString>,
    sector_identifier: Option<SectorId>,
    first_party_rp: bool,
    introspect_audiences: BTreeSet<String>,
    client_name: ClientName,
    stateless_verification_only: bool,
    allow_post: bool,
}

impl ClientRegistration {
    /// `client_id`。
    pub(crate) fn client_id(&self) -> &ClientId {
        &self.client_id
    }
    /// 種別。
    pub(crate) fn client_type(&self) -> ClientType {
        self.client_type
    }
    /// 登録された redirect URI。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn redirect_uris(&self) -> &[RedirectUri] {
        &self.redirect_uris
    }
    /// 既定の scope（`OCL-11`）。
    pub(crate) fn default_scopes(&self) -> &BTreeSet<String> {
        &self.default_scopes
    }
    /// 付与できる scope（`OCL-11`）。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn grantable_scopes(&self) -> &BTreeSet<String> {
        &self.grantable_scopes
    }
    /// トークンの寿命（`OCL-6`）。
    pub(crate) fn token_lifetime_secs(&self) -> LifetimeSecs {
        self.token_lifetime_secs
    }
    /// 宣言した最大の寿命（`OCL-7`）。
    pub(crate) fn declared_max_lifetime_secs(&self) -> LifetimeSecs {
        self.declared_max_lifetime_secs
    }
    /// DPoP を必須にするか（`OCL-12`）。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn dpop_required(&self) -> bool {
        self.dpop_required
    }
    /// バックチャネルログアウトの宛先（`OCL-13`。検査は `backchannel_logout`）。取得も送信もしない（`HOST-7`）。
    pub(crate) fn backchannel_logout_uri(&self) -> Option<&str> {
        self.backchannel_logout_uri.as_deref()
    }
    /// 登録で選ぶ ID トークンの署名方式（省略は `None`。省略時の既定は `SigningAlg::for_registration` が決める。`OCL-14`・`SIGN-1`）。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn id_token_alg(&self) -> Option<SigningAlg> {
        self.id_token_alg
    }
    /// クライアント認証方式（省略は `None`）。
    pub(crate) fn token_endpoint_auth_method(&self) -> Option<TokenEndpointAuthMethod> {
        self.token_endpoint_auth_method
    }
    /// 検証鍵（`OCL-17`）。
    pub(crate) fn verification_keys(&self) -> &[VerificationKey] {
        &self.verification_keys
    }
    /// client secret の argon2id のハッシュ（`OCL-18`・`SECR-8`）。読み込み時に PHC 文字列の形を検査済み（形だけで、本当にハッシュかは確かめられない）。
    /// 値は `expose` で読み、出力に出さない。
    pub(crate) fn client_secret_hash(&self) -> Option<&SecretString> {
        self.client_secret_hash.as_ref()
    }
    /// sector の識別子（省略は `None`）。
    ///
    /// 省略を値として表す。読み込みは省略を任意として受ける（必須か任意かは人が決める。提案）。
    /// 省略時に `client_id` を sector とみなす解決は
    /// この module ではなく `access_claims::sub` が持つ（TASK-330 2/8。`CLM-7`）。
    pub(crate) fn sector_identifier(&self) -> Option<&SectorId> {
        self.sector_identifier.as_ref()
    }
    /// 「自社 RP 向け」の印（`OCL-40`。検査は #2137）。
    ///
    /// 登録済みの全ての自社クライアント（console 用を含む）の印ではなく、自社 RP 用の sector に
    /// 属するクライアントの印である（`OCL-40`・`CLM-5`）。`CLM-5` が確かめたのは console 用を自社 RP 用の sector の外に置いた形である。
    /// console を sector に入れるかは保留である（`D-2026-10-16-24` の (2)。形 1 では人のログインに当たらない旨の注記は `D-2026-11-05-7` の (2)）。
    pub(crate) fn first_party_rp(&self) -> bool {
        self.first_party_rp
    }
    /// 「ステートレス検証のみ」の印（`OCL-10`・`D-2026-10-21-11` の (1)。`OCL-40` と同じ流儀の真偽）。
    ///
    /// `first_party_rp` とは独立の印で、印ありの登録は寿命が例外の上限以内かを読み込みで検査する。どちらの印も無ければ上限 L が掛かる。
    pub(crate) fn stateless_verification_only(&self) -> bool {
        self.stateless_verification_only
    }
    /// `client_secret_post` を許すか（`OCL-19`）。読み込みは真を拒否するので、読み込んだ登録では偽。
    /// この値を見る方式の判定は `client_secret_auth`。
    pub(crate) fn allow_post(&self) -> bool {
        self.allow_post
    }
    /// introspection を許す audience（`OCL-57`・`OCL-58`。省略は空）。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn introspect_audiences(&self) -> &BTreeSet<String> {
        &self.introspect_audiences
    }
    /// 表示名（必須。`OCL-3`・`OCL-63`）。値は検査前で、検査は `client_name::check_client_name`。
    pub(crate) fn client_name(&self) -> &ClientName {
        &self.client_name
    }
}

#[cfg(test)]
mod agent_clients;
#[cfg(test)]
mod item_names_tests;
#[cfg(test)]
mod load_tests;

#[cfg(test)]
mod tests {
    use super::*;

    // SECR-23: 秘密値らしい固定値をコミットしないため、試験の値は実行時に組み立てる。
    fn runtime_value(i: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        (0..16)
            .map(|k| ALPHABET[(i * 31 + k * 7 + k * k) % ALPHABET.len()] as char)
            .collect()
    }

    // 全部の列挙子を書く。列挙子が増えると、この `match` を持つこの試験のビルドが失敗する。
    #[test]
    fn enums_are_matched_exhaustively() {
        fn is_public(t: ClientType) -> bool {
            match t {
                ClientType::Public => true,
                ClientType::Confidential => false,
            }
        }
        fn alg(a: SigningAlg) -> &'static str {
            match a {
                SigningAlg::Es256 => "ES256",
                SigningAlg::Rs256 => "RS256",
            }
        }
        fn method(m: TokenEndpointAuthMethod) -> &'static str {
            match m {
                TokenEndpointAuthMethod::PrivateKeyJwt => "private_key_jwt",
                TokenEndpointAuthMethod::ClientSecretBasic => "client_secret_basic",
            }
        }
        assert!(is_public(ClientType::Public));
        assert_eq!(alg(SigningAlg::Es256), "ES256");
        assert_eq!(
            method(TokenEndpointAuthMethod::PrivateKeyJwt),
            "private_key_jwt"
        );
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    pub(super) fn base(id: &str, ty: ClientType) -> ClientRegistration {
        ClientRegistration {
            client_id: ClientId(id.to_owned()),
            client_type: ty,
            redirect_uris: vec![RedirectUri(format!("https://{id}.example/cb"))],
            default_scopes: set(&["openid"]),
            grantable_scopes: set(&["openid", "profile"]),
            token_lifetime_secs: LifetimeSecs(11),
            declared_max_lifetime_secs: LifetimeSecs(22),
            dpop_required: false,
            backchannel_logout_uri: None,
            id_token_alg: None,
            token_endpoint_auth_method: None,
            verification_keys: vec![],
            client_secret_hash: None,
            sector_identifier: Some(SectorId(format!("{id}.example"))),
            first_party_rp: false,
            stateless_verification_only: false,
            introspect_audiences: BTreeSet::new(),
            client_name: ClientName(format!("Client {id}")),
            allow_post: false,
        }
    }

    fn three_confidential(secret: &str) -> Vec<ClientRegistration> {
        let mut a = base("a", ClientType::Confidential);
        a.token_endpoint_auth_method = Some(TokenEndpointAuthMethod::PrivateKeyJwt);
        a.verification_keys = vec![VerificationKey("jwk-a".to_owned())];
        let mut b = base("b", ClientType::Confidential);
        b.token_endpoint_auth_method = Some(TokenEndpointAuthMethod::PrivateKeyJwt);
        b.id_token_alg = Some(SigningAlg::Rs256);
        b.verification_keys = vec![VerificationKey("jwk-b".to_owned())];
        let mut c = base("c", ClientType::Confidential);
        c.token_endpoint_auth_method = Some(TokenEndpointAuthMethod::ClientSecretBasic);
        c.client_secret_hash = Some(SecretString::new(secret));
        vec![a, b, c]
    }

    #[test]
    fn ocl1_three_confidential_clients_are_representable() {
        let secret = runtime_value(1);
        let v = three_confidential(&secret);
        assert_eq!(v.len(), 3);
        let pk = v
            .iter()
            .filter(|c| {
                c.token_endpoint_auth_method() == Some(TokenEndpointAuthMethod::PrivateKeyJwt)
            })
            .count();
        assert_eq!(pk, 2);
        assert_eq!(
            v[2].token_endpoint_auth_method(),
            Some(TokenEndpointAuthMethod::ClientSecretBasic)
        );
        for c in &v {
            assert_eq!(c.client_type(), ClientType::Confidential);
            assert_eq!(c.redirect_uris().len(), 1);
            assert_eq!(c.token_lifetime_secs().get(), 11);
            assert_eq!(c.declared_max_lifetime_secs().get(), 22);
            assert!(c.default_scopes().contains("openid"));
        }
        assert_eq!(v[0].client_id().as_str(), "a");
        assert_eq!(v[1].id_token_alg(), Some(SigningAlg::Rs256));
        assert_eq!(v[0].verification_keys()[0].as_str(), "jwk-a");
        // 秘密値は assert_eq! に渡さず、失敗時にも値が出ない固定の文言で比べる（secret-values.md）。
        let stored = v[2].client_secret_hash().map(|s| s.expose() == secret);
        assert!(stored == Some(true), "stored client secret hash differs");
    }

    #[test]
    fn secr13_debug_does_not_show_secret_hash() {
        let secret = runtime_value(1);
        let v = three_confidential(&secret);
        let c = &v[2];
        for out in [format!("{c:?}"), format!("{c:#?}")] {
            assert!(
                !out.contains(secret.as_str()),
                "debug output shows the hash"
            );
        }
    }

    #[test]
    fn mismatched_combination_is_representable_for_ocl5_checks() {
        let mut p = base("p", ClientType::Public);
        p.client_secret_hash = Some(SecretString::new(runtime_value(2).as_str()));
        assert_eq!(p.client_type(), ClientType::Public);
        assert!(p.client_secret_hash().is_some());
    }

    #[test]
    fn optional_items_default_to_absent() {
        let c = base("d", ClientType::Public);
        assert!(c.backchannel_logout_uri().is_none());
        assert!(c.id_token_alg().is_none());
        assert!(c.introspect_audiences().is_empty());
        assert!(!c.first_party_rp() && !c.dpop_required() && !c.stateless_verification_only());
        assert!(!c.allow_post());
        assert_eq!(
            c.sector_identifier().map(SectorId::as_str),
            Some("d.example")
        );
        assert_eq!(c.redirect_uris()[0].as_str(), "https://d.example/cb");
        assert!(c.verification_keys().is_empty());
        assert_eq!(c.grantable_scopes().len(), 2);
    }

    #[test]
    fn clm7_registration_without_sector_is_representable() {
        let mut c = base("e", ClientType::Public);
        c.sector_identifier = None;
        assert!(c.sector_identifier().is_none());
    }

    #[test]
    fn clm7_sector_resolves_to_registered_or_deemed_client_id() {
        use crate::access_claims::sub::SubjectSector;
        let c = base("e", ClientType::Public);
        assert!(matches!(
            SubjectSector::of(&c),
            SubjectSector::Registered("e.example")
        ));
        let mut n = base("e", ClientType::Public);
        n.sector_identifier = None;
        assert!(matches!(
            SubjectSector::of(&n),
            SubjectSector::ClientIdDeemed("e")
        ));
    }
}
