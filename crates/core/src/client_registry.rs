//! 登録済みクライアントの登録の項目の型と、項目名の一覧（TASK-296 の 1/8。`OCL-1`・`OCL-3`・`OCL-5`）。
//!
//! 分担（`D-2026-10-30-1`）: 登録は本体が読み取り専用の契約（仮称 `ClientRegistry`。TASK-297 系）で受け取る。
//! 検査（仮称 `AuthConfig::validate`）は本体が持ち、実装は #420（必須の項目）・#421（型・一覧に無い項目）・
//! #422（種別と認証方式の組み合わせ）が追う。読み込みと公開の生成の口は #419。起動時の呼び出しは Hub の `ARUN-4`。
//! この module は値の入れ物と項目名だけを持ち、検査・解析・省略時の既定値の解決をしない。
//!
//! 名前（module・型・項目名）はすべて仮称で、spec に定めが無い（人が決める。提案）。
//! RP 側の設定（`rp_config`）とは別の module・別の型にする（`LIB-19`）。
//!
//! `sub`・`sid` の単位を切り替える項目は置かない（`OCL-3`・`CLM-9`・`Hub D-2026-10-16-16`・`D-2026-10-16-24`）。
//! `sector_identifier` は `sub` の単位を決める登録の値で、切り替えの項目ではない。
//!
//! ステータス: 根拠の行は検討中のものを含む。この型があることは `OCL-1`・`OCL-3`・`OCL-5` を満たしたことを
//! 意味しない（`ACPT-7`）。
//!
//! 種別と資格情報の欄は `Option` のまま持ち、誤った組み合わせも値として表せる。項目名つきで拒否する検査
//! （#422。`OCL-5`）が書けるようにするためで、型で不正な状態を消すと検査の対象が無くなる。
//!
//! 公開の生成の口は置かない（検査を経ない登録を組込み先が作れないようにする）。
//! TODO(#419): 検査を通った値から作る公開の口を足す。
//!
//! 「ステートレス検証のみ」の印（`OCL-10`）は型に入れていない。TODO(#463)。
//! 「トークン交換を許す」の印（`OCL-61`。延期、`D-2026-11-06-4`）も入れていない。TODO(#3353)。
//!
//! ```
//! use fandhe_auth_core::client_registry::{ClientType, IdTokenAlg, TokenEndpointAuthMethod};
//!
//! // 全部の列挙子を書く。列挙子が増えると、この `match` を持つ組込み先のビルドが失敗する。
//! fn is_public(t: ClientType) -> bool {
//!     match t {
//!         ClientType::Public => true,
//!         ClientType::Confidential => false,
//!     }
//! }
//! fn alg(a: IdTokenAlg) -> &'static str {
//!     match a {
//!         IdTokenAlg::Es256 => "ES256",
//!         IdTokenAlg::Rs256 => "RS256",
//!     }
//! }
//! fn method(m: TokenEndpointAuthMethod) -> &'static str {
//!     match m {
//!         TokenEndpointAuthMethod::PrivateKeyJwt => "private_key_jwt",
//!         TokenEndpointAuthMethod::ClientSecretBasic => "client_secret_basic",
//!     }
//! }
//! assert!(is_public(ClientType::Public));
//! assert_eq!(alg(IdTokenAlg::Es256), "ES256");
//! assert_eq!(method(TokenEndpointAuthMethod::PrivateKeyJwt), "private_key_jwt");
//! ```

use std::collections::BTreeSet;

use fandhe_auth_secret::SecretString;

/// 登録の項目名の一覧（仮称。`OCL-3`）。
///
/// #420・#421 が、項目名つきの理由と「一覧に無い項目」の判定に使う唯一の出所である。
/// 順序は `docs/records/` の TASK-296 の記録の表と同じ。
pub const CLIENT_REGISTRATION_ITEM_NAMES: &[&str] = &[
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
    "hub_facing",
    "introspect_audiences",
];

/// クライアント識別子。文字種・長さの検査は持たない（`OCL-41`。TASK-315 の #2146・#2148）。
///
/// `From<String>`・`Deref`・`Display` は持たない（取り違えの防止。〔提案〕）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClientId(String);

impl ClientId {
    /// 登録の値を文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 登録された redirect URI。正規化しない（完全一致の比較は `OPRV-7`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectUri(String);

impl RedirectUri {
    /// 登録の値を文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 寿命（整数の秒。`D-2026-10-21-19` の (1)。`OCL-6`・`OCL-7`）。上限との照合は TASK-298。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LifetimeSecs(u64);

impl LifetimeSecs {
    /// 秒数を返す。
    pub fn get(self) -> u64 {
        self.0
    }
}

/// 検証鍵の仮置きの表現（公開鍵の JWK の文字列。解析しない。`OCL-16`・`OCL-17`）。
///
/// TODO(#3028): 鍵の表現と解析。`jwks_uri` の形（`OCL-16`・`OCL-31`）は #3053。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationKey(String);

impl VerificationKey {
    /// 保持している文字列を返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// sector の識別子（`CLM-9`・`OCL-39`）。検査は #2137。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectorId(String);

impl SectorId {
    /// 登録の値を文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// クライアントの種別（`OCL-3`・`OCL-5`）。
///
/// `#[non_exhaustive]` は付けない。列挙子を足すと組み合わせの規則（`OCL-5`）が広がるため、
/// 破壊的変更として組込み先のビルドで気づけるようにする（`LIB-22` が付けない型に求める理由。〔提案〕）。
/// `Default` は持たない（取り違えの防止。〔提案〕）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientType {
    /// public。資格情報を持たない（`OCL-5`。検査は #422）。
    Public,
    /// confidential。
    Confidential,
}

/// ID トークンの署名方式（`OCL-14`・`OCL-15`・`SIGN-1`・`SIGN-2`・`SIGN-8`）。
///
/// 閉じた列挙で、`none`・HS 系は表せない。省略時に ES256 へ解決するのは TASK-303（#3699）で、この型は解決しない。
/// `#[non_exhaustive]` は付けない。許す署名方式の範囲が広がる変更を、組込み先のビルドで気づけるようにするため（〔提案〕）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdTokenAlg {
    /// ES256。
    Es256,
    /// RS256。
    Rs256,
}

/// トークンエンドポイントのクライアント認証方式（`OCL-17`・`OCL-18`・`OCL-19`）。
///
/// `client_secret_post` は入れない（`OCL-19`。扱いは TASK-305）。
/// `#[non_exhaustive]` は付けない。認証方式が広がる変更を、組込み先のビルドで気づけるようにするため（〔提案〕）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenEndpointAuthMethod {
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
pub struct ClientRegistration {
    client_id: ClientId,
    client_type: ClientType,
    redirect_uris: Vec<RedirectUri>,
    default_scopes: BTreeSet<String>,
    grantable_scopes: BTreeSet<String>,
    token_lifetime_secs: LifetimeSecs,
    declared_max_lifetime_secs: LifetimeSecs,
    dpop_required: bool,
    backchannel_logout_uri: Option<String>,
    id_token_alg: Option<IdTokenAlg>,
    token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
    verification_keys: Vec<VerificationKey>,
    client_secret_hash: Option<SecretString>,
    sector_identifier: SectorId,
    hub_facing: bool,
    introspect_audiences: BTreeSet<String>,
}

impl ClientRegistration {
    /// `client_id`。
    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }
    /// 種別。
    pub fn client_type(&self) -> ClientType {
        self.client_type
    }
    /// 登録された redirect URI。
    pub fn redirect_uris(&self) -> &[RedirectUri] {
        &self.redirect_uris
    }
    /// 既定の scope（`OCL-11`）。
    pub fn default_scopes(&self) -> &BTreeSet<String> {
        &self.default_scopes
    }
    /// 付与できる scope（`OCL-11`）。
    pub fn grantable_scopes(&self) -> &BTreeSet<String> {
        &self.grantable_scopes
    }
    /// トークンの寿命（`OCL-6`）。
    pub fn token_lifetime_secs(&self) -> LifetimeSecs {
        self.token_lifetime_secs
    }
    /// 宣言した最大の寿命（`OCL-7`）。
    pub fn declared_max_lifetime_secs(&self) -> LifetimeSecs {
        self.declared_max_lifetime_secs
    }
    /// DPoP を必須にするか（`OCL-12`）。
    pub fn dpop_required(&self) -> bool {
        self.dpop_required
    }
    /// バックチャネルログアウトの宛先（`OCL-13`。検査は #431）。取得も送信もしない（`HOST-7`）。
    pub fn backchannel_logout_uri(&self) -> Option<&str> {
        self.backchannel_logout_uri.as_deref()
    }
    /// ID トークンの署名方式（省略は `None`。解決は #3699）。
    pub fn id_token_alg(&self) -> Option<IdTokenAlg> {
        self.id_token_alg
    }
    /// クライアント認証方式（省略は `None`）。
    pub fn token_endpoint_auth_method(&self) -> Option<TokenEndpointAuthMethod> {
        self.token_endpoint_auth_method
    }
    /// 検証鍵（`OCL-17`）。
    pub fn verification_keys(&self) -> &[VerificationKey] {
        &self.verification_keys
    }
    /// client secret の argon2 のハッシュ（`OCL-18`・`SECR-8`）。値は `expose` で読み、出力に出さない。
    pub fn client_secret_hash(&self) -> Option<&SecretString> {
        self.client_secret_hash.as_ref()
    }
    /// sector の識別子。
    pub fn sector_identifier(&self) -> &SectorId {
        &self.sector_identifier
    }
    /// 「Hub 向け」の印（`OCL-40`。検査は #2137）。
    pub fn hub_facing(&self) -> bool {
        self.hub_facing
    }
    /// introspection を許す audience（`OCL-57`・`OCL-58`。省略は空）。
    pub fn introspect_audiences(&self) -> &BTreeSet<String> {
        &self.introspect_audiences
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn base(id: &str, ty: ClientType) -> ClientRegistration {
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
            sector_identifier: SectorId(format!("{id}.example")),
            hub_facing: false,
            introspect_audiences: BTreeSet::new(),
        }
    }

    fn three_confidential() -> Vec<ClientRegistration> {
        let mut a = base("a", ClientType::Confidential);
        a.token_endpoint_auth_method = Some(TokenEndpointAuthMethod::PrivateKeyJwt);
        a.verification_keys = vec![VerificationKey("jwk-a".to_owned())];
        let mut b = base("b", ClientType::Confidential);
        b.token_endpoint_auth_method = Some(TokenEndpointAuthMethod::PrivateKeyJwt);
        b.id_token_alg = Some(IdTokenAlg::Rs256);
        b.verification_keys = vec![VerificationKey("jwk-b".to_owned())];
        let mut c = base("c", ClientType::Confidential);
        c.token_endpoint_auth_method = Some(TokenEndpointAuthMethod::ClientSecretBasic);
        c.client_secret_hash = Some(SecretString::new("hash-fixture-1"));
        vec![a, b, c]
    }

    #[test]
    fn ocl1_three_confidential_clients_are_representable() {
        let v = three_confidential();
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
        assert_eq!(v[1].id_token_alg(), Some(IdTokenAlg::Rs256));
        assert_eq!(
            v[2].client_secret_hash().map(|s| s.expose()),
            Some("hash-fixture-1")
        );
    }

    #[test]
    fn secr13_debug_does_not_show_secret_hash() {
        let v = three_confidential();
        let c = &v[2];
        for out in [format!("{c:?}"), format!("{c:#?}")] {
            assert!(!out.contains("hash-fixture-1"));
        }
    }

    #[test]
    fn mismatched_combination_is_representable_for_ocl5_checks() {
        let mut p = base("p", ClientType::Public);
        p.client_secret_hash = Some(SecretString::new("hash-fixture-2"));
        assert_eq!(p.client_type(), ClientType::Public);
        assert!(p.client_secret_hash().is_some());
    }

    #[test]
    fn optional_items_default_to_absent() {
        let c = base("d", ClientType::Public);
        assert!(c.backchannel_logout_uri().is_none());
        assert!(c.id_token_alg().is_none());
        assert!(c.introspect_audiences().is_empty());
        assert!(!c.hub_facing() && !c.dpop_required());
        assert_eq!(c.sector_identifier().as_str(), "d.example");
        assert_eq!(c.redirect_uris()[0].as_str(), "https://d.example/cb");
        assert!(c.verification_keys().is_empty());
        assert_eq!(c.grantable_scopes().len(), 2);
    }
}
