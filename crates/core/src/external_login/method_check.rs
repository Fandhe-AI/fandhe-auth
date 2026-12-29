//! 外部ログインの方式ごとの検査表（仮称 `MethodCheckTable`。`PLG-41`〜`PLG-44`・`D-2026-11-21-9` の (4)(e)(f)(i)(j)）。
//!
//! 役割: どの方式に何の検査が必須かを本体の静的な表で固定し、Plugin の自己申告で省けないようにする。
//! 表は項目の一覧だけで、検査は実行しない。秘密値・URL・設定の値は持たない。
//! 引数は方式だけで、検査を省く設定・引数・記述子の欄を置かない（`PLG-43`）。
//! 1 つの値を本体の実行時と契約テストの両方で確かめるときは、段ごとに 1 行ずつ持つ。
//!
//! 状態: 名前は全て仮称で〔提案〕、人の確認待ち。表があることは `PLG-41` を満たしたことを意味しない（`ACPT-7`）。
//! 組の割り当ての正本は `PLG-36`。使い方は `docs/records/task-743-usage.md`、spec との対応は、その記録の 7 章と、`docs/records/` の検査表（#5431）の記録。

use crate::plugin_registry::ExternalAuthMethod;

/// 検査を確かめる段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckStage {
    /// 接続の登録の検査（`PLG-42`）。
    Registration,
    /// 本体の実行時の検査（`PLG-41`・`PLG-43`）。
    CoreRuntime,
    /// Plugin の契約テスト（`PLG-36`）。
    PluginContract,
}

/// 契約テストの組（`PLG-44`。割り当ての正本は `PLG-36`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ContractSuite {
    /// 全方式に共通の組。
    Common,
    /// OIDC の組。
    Oidc,
    /// OAuth 2.0 の組。
    OAuth,
    /// SAML の組。
    Saml,
}

/// 検査の項目（閉じた列挙）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckId {
    // 接続の登録の項目
    ConnectionId,
    PluginId,
    DescriptorMethodConsistency,
    SelfIssuerCollision,
    ConfigCheck,
    /// 宛先が許可リスト内であること（`PLG-42`・`HOST-8`。名前は仮称）。
    /// その接続で使う全ての宛先（`HOST-8` の一覧）を対象にする。
    DestinationAllowlist,
    Issuer,
    ClientId,
    AllowedSigningAlgorithms,
    JwksUri,
    PkceS256Support,
    ClientSecretMethod,
    AuthorizationEndpoint,
    TokenEndpoint,
    UserinfoEndpoint,
    /// 戻り先（`redirect_uri`）。
    RedirectUri,
    /// 接続に許す scope の範囲（`allowed_scopes`）。
    AllowedScopes,
    /// 利用者の識別子がどのサービスのものかを示す名前（OAuth 2.0 の `identity_namespace`）。
    IdentityNamespace,
    SubjectSource,
    IdpEntityId,
    IdpVerificationKey,
    SpAudience,
    AcsUrl,
    // 共通の不変条件と根拠の型の照合
    StartSelectionBinding,
    FlowResultBinding,
    SingleUse,
    StableSubject,
    SecretRedaction,
    DisabledConnectionRejection,
    EvidenceMatch,
    InvariantViolationRejection,
    State,
    /// 進行中の状態の期限切れの拒否（`PLG-4`）。
    FlowExpiry,
    /// 外部のトークン・任意の JSON の直接の受け入れの拒否（`PLG-12`）。
    ExternalTokenRejection,
    /// 不正・巨大な応答の拒否（`PLG-30`）。
    MalformedResponseRejection,
    /// 外向きの拒否が種別によらず同じ形（`PLG-32`）。
    UniformOutwardRejection,
    // 認証強度と step-up
    /// 署名で守られていない・信頼する設定の無い強度の値を MFA 済みとしない（`PLG-16`）。
    UnsignedStrengthRejection,
    /// 再認証を確かめられない結果を step-up の充足としない（`PLG-39`。Should の行）。
    StepUpSatisfaction,
    // OIDC・OAuth 2.0
    PkceS256,
    Nonce,
    Iss,
    Aud,
    Alg,
    Azp,
    IdTokenSignature,
    /// ID トークンの時刻。`exp`・`iat`・`nbf`（あれば検証する）を含む（`PLG-10`・`D-2026-12-19-4`）。
    IdTokenTime,
    AccessTokenAudience,
    UserinfoSubject,
    /// OAuth の根拠を OIDC の認証強度とみなさない（`PLG-13`）。
    OAuthEvidenceStrength,
    // SAML
    InResponseTo,
    SamlAudience,
    Recipient,
    Destination,
    ReplayRejection,
    XmlSignature,
    SignedElementMatch,
    AssertionExpiry,
    SignatureWrappingRejection,
    ParserDifferentialRejection,
    CommentInjectionRejection,
    KeyInfoKeyRejection,
    UnsignedAssertionRejection,
}

/// 表の 1 行。全ての欄が必須で、「任意」「省略可」の印は持たない。
#[derive(Clone, Copy, Debug)]
pub(crate) struct CheckItem {
    pub(crate) id: CheckId,
    pub(crate) stage: CheckStage,
    /// 段によらず、その項目を確かめる契約テストの組。組に入れる項目は、`stage` ではなく `suite` で引く。
    /// 組の中身の正は `PLG-36` の割り当ての一覧（この表の行が組の全部とは限らない）。
    #[cfg_attr(not(test), expect(dead_code, reason = "read only by tests"))]
    pub(crate) suite: ContractSuite,
    /// 根拠のビヘイビア ID。
    #[cfg_attr(not(test), expect(dead_code, reason = "read only by tests"))]
    pub(crate) refs: &'static [&'static str],
}

/// 1 つの方式の検査表。
#[derive(Debug)]
pub(crate) struct MethodCheckTable {
    /// 全方式に共通の項目。
    pub(crate) common: &'static [CheckItem],
    /// 方式に固有の項目。`suite` が `Common` の行は、固有の項目を共通の組で確かめる。
    pub(crate) specific: &'static [CheckItem],
    /// この方式の Plugin に流す契約テストの組。
    #[cfg_attr(not(test), expect(dead_code, reason = "read only by tests"))]
    pub(crate) suites: &'static [ContractSuite],
}

const fn registration(
    id: CheckId,
    suite: ContractSuite,
    refs: &'static [&'static str],
) -> CheckItem {
    CheckItem {
        id,
        stage: CheckStage::Registration,
        suite,
        refs,
    }
}

const fn runtime(id: CheckId, suite: ContractSuite, refs: &'static [&'static str]) -> CheckItem {
    CheckItem {
        id,
        stage: CheckStage::CoreRuntime,
        suite,
        refs,
    }
}

const fn contract(id: CheckId, suite: ContractSuite, refs: &'static [&'static str]) -> CheckItem {
    CheckItem {
        id,
        stage: CheckStage::PluginContract,
        suite,
        refs,
    }
}

// `state` の照合は全方式の必須項目にする（`PLG-36` の割り当ての一覧が `PLG-5` の `state` を共通の組に置く）。
// SAML にも当てるのは厳しい側の読みで、Claude の読み（決定ではない）。
const COMMON: &[CheckItem] = {
    use CheckId as I;
    use ContractSuite::Common as C;
    &[
        registration(I::ConnectionId, C, &["PLG-42"]),
        registration(I::PluginId, C, &["PLG-42"]),
        registration(I::DescriptorMethodConsistency, C, &["PLG-42", "PLG-43"]),
        registration(I::SelfIssuerCollision, C, &["PLG-29", "PLG-42"]),
        registration(I::ConfigCheck, C, &["HOST-17", "PLG-42"]),
        runtime(I::StartSelectionBinding, C, &["PLG-1"]),
        runtime(I::FlowResultBinding, C, &["PLG-2"]),
        runtime(I::State, C, &["PLG-5"]),
        runtime(I::SingleUse, C, &["PLG-3"]),
        runtime(I::FlowExpiry, C, &["PLG-4"]),
        runtime(I::StableSubject, C, &["PLG-15"]),
        runtime(I::SecretRedaction, C, &["PLG-38"]),
        runtime(I::DisabledConnectionRejection, C, &["PLG-40"]),
        runtime(I::EvidenceMatch, C, &["PLG-43"]),
        runtime(I::UniformOutwardRejection, C, &["PLG-32"]),
        contract(
            I::InvariantViolationRejection,
            C,
            &["PLG-1", "PLG-2", "PLG-3", "PLG-15", "PLG-38", "PLG-40"],
        ),
        contract(I::FlowExpiry, C, &["PLG-4"]),
        contract(I::ExternalTokenRejection, C, &["PLG-12"]),
        contract(I::MalformedResponseRejection, C, &["PLG-30"]),
        contract(I::UniformOutwardRejection, C, &["PLG-32"]),
    ]
};

// 認可の宛先・戻り先（OIDC・OAuth 2.0）と識別子の名前空間（OAuth 2.0 だけ）は `D-2026-12-27-1` の (3)(g)(e) の必須項目。
// 方式への当て方は利用者の決定（`D-2026-12-28-3` の (3)(c)）。SAML には当てない。
// 許す scope の範囲（OIDC・OAuth 2.0）は利用者の決定（`D-2026-12-29-1` の (3)(k)(w)）で足した必須項目。
// client secret の送り方は必須の項目（`D-2026-12-24-7` の (3)(a)）。
// `iss`・`aud` は本体の照合と契約テストの両方（`D-2026-12-19-6`）。`alg`・`azp` も両方（`D-2026-12-19-4`）。
const OIDC_SPECIFIC: &[CheckItem] = {
    use CheckId as I;
    use ContractSuite::{Common as C, Oidc as O};
    &[
        registration(I::Issuer, O, &["PLG-42"]),
        registration(I::ClientId, O, &["PLG-42"]),
        registration(I::AllowedSigningAlgorithms, O, &["PLG-42"]),
        registration(I::JwksUri, O, &["PLG-42"]),
        registration(I::PkceS256Support, O, &["PLG-42"]),
        registration(I::ClientSecretMethod, O, &["PLG-42"]),
        registration(I::AuthorizationEndpoint, O, &["PLG-42"]),
        registration(I::RedirectUri, O, &["PLG-42"]),
        registration(I::AllowedScopes, O, &["PLG-42"]),
        registration(I::DestinationAllowlist, O, &["HOST-8", "PLG-42"]),
        runtime(I::PkceS256, O, &["PLG-6"]),
        runtime(I::Nonce, O, &["PLG-5", "PLG-7"]),
        runtime(I::Iss, C, &["PLG-43"]),
        runtime(I::Aud, C, &["PLG-43"]),
        runtime(I::Alg, C, &["PLG-43"]),
        runtime(I::Azp, C, &["PLG-43"]),
        runtime(I::UnsignedStrengthRejection, O, &["PLG-16"]),
        runtime(I::StepUpSatisfaction, O, &["PLG-39"]),
        contract(I::IdTokenSignature, O, &["PLG-8"]),
        contract(I::Alg, O, &["PLG-8"]),
        contract(I::Iss, O, &["PLG-9"]),
        contract(I::Aud, O, &["PLG-9"]),
        contract(I::Azp, O, &["PLG-9"]),
        contract(I::IdTokenTime, O, &["PLG-10"]),
        contract(I::UnsignedStrengthRejection, O, &["PLG-16"]),
        // `PLG-39` は Should の行。その方式の Plugin を登録する構成では組の合格条件になる（`PLG-36`）ので項目に置く。
        contract(I::StepUpSatisfaction, O, &["PLG-39"]),
    ]
};

// 許可する署名方式は要求しない（`PLG-42`）。
const OAUTH_SPECIFIC: &[CheckItem] = {
    use CheckId as I;
    use ContractSuite::{Common as C, OAuth as O};
    &[
        registration(I::ClientId, O, &["PLG-42"]),
        registration(I::AuthorizationEndpoint, O, &["PLG-42"]),
        registration(I::TokenEndpoint, O, &["PLG-42"]),
        registration(I::UserinfoEndpoint, O, &["PLG-42"]),
        registration(I::PkceS256Support, O, &["PLG-42"]),
        registration(I::SubjectSource, O, &["PLG-42"]),
        registration(I::ClientSecretMethod, O, &["PLG-42"]),
        registration(I::RedirectUri, O, &["PLG-42"]),
        registration(I::AllowedScopes, O, &["PLG-42"]),
        registration(I::IdentityNamespace, O, &["PLG-42"]),
        registration(I::DestinationAllowlist, O, &["HOST-8", "PLG-42"]),
        runtime(I::PkceS256, O, &["PLG-6"]),
        runtime(I::AccessTokenAudience, C, &["PLG-43"]),
        runtime(I::UserinfoSubject, C, &["PLG-43"]),
        runtime(I::UnsignedStrengthRejection, O, &["PLG-16"]),
        runtime(I::StepUpSatisfaction, O, &["PLG-39"]),
        contract(I::AccessTokenAudience, O, &["PLG-14"]),
        contract(I::UserinfoSubject, O, &["PLG-14"]),
        contract(I::OAuthEvidenceStrength, O, &["PLG-13"]),
        contract(I::UnsignedStrengthRejection, O, &["PLG-16"]),
        // Should の行（`PLG-39`）。
        contract(I::StepUpSatisfaction, O, &["PLG-39"]),
    ]
};

// `Recipient`・`Destination` は ACS の URL から導く実行時の検査で、登録の項目にしない（`PLG-42`）。
// 宛先の許可リストの項目は置かない（`PLG-42` の SAML の必須項目に、本体から送る宛先が無い）。
// 否定の試験の 4 種類は必須の最小で、減らすには利用者の決定が要る（`D-2026-12-19-8` の (3)(b)）。
const SAML_SPECIFIC: &[CheckItem] = {
    use CheckId as I;
    use ContractSuite::{Common as C, Saml as S};
    &[
        registration(I::IdpEntityId, S, &["PLG-42"]),
        registration(I::IdpVerificationKey, S, &["PLG-42"]),
        registration(I::AllowedSigningAlgorithms, S, &["PLG-42"]),
        registration(I::SpAudience, S, &["PLG-42"]),
        registration(I::AcsUrl, S, &["PLG-42"]),
        runtime(I::InResponseTo, C, &["PLG-43"]),
        runtime(I::SamlAudience, C, &["PLG-43"]),
        runtime(I::Recipient, C, &["PLG-43"]),
        runtime(I::Destination, C, &["PLG-43"]),
        runtime(I::ReplayRejection, S, &["PLG-34"]),
        runtime(I::UnsignedStrengthRejection, S, &["PLG-16"]),
        runtime(I::StepUpSatisfaction, S, &["PLG-39"]),
        contract(I::XmlSignature, S, &["PLG-33"]),
        contract(I::SignedElementMatch, S, &["PLG-33"]),
        contract(I::InResponseTo, S, &["PLG-33", "PLG-34"]),
        contract(I::SamlAudience, S, &["PLG-33"]),
        contract(I::Recipient, S, &["PLG-33"]),
        contract(I::Destination, S, &["PLG-33"]),
        contract(I::AssertionExpiry, S, &["PLG-33"]),
        contract(I::SignatureWrappingRejection, S, &["PLG-33", "PLG-36"]),
        contract(I::ParserDifferentialRejection, S, &["PLG-36"]),
        contract(I::CommentInjectionRejection, S, &["PLG-36"]),
        contract(I::KeyInfoKeyRejection, S, &["PLG-36"]),
        contract(I::UnsignedAssertionRejection, S, &["PLG-33"]),
        contract(I::UnsignedStrengthRejection, S, &["PLG-16"]),
        // Should の行（`PLG-39`）。
        contract(I::StepUpSatisfaction, S, &["PLG-39"]),
    ]
};

static OIDC_TABLE: MethodCheckTable = MethodCheckTable {
    common: COMMON,
    specific: OIDC_SPECIFIC,
    suites: &[ContractSuite::Common, ContractSuite::Oidc],
};

static OAUTH_TABLE: MethodCheckTable = MethodCheckTable {
    common: COMMON,
    specific: OAUTH_SPECIFIC,
    suites: &[ContractSuite::Common, ContractSuite::OAuth],
};

static SAML_TABLE: MethodCheckTable = MethodCheckTable {
    common: COMMON,
    specific: SAML_SPECIFIC,
    suites: &[ContractSuite::Common, ContractSuite::Saml],
};

/// 方式の検査表を引く。`match` は網羅で、`_` の腕と別名を使わない（方式を足すと行が要る）。
// 目印は `scripts/check-method-addition.sh` が読む。
// method-check: table
pub(crate) const fn method_check_table(method: ExternalAuthMethod) -> &'static MethodCheckTable {
    match method {
        ExternalAuthMethod::Oidc => &OIDC_TABLE,
        ExternalAuthMethod::OAuth => &OAUTH_TABLE,
        ExternalAuthMethod::Saml => &SAML_TABLE,
    }
}
