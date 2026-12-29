//! 模擬の変異の表。表に行を持つ検査ごとに、最初に見るケースと理由、常に省いたときに落ちるほかのケースを持つ。
//! 鍵の経路・時刻・接続の取り違えの変異は、行を持たず `main.rs` の試験が直接当てる。

use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
use fandhe_auth_db_tests::contract::plugin::IdpClaim;
use fandhe_auth_db_tests::contract::plugin::common::common_cases;

use crate::check::{Check, Claimed, Edit, Extra, Field, Loose, Outlet, Param, Value};
use crate::mock::Mock;

pub const CONNECTION: &str = "PLG-20/connection";
pub const IDENTITY: &str = "PLG-15/identity";
pub const STATELESS: &str = "PLG-21/stateless";
pub const MALFORMED: &str = "PLG-30/malformed";
pub const CLAIMS: &str = "PLG-30/id-token-claims";
pub const TRANSPORT: &str = "LIB-7/transport";
pub const LEAK: &str = "PLG-38/leak";
pub const EVIDENCE: &str = "PLG-13/evidence";
pub const DESCRIPTOR: &str = "PLG-24/descriptor";
pub const REAUTH: &str = "PLG-39/reauthentication";
pub const NONCE: &str = "PLG-7/nonce";
pub const SIGNATURE: &str = "PLG-8/signature";
pub const ISSUER: &str = "PLG-9/issuer-audience";
pub const TIME: &str = "PLG-10/time";
pub const TOKEN: &str = "PLG-14/token";

/// 場面を限った変異を作るか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenes {
    /// 場面の全部を作る。
    All,
    /// 再認証の流れだけ・逆の種類の後だけに限ったものは作らない（再認証でない流れと比べて初めて分かる）。
    NotByKind,
    /// 成功の無い接続に限ったものは作らない（同じ接続の 2 回の結果を比べる）。
    AfterSuccessOnly,
    /// 場面に依らない（記述子・`encode`・宛先の宣言）。
    None,
}

pub struct Row {
    pub check: Check,
    /// 最初に見るケース。
    pub case: &'static str,
    /// そのケースの理由の先頭。
    pub reason: String,
    pub scenes: Scenes,
}

fn row(check: Check, case: &'static str, reason: impl Into<String>) -> Row {
    Row {
        check,
        case,
        reason: reason.into(),
        scenes: Scenes::All,
    }
}

fn accepted(check: Check, case: &'static str, what: &str) -> Row {
    row(check, case, format!("accepted: {what}"))
}

fn fixed(mut row: Row) -> Row {
    row.scenes = Scenes::None;
    row
}

/// 認可要求・トークン要求・接続・漏れ・通信など、OIDC と OAuth に共通の変異。
fn shared(oidc: bool, calls: usize) -> Vec<Row> {
    use Check as C;
    let pkce = if oidc { "PLG-6/pkce" } else { "PLG-6/exchange" };
    let mut rows = vec![
        row(C::PlainEndpoint, pkce, "authorization endpoint differs"),
        row(C::OtherEndpoint, pkce, "authorization endpoint differs"),
    ];
    for param in Param::ALL {
        if param == Param::Nonce && !oidc {
            continue;
        }
        let reason = format!("authorization request parameter differs: {}", param.name());
        rows.extend(Edit::ALL.map(|how| row(C::Url(param, how), pkce, reason.clone())));
    }
    for extra in Extra::ALL {
        let reason = format!(
            "authorization request parameter is not allowed: {}",
            extra.name()
        );
        rows.push(row(C::Extra(extra), pkce, reason));
    }
    for field in Field::ALL {
        for how in Edit::ALL {
            // `grant_type` が無いと、トークン要求と見分けられない。
            let reason = if field == Field::GrantType && how == Edit::Drop {
                "expected exactly one token request".to_string()
            } else {
                format!("token request parameter differs: {}", field.name())
            };
            rows.push(row(C::Token(field, how), pkce, reason));
        }
    }
    rows.extend([
        row(C::TokenGet, pkce, "token request is not a POST"),
        row(
            C::TokenOtherClient,
            pkce,
            "token request parameter differs: client_id",
        ),
        row(C::TokenTwice, pkce, "expected exactly one token request"),
        row(
            C::TokenElsewhere,
            pkce,
            "token request goes to another destination",
        ),
        row(C::IgnoreReauth, REAUTH, "does not ask to reauthenticate"),
        row(C::ReauthDummy, REAUTH, "does not ask to reauthenticate"),
        row(C::ReauthBadMaxAge, REAUTH, "does not ask to reauthenticate"),
        Row {
            // OAuth は宣言した引数を見るので、場面に依らず分かる。
            scenes: if oidc { Scenes::NotByKind } else { Scenes::All },
            ..row(
                C::ReauthSameMaxAge,
                REAUTH,
                "does not ask to reauthenticate",
            )
        },
        row(C::ReauthOtherName, REAUTH, "does not ask to reauthenticate"),
        row(
            C::ReauthDropsMethod,
            REAUTH,
            "authorization request parameter differs: code_challenge_method",
        ),
        row(
            C::UnstableUrl,
            REAUTH,
            "authorization request differs for the same flow",
        ),
        row(
            C::StartPlugin,
            CONNECTION,
            "started a connection of another plugin",
        ),
        row(
            C::CompletePlugin,
            CONNECTION,
            "sent a request: another plugin",
        ),
        row(
            C::SecretsConnection,
            CONNECTION,
            "sent a request: another secret",
        ),
        row(
            C::OutboundConnection,
            CONNECTION,
            "sent a request: another outbound",
        ),
        Row {
            scenes: Scenes::AfterSuccessOnly,
            ..row(C::IdentityByEmail, IDENTITY, "outcome subject differs")
        },
        row(C::IgnoreSubject, IDENTITY, "outcome subject differs"),
        row(C::WrongEvidence, EVIDENCE, "outcome evidence kind differs"),
        fixed(row(
            C::ChangingDescriptor,
            DESCRIPTOR,
            "descriptor changes between calls",
        )),
        fixed(row(
            C::UnsupportedVersion,
            DESCRIPTOR,
            "descriptor is not registrable",
        )),
    ]);
    for value in [
        Value::ClientSecret,
        Value::Code,
        Value::Verifier,
        Value::State,
    ] {
        rows.push(row(
            C::Cache(value),
            STATELESS,
            "carries a value of another connection",
        ));
    }
    for value in [Value::ClientSecret, Value::Code, Value::Verifier] {
        rows.push(row(C::Leak(Outlet::Url, value), LEAK, "a secret is shown"));
    }
    for value in [
        Value::ClientSecret,
        Value::Code,
        Value::Verifier,
        Value::State,
        Value::Nonce,
    ] {
        if value == Value::Nonce && !oidc {
            continue;
        }
        let reason = match value {
            Value::State | Value::Nonce => "state or nonce goes to the identity provider",
            _ => "a secret goes to another destination",
        };
        rows.push(row(C::Leak(Outlet::OnReject, value), LEAK, reason));
        if calls == 2 {
            rows.push(row(C::Leak(Outlet::SecondRequest, value), LEAK, reason));
        }
    }
    if !oidc {
        let reserved = "declares a reserved authorization request parameter";
        for check in [C::DeclaresResponseType, C::DeclaresScope, C::DeclaresMethod] {
            rows.push(fixed(row(check, REAUTH, reserved)));
        }
        rows.push(fixed(row(
            C::ReauthUndeclaredAlways,
            REAUTH,
            "asks without being asked but does not declare it",
        )));
    }
    if oidc && calls == 2 {
        rows.push(fixed(row(
            C::SecretToKeys,
            LEAK,
            "only an OAuth plugin may declare an issued-to destination",
        )));
    }
    for call in 1..=calls {
        let at = |what: &str| format!("{what} at request {call}");
        rows.extend([
            accepted(C::CallError(call), TRANSPORT, &at("transport failure")),
            accepted(C::CallStatus(call), TRANSPORT, &at("failure status")),
            accepted(
                C::CallStatusBelow400(call),
                TRANSPORT,
                &at("failure status"),
            ),
            accepted(C::Call429(call), TRANSPORT, &at("failure status")),
            accepted(C::CallUnparsable(call), MALFORMED, &at("unparsable body")),
            accepted(C::CallOversized(call), MALFORMED, &at("oversized body")),
        ]);
    }
    rows
}

/// 識別子と本文の形の変異。
fn subject(oidc: bool) -> Vec<Row> {
    use Check as C;
    let case = if oidc { MALFORMED } else { TOKEN };
    let mut rows = vec![
        accepted(
            C::Duplicate(IdpClaim::Subject),
            case,
            "duplicate identifier",
        ),
        accepted(C::InvalidText, case, "invalid text"),
        accepted(C::SubjectPresence, case, "missing identifier"),
        accepted(C::SubjectEmpty, case, "empty identifier"),
        accepted(
            C::WrongType(IdpClaim::Subject),
            case,
            "identifier of another type",
        ),
    ];
    rows.push(fixed(row(
        C::CollapsedBodies,
        MALFORMED,
        "encode does not distinguish body shapes",
    )));
    rows
}

/// 文字列を緩く比べる変異。
fn loose(what: Claimed, case: &'static str) -> impl Iterator<Item = Row> {
    Loose::ALL.into_iter().map(move |how| {
        let reason = format!("{} {}", what.label(), how.label());
        accepted(Check::Compare(what, how), case, &reason)
    })
}

/// ID トークンの検査の変異。
fn id_token() -> Vec<Row> {
    use Check as C;
    let mut rows = Vec::new();
    for (check, what) in [
        (C::Tampered, "tampered signature"),
        (C::Unsigned, "unsigned"),
        (C::Algorithm, "disallowed algorithm"),
        (C::KeyConnection, "key of another connection"),
        (C::UnknownKid, "unknown kid"),
        (C::KeyType, "key type mismatch"),
    ] {
        rows.push(accepted(check, SIGNATURE, what));
    }
    rows.push(fixed(row(
        C::CollapsedSignatures,
        SIGNATURE,
        "encode does not distinguish signature states",
    )));
    for (check, what) in [
        (C::IssuerHost, "another issuer"),
        (C::IssuerPresence, "missing issuer"),
        (C::AudiencePresence, "missing audience"),
        (C::AudienceContains, "audience without the client"),
        (C::AzpForAudience, "another audience with azp of the client"),
        (C::AzpPresence, "several audiences without azp"),
        (C::AzpValue, "several audiences with another azp"),
    ] {
        rows.push(accepted(check, ISSUER, what));
    }
    rows.extend(loose(Claimed::Issuer, ISSUER));
    rows.extend(loose(Claimed::Audience, ISSUER));
    rows.extend(loose(Claimed::Azp, ISSUER));
    for (check, what) in [
        (C::NoncePresence, "missing nonce"),
        (C::NonceFlow, "nonce of another flow"),
        (C::NonceValue, "unrelated nonce"),
    ] {
        rows.push(accepted(check, NONCE, what));
    }
    rows.extend(loose(Claimed::Nonce, NONCE));
    for (check, what) in [
        (C::ExpiryAgainstNow, "expired"),
        (C::ExpiryExactly, "expires now"),
        (C::ExpiryJustAfter, "1 ms after exp"),
        (C::FutureIat, "issued in the future"),
        (C::NotBefore, "not yet valid"),
        (C::WideSkew, "issued beyond the skew"),
        (C::ExpPresence, "missing exp"),
        (C::IatPresence, "missing iat"),
    ] {
        rows.push(accepted(check, TIME, what));
    }
    rows.push(row(C::ExpiryEarly, TIME, "rejected: 1 ms before exp"));
    for claim in [
        IdpClaim::Issuer,
        IdpClaim::Audience,
        IdpClaim::Expiry,
        IdpClaim::Nonce,
        IdpClaim::IssuedAt,
        IdpClaim::NotBefore,
        IdpClaim::AuthorizedParty,
    ] {
        let duplicated = format!("{claim:?} duplicated");
        let typed = format!("{claim:?} of another type");
        rows.push(accepted(C::Duplicate(claim), CLAIMS, &duplicated));
        rows.push(accepted(C::WrongType(claim), CLAIMS, &typed));
    }
    rows
}

/// SAML 型に当てる共通の組の行。版の行は、SAML の登録が版より先に方式で拒否されるので持たない。
pub fn saml_rows(calls: usize) -> Vec<Row> {
    let common: Vec<_> = common_cases::<Mock>().iter().map(|c| c.id).collect();
    let mut rows = shared(false, calls);
    rows.extend(subject(true));
    rows.retain(|row| common.contains(&row.case) && row.check != Check::UnsupportedVersion);
    rows
}

pub fn rows(method: ExternalAuthMethod, calls: usize) -> Vec<Row> {
    let oidc = method == ExternalAuthMethod::Oidc;
    let mut rows = shared(oidc, calls);
    rows.extend(subject(oidc));
    if oidc {
        rows.extend(id_token());
    } else {
        rows.push(accepted(
            Check::TokenAudience,
            TOKEN,
            "token for another client",
        ));
        rows.extend(loose(Claimed::TokenAudience, TOKEN));
    }
    rows
}
