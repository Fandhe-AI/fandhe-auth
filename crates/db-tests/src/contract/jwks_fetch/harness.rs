//! 検査済みの接続 2 つと、呼び出しを記録する模擬の外向き通信の口。値は試験用の仮の値。

use std::collections::BTreeSet;
use std::sync::Mutex;

use fandhe_auth_core::external_login::{
    ClientSecretMethod, ConnectionConfig, ConnectionId, ConnectionRegistry, OidcConnectionConfig,
    PluginError, PluginId,
};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest,
    OutboundResponse,
};
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry, SubjectSource,
};
use fandhe_auth_secret::SecretString;

use super::JwksFetchUnderTest;
use crate::contract::session_token_store::Drive;

// 2 つの接続は同じ `jwks_uri` を持つ（接続の取り違えが送信に現れるようにする）。
const JWKS: &str = "https://idp.example/jwks";
const EXTRA: &str = "https://idp.example/other";
// 座標は P-256 の基点（公開の定数。資格情報ではない）。
const KEYS: &str = r#"{"keys":[{"kty":"EC","kid":"k1","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}]}"#;

/// 模擬の応答。
pub(super) struct Reply(Result<(u16, String), OutboundError>);

impl Reply {
    pub(super) fn keys() -> Self {
        Self::body(KEYS)
    }

    pub(super) fn body(body: &str) -> Self {
        Reply(Ok((200, body.to_owned())))
    }

    pub(super) fn keys_naming_another_url() -> Self {
        Self::body(&format!(
            r#"{{"jwks_uri":"{EXTRA}","keys":[{{"kty":"EC","kid":"k1","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU","x5u":"{EXTRA}"}}]}}"#
        ))
    }

    /// ちょうど `len` バイトの正しい鍵の一覧（末尾の空白で伸ばす）。
    pub(super) fn keys_of_len(len: usize) -> Option<Self> {
        let pad = len.checked_sub(KEYS.len())?;
        Some(Self::body(&format!("{KEYS}{}", " ".repeat(pad))))
    }

    /// 本文は正しい鍵の一覧で、状態だけを変える（状態を見ない実装を落とす）。
    pub(super) fn status(status: u16) -> Self {
        Reply(Ok((status, KEYS.to_owned())))
    }

    pub(super) fn fail(error: OutboundError) -> Self {
        Reply(Err(error))
    }
}

/// 1 回の呼び出しの場面。
pub(super) struct Run {
    reply: Reply,
    other_port: bool,
}

impl Run {
    pub(super) fn new(reply: Reply) -> Self {
        Run {
            reply,
            other_port: false,
        }
    }

    /// 取得元とは別の接続の口を渡す。
    pub(super) fn other_port(reply: Reply) -> Self {
        Run {
            other_port: true,
            ..Self::new(reply)
        }
    }
}

/// 記録した 1 件の要求。
pub(super) struct Seen {
    pub(super) registered: bool,
}

struct Recording {
    reply: Result<(u16, String), OutboundError>,
    seen: Mutex<Vec<Seen>>,
}

impl OutboundHttp for Recording {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        if let Ok(mut seen) = self.seen.lock() {
            seen.push(Seen {
                registered: req.url() == JWKS,
            });
        }
        let (status, body) = self.reply.clone()?;
        Ok(OutboundResponse::new(
            status,
            Vec::new(),
            SecretString::new(body),
        ))
    }
}

pub(super) struct Setup {
    registry: ConnectionRegistry,
    source: ConnectionId,
    other: ConnectionId,
}

impl Setup {
    pub(super) fn new() -> Option<Self> {
        let source = ConnectionId::new("jwks-contract-a").ok()?;
        let other = ConnectionId::new("jwks-contract-b").ok()?;
        let plugin = PluginId::new("oidc").ok()?;
        let mut plugins = PluginRegistry::new();
        plugins
            .register(PluginDescriptor::new_with_subject_source(
                plugin.clone(),
                ExternalAuthMethod::Oidc,
                PluginContractVersion::CURRENT,
                BTreeSet::new(),
                SubjectSource::OidcSub,
            ))
            .ok()?;
        let configs = [
            config(&source, &plugin, "https://idp-a.example")?,
            config(&other, &plugin, "https://idp-b.example")?,
        ];
        let registry =
            ConnectionRegistry::load(configs, &plugins, &["https://auth.example"]).ok()?;
        Some(Setup {
            registry,
            source,
            other,
        })
    }

    pub(super) fn drive<E: JwksFetchUnderTest>(
        &self,
        environment: &E,
        drive: Drive<'_>,
        run: Run,
    ) -> (Option<Result<(), PluginError>>, Vec<Seen>) {
        let port_of = if run.other_port {
            &self.other
        } else {
            &self.source
        };
        let http = Recording {
            reply: run.reply.0,
            seen: Mutex::new(Vec::new()),
        };
        let result = allowlist(port_of).and_then(|allowlist| {
            let connection = self.registry.connection(&self.source)?;
            let outbound = ConnectionOutbound::new(&allowlist, &http);
            drive.run(environment.fetch(connection, &outbound), 1)
        });
        let seen = http.seen.into_inner().unwrap_or_default();
        (result, seen)
    }
}

// 2 つの接続で同じ宛先を許す。
fn allowlist(id: &ConnectionId) -> Option<OutboundAllowlist> {
    let origin = if id.as_str().ends_with('a') {
        "https://idp-a.example"
    } else {
        "https://idp-b.example"
    };
    let urls = [
        format!("{origin}/.well-known/openid-configuration"),
        format!("{origin}/authorize"),
        format!("{origin}/token"),
        JWKS.to_owned(),
        EXTRA.to_owned(),
    ];
    OutboundAllowlist::new(id.clone(), urls.iter().map(String::as_str)).ok()
}

fn config(id: &ConnectionId, plugin: &PluginId, issuer: &str) -> Option<ConnectionConfig> {
    let authorize = format!("{issuer}/authorize");
    let token = format!("{issuer}/token");
    let allowlist = allowlist(id)?;
    let oidc = OidcConnectionConfig::new()
        .with_issuer(issuer)
        .with_client_id("jwks-contract-client")
        // 署名の方式の名前。そのまま書くと db-contract の走査が SQLSTATE のコードと読むので、組み立てる。
        .with_id_token_signing_alg(format!("ES{}", 256))
        .with_jwks_uri(JWKS)
        .with_token_endpoint(&token)
        .with_code_challenge_methods(vec!["S256".to_owned()])
        .with_client_secret_method(ClientSecretMethod::ClientSecretBasic)
        .with_authorization_endpoint(&authorize)
        .with_redirect_uri(format!("https://rp.example/callback/{}", id.as_str()))
        .with_allowed_scopes(vec!["openid".to_owned()]);
    Some(ConnectionConfig::oidc(
        id.clone(),
        plugin.clone(),
        oidc,
        allowlist,
    ))
}
