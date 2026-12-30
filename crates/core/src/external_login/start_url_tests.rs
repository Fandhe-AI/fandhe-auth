//! 開始の Plugin の段と認可要求の URL の照合の試験（`D-2026-12-27-1` の (3)(g)(c)・`PLG-6`・`PLG-20`・`THRT-25`）。
//! 値は合成で、代替の口は試験ビルドだけに置く（`DPOL-28`〜`DPOL-32`）。〔モック〕の範囲で、行の確定に数えない（`ACPT-7`）。

use std::future::Future;
use std::sync::LazyLock;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use fandhe_auth_secret::SecretString;

use super::binding_tests::MapPort;
use super::connection_registry::ConnectionRegistry;
use super::connection_secrets_tests::{A, B, CountingStore, poll_once, shared_fake};
use super::connection_status::ConnectionStatus;
use super::connection_status_tests::{Answer, SwitchLookup, bind, conn};
use super::connection_validate::{MethodConfig, validate_connection};
use super::connection_validate_tests as fixtures;
use super::flow_store_tests::{EXP, KeyMap, run};
use super::nonce_tests::MapNoncePort;
use super::pkce_tests::{MapCipher, NullDigest};
use super::secrecy_scan::error_surface;
use super::start::{
    BeginInput, PluginBeginPort, StartPorts, StartedExternalLogin, start_external_login,
};
use super::state_tests::Seq;
use super::{BeginError, BeginPorts, BeginRejectReason as R, FlowPurpose, PluginError, PluginId};
use crate::external_login::BeginRequest;
use crate::plugin_registry::{ExternalAuthMethod, PluginDescriptor, PluginRegistry};
use crate::secret_provider::SecretError;
use crate::secret_provider::fake::{FakeSecretProvider, Injected};

/// `ids` の接続を、`plugin-a` の OIDC の接続として登録した登録簿。接続 [`B`] は登録値が違う。
pub(super) fn registry(ids: &[&str]) -> ConnectionRegistry {
    let plugins = super::plugin_check_tests::registry_of(&["plugin-a"]);
    let mut out = ConnectionRegistry::new();
    for id in ids {
        let mut config = fixtures::oidc(id);
        config.plugin_id = PluginId::new("plugin-a").unwrap();
        if let MethodConfig::Oidc { config, .. } = &mut config.method
            && *id == B
        {
            config.client_id = Some("client-b".to_owned());
            config.redirect_uri = Some("https://rp.example/b".to_owned());
        }
        let valid = validate_connection(config, &plugins, &["https://auth.example"]).unwrap();
        out.register_for_test(valid).unwrap();
    }
    out
}

/// URL の引数。順は名前と値の組の並び。
type Params = Vec<(&'static str, String)>;

/// 受け取った値だけから、照合に合う引数を作る。
fn correct(input: &BeginInput<'_>) -> (String, Params) {
    let (endpoint, client_id, redirect_uri, scopes) = match input.connection().method_config() {
        MethodConfig::Oidc { config, .. } => (
            config.authorization_endpoint.clone(),
            config.client_id.clone(),
            config.redirect_uri.clone(),
            config.allowed_scopes.clone(),
        ),
        MethodConfig::OAuth { config, .. } => (
            config.authorization_endpoint.clone(),
            config.client_id.clone(),
            config.redirect_uri.clone(),
            config.allowed_scopes.clone(),
        ),
        MethodConfig::Saml(_) => unreachable!("SAML is not registrable"),
    };
    let mut params = vec![
        ("response_type", "code".to_owned()),
        ("client_id", client_id.unwrap()),
        ("redirect_uri", redirect_uri.unwrap()),
        ("state", input.state().expose().to_owned()),
        // `+` は空白に復号される。
        ("scope", scopes.join("+")),
        ("code_challenge", input.code_challenge().as_str().to_owned()),
        ("code_challenge_method", "S256".to_owned()),
    ];
    if let Some(nonce) = input.nonce() {
        params.push(("nonce", nonce.expose().to_owned()));
    }
    (endpoint.unwrap(), params)
}

fn join(endpoint: &str, params: &Params) -> String {
    let query: Vec<String> = params.iter().map(|(n, v)| format!("{n}={v}")).collect();
    format!("{endpoint}?{}", query.join("&"))
}

fn set(params: &mut Params, name: &str, value: &str) {
    params.iter_mut().find(|(n, _)| *n == name).unwrap().1 = value.to_owned();
}

type Change = fn(&mut String, &mut Params);

/// 正しい URL を `change` で崩して返す Plugin。返した文字列と呼ばれた回数を残す。
pub(super) struct UrlPlugin {
    declared: PluginDescriptor,
    change: Change,
    pub(super) returned: Mutex<Vec<SecretString>>,
}

/// `plugin-a` の OIDC の Plugin の申告。
fn oidc_a() -> &'static PluginDescriptor {
    static DECLARED: LazyLock<PluginDescriptor> =
        LazyLock::new(|| fixtures::descriptor("plugin-a", ExternalAuthMethod::Oidc));
    &DECLARED
}

impl UrlPlugin {
    pub(super) fn honest() -> Self {
        Self::changed(|_, _| {})
    }

    fn changed(change: Change) -> Self {
        Self {
            declared: oidc_a().clone(),
            change,
            returned: Mutex::new(Vec::new()),
        }
    }

    /// 申告する記述子を差し替える。
    fn declaring(declared: PluginDescriptor) -> Self {
        let mut out = Self::honest();
        out.declared = declared;
        out
    }

    fn calls(&self) -> usize {
        self.returned.lock().unwrap().len()
    }
}

impl PluginBeginPort for UrlPlugin {
    fn descriptor(&self) -> &PluginDescriptor {
        &self.declared
    }

    async fn begin(&self, input: &BeginInput<'_>) -> Result<SecretString, PluginError> {
        let (mut endpoint, mut params) = correct(input);
        (self.change)(&mut endpoint, &mut params);
        let url = join(&endpoint, &params);
        let kept = SecretString::new(url.clone());
        self.returned.lock().unwrap().push(kept);
        Ok(SecretString::new(url))
    }
}

/// 有効な接続として答える口。
pub(super) fn active_status() -> SwitchLookup {
    SwitchLookup::new(Answer::Status(ConnectionStatus::Enabled))
}

struct StartEnv {
    connections: ConnectionRegistry,
    plugins: PluginRegistry,
    status: SwitchLookup,
    secrets: FakeSecretProvider,
    keys: KeyMap,
    store: CountingStore,
    seq: Seq,
    binding: MapPort,
    cipher: MapCipher,
    nonce: MapNoncePort,
}

impl StartEnv {
    fn new() -> Self {
        Self {
            connections: registry(&[A, B]),
            plugins: super::plugin_check_tests::registry_of(&["plugin-a"]),
            status: active_status(),
            secrets: shared_fake(),
            keys: KeyMap::default(),
            store: CountingStore::default(),
            seq: Seq::new(),
            binding: MapPort::new(),
            cipher: MapCipher::new(),
            nonce: MapNoncePort::new(),
        }
    }

    fn start(
        &self,
        connection: &str,
        plugin: &impl PluginBeginPort,
    ) -> Result<StartedExternalLogin, BeginError> {
        run(self.begin_future(connection, plugin))
    }

    fn begin_future<'a, B: PluginBeginPort>(
        &'a self,
        connection: &str,
        plugin: &'a B,
    ) -> impl Future<Output = Result<StartedExternalLogin, BeginError>> + 'a {
        let req = BeginRequest::new(conn(connection), FlowPurpose::Login, bind("b-1"));
        start_external_login(
            &req,
            &self.connections,
            &self.plugins,
            super::flow_ttl_tests::expiry_at(EXP),
            StartPorts {
                begin: BeginPorts {
                    rng: &self.seq,
                    binding: &self.binding,
                    digest: &NullDigest,
                    cipher: &self.cipher,
                    nonce: &self.nonce,
                },
                status: &self.status,
                secrets: &self.secrets,
                plugin,
                keys: &self.keys,
                store: &self.store,
            },
        )
    }

    fn puts(&self) -> usize {
        self.store.puts.load(Ordering::SeqCst)
    }

    /// 拒否の理由を返し、保存していないことを確かめる。
    fn refused(&self, connection: &str, plugin: &impl PluginBeginPort) -> BeginError {
        let err = self.start(connection, plugin).unwrap_err();
        assert_eq!(self.puts(), 0);
        err
    }
}

/// OAuth 2.0 の接続 1 件と、その Plugin の記述子を持つ環境。
fn oauth_env() -> StartEnv {
    let mut env = StartEnv::new();
    let plugins = fixtures::plugins();
    let valid = validate_connection(fixtures::oauth(A), &plugins, &["https://auth.example"]);
    env.connections = ConnectionRegistry::new();
    env.connections.register_for_test(valid.unwrap()).unwrap();
    env.plugins = plugins;
    env
}

#[test]
fn plg6_start_returns_the_checked_url_and_stores_once() {
    for env in [StartEnv::new(), oauth_env()] {
        let method = env
            .connections
            .connection(&conn(A))
            .unwrap()
            .method_config()
            .method();
        let plugin = match method {
            ExternalAuthMethod::OAuth => {
                UrlPlugin::declaring(fixtures::descriptor("p-oauth", method))
            }
            _ => UrlPlugin::honest(),
        };
        let started = env.start(A, &plugin).unwrap();
        assert_eq!(env.puts(), 1);
        assert_eq!(plugin.calls(), 1);
        assert_eq!(started.outcome().pinned().connection_id().as_str(), A);
        let url = started.into_authorization_url().into_secret();
        assert_eq!(url.expose(), plugin.returned.lock().unwrap()[0].expose());
    }
}

#[test]
fn plg6_wrong_urls_are_refused_before_the_store() {
    let cases: [(&str, Change); 14] = [
        ("other host", |e, _| {
            *e = "https://other.example/authorize".to_owned()
        }),
        ("longer path", |e, _| e.push_str("/x")),
        ("other client_id", |_, p| set(p, "client_id", "client-b")),
        ("other redirect_uri", |_, p| {
            set(p, "redirect_uri", "https://rp.example/b")
        }),
        ("other state", |_, p| set(p, "state", &"0".repeat(32))),
        ("no state", |_, p| p.retain(|(n, _)| *n != "state")),
        ("no nonce", |_, p| p.retain(|(n, _)| *n != "nonce")),
        ("other nonce", |_, p| set(p, "nonce", &"0".repeat(32))),
        ("other challenge", |_, p| {
            set(p, "code_challenge", &"A".repeat(43))
        }),
        ("no challenge", |_, p| {
            p.retain(|(n, _)| *n != "code_challenge")
        }),
        ("plain", |_, p| set(p, "code_challenge_method", "plain")),
        ("verifier", |_, p| p.push(("code_verifier", "v".repeat(43)))),
        ("client_secret", |_, p| {
            p.push(("client_secret", "x".to_owned()))
        }),
        ("duplicated state", |_, p| p.push(("state", "x".to_owned()))),
    ];
    for (name, change) in cases {
        let env = StartEnv::new();
        let plugin = UrlPlugin::changed(change);
        let err = env.refused(A, &plugin);
        assert_eq!(err.reason(), R::AuthorizationUrlRejected, "{name}");
        assert_eq!(plugin.calls(), 1, "{name}");
    }
}

// D-2026-12-29-1 の (3)(k)・D-2026-12-30-7 の (3)(f): scope が無い・登録の範囲の外なら、OIDC も OAuth 2.0 も保存の前に拒否する。
#[test]
fn plg6_missing_or_unregistered_scope_is_refused_before_the_store() {
    let cases: [(&str, Change); 2] = [
        ("no scope", |_, p| p.retain(|(n, _)| *n != "scope")),
        ("unregistered scope", |_, p| {
            let found = p.iter_mut().filter(|(n, _)| *n == "scope");
            found.for_each(|(_, v)| v.push_str("+admin"));
        }),
    ];
    for (name, change) in cases {
        let mut oauth =
            UrlPlugin::declaring(fixtures::descriptor("p-oauth", ExternalAuthMethod::OAuth));
        oauth.change = change;
        for (env, plugin) in [
            (StartEnv::new(), UrlPlugin::changed(change)),
            (oauth_env(), oauth),
        ] {
            let err = env.refused(A, &plugin);
            assert_eq!(err.reason(), R::AuthorizationUrlRejected, "{name}");
            assert_eq!(plugin.calls(), 1, "{name}");
        }
    }
}

#[test]
fn plg6_oauth_url_with_a_nonce_is_refused() {
    let env = oauth_env();
    let mut plugin =
        UrlPlugin::declaring(fixtures::descriptor("p-oauth", ExternalAuthMethod::OAuth));
    plugin.change = |_, p| p.push(("nonce", "x".to_owned()));
    assert_eq!(
        env.refused(A, &plugin).reason(),
        R::AuthorizationUrlRejected
    );
}

/// 最初の 1 回だけ正しい URL を作り、以後は同じものを返す Plugin。
#[derive(Default)]
struct Replay(Mutex<Option<SecretString>>);

impl PluginBeginPort for Replay {
    fn descriptor(&self) -> &PluginDescriptor {
        oidc_a()
    }

    async fn begin(&self, input: &BeginInput<'_>) -> Result<SecretString, PluginError> {
        let (endpoint, params) = correct(input);
        let mut kept = self.0.lock().unwrap();
        let url = kept.get_or_insert_with(|| SecretString::new(join(&endpoint, &params)));
        Ok(SecretString::new(url.expose().to_owned()))
    }
}

// PLG-5: 前回の開始の値を含む URL は、次の開始では通らない。
#[test]
fn plg5_url_of_an_earlier_start_is_refused() {
    let env = StartEnv::new();
    let plugin = Replay::default();
    env.start(A, &plugin).unwrap();
    let err = env.start(A, &plugin).unwrap_err();
    assert_eq!(err.reason(), R::AuthorizationUrlRejected);
    assert_eq!(env.puts(), 1);
}

struct Failing;

impl PluginBeginPort for Failing {
    fn descriptor(&self) -> &PluginDescriptor {
        oidc_a()
    }

    async fn begin(&self, _: &BeginInput<'_>) -> Result<SecretString, PluginError> {
        Err(PluginError::InvalidResponse)
    }
}

#[test]
fn thrt25_plugin_error_is_refused_before_the_store() {
    let env = StartEnv::new();
    assert_eq!(env.refused(A, &Failing).reason(), R::PluginRejected);
}

// PLG-1・PLG-23・PLG-43: 接続を使えない開始は、秘密を引かず Plugin も呼ばない。
#[test]
fn plg23_unusable_connection_never_reaches_the_secret_or_the_plugin() {
    type Break = fn(&mut StartEnv);
    let cases: [(&str, Break, R); 8] = [
        (
            "unregistered",
            |e| e.connections = ConnectionRegistry::new(),
            R::ConnectionUnknown,
        ),
        (
            "plugin unregistered",
            |e| e.plugins = PluginRegistry::new(),
            R::PluginNotRegistered,
        ),
        (
            "plugin of another method",
            |e| {
                let mut plugins = PluginRegistry::new();
                let oidc = fixtures::descriptor("plugin-a", ExternalAuthMethod::OAuth);
                plugins.register(oidc).unwrap();
                e.plugins = plugins;
            },
            R::RegistrationMismatch,
        ),
        (
            "disabled",
            |e| e.status.set(Answer::Status(ConnectionStatus::Disabled)),
            R::ConnectionDisabled,
        ),
        (
            "status unknown",
            |e| e.status.set(Answer::Unknown),
            R::ConnectionUnknown,
        ),
        (
            "status of another id",
            |e| {
                e.status
                    .set(Answer::Other(B.to_owned(), ConnectionStatus::Enabled))
            },
            R::ConnectionUnknown,
        ),
        (
            "status failed",
            |e| e.status.set(Answer::Fail),
            R::ConnectionStatusUnavailable,
        ),
        (
            "no secret",
            |e| {
                e.secrets
                    .set_outcome(&conn(A), Injected::Fail(SecretError::Missing))
            },
            R::SecretUnavailable,
        ),
    ];
    for (name, change, want) in cases {
        let mut env = StartEnv::new();
        change(&mut env);
        let plugin = UrlPlugin::honest();
        assert_eq!(env.refused(A, &plugin).reason(), want, "{name}");
        assert_eq!(plugin.calls(), 0, "{name}");
        let asked = usize::from(want == R::SecretUnavailable);
        assert_eq!(env.secrets.requests().len(), asked, "{name}");
    }
}

// PLG-1: 口の申告が登録した記述子とどれか 1 欄でも違えば、秘密を引かず、URL を作らせず、保存しない。
#[test]
fn plg1_port_declaring_another_plugin_is_refused_before_the_secret() {
    let [version, source] = fixtures::drifted("plugin-a");
    let cases = [
        fixtures::descriptor("plugin-b", ExternalAuthMethod::Oidc),
        fixtures::descriptor("plugin-a", ExternalAuthMethod::OAuth),
        version,
        source,
    ];
    for (index, declared) in cases.into_iter().enumerate() {
        let env = StartEnv::new();
        let plugin = UrlPlugin::declaring(declared);
        let err = env.refused(A, &plugin);
        assert_eq!(err.reason(), R::RegistrationMismatch, "{index}");
        assert_eq!(env.secrets.requests().len(), 0, "{index}");
        assert_eq!(plugin.calls(), 0, "{index}");
    }
}

// PLG-1・PLG-42: 登録簿の先頭でない接続で始めると、その接続の登録値が URL に入り、状態の口にその ID が渡る。
#[test]
fn plg1_start_uses_the_values_of_the_requested_connection() {
    let env = StartEnv::new();
    let plugin = UrlPlugin::honest();
    let started = env.start(B, &plugin).unwrap();
    assert_eq!(started.outcome().pinned().connection_id().as_str(), B);
    assert_eq!(env.status.asked(), [B]);
    let url = started.into_authorization_url().into_secret();
    assert!(url.expose().contains("client_id=client-b&"));
    assert!(url.expose().contains("redirect_uri=https://rp.example/b&"));
}

/// 呼ばれた時点の秘密の問い合わせと保存の件数を残す Plugin。
struct RecordingPlugin<'a> {
    env: &'a StartEnv,
    seen: Mutex<Vec<(usize, usize)>>,
}

impl PluginBeginPort for RecordingPlugin<'_> {
    fn descriptor(&self) -> &PluginDescriptor {
        oidc_a()
    }

    async fn begin(&self, input: &BeginInput<'_>) -> Result<SecretString, PluginError> {
        let seen = (self.env.secrets.requests().len(), self.env.puts());
        self.seen.lock().unwrap().push(seen);
        let (endpoint, params) = correct(input);
        Ok(SecretString::new(join(&endpoint, &params)))
    }
}

// HOST-5: Plugin は秘密の確かめの後、状態の保存の前に 1 回だけ呼ぶ。
#[test]
fn host5_plugin_is_called_after_the_secret_and_before_the_store() {
    let env = StartEnv::new();
    let plugin = RecordingPlugin {
        env: &env,
        seen: Mutex::new(Vec::new()),
    };
    env.start(A, &plugin).unwrap();
    assert_eq!(*plugin.seen.lock().unwrap(), [(1, 0)]);
    assert_eq!(env.puts(), 1);
}

// THRT-25・SECR-11: 拒否の表示は理由によらず同じで、結果の Debug に `state`・`nonce`・URL が出ない。
#[test]
fn thrt25_refusals_look_alike_and_debug_holds_no_value() {
    let env = StartEnv::new();
    let marked = UrlPlugin::changed(|_, p| p.push(("code_verifier", "zzmarkzz".to_owned())));
    let rejected_url = env.refused(A, &marked);
    let plugin_error = env.refused(A, &Failing);
    let unknown = env.refused("unregistered", &Failing);
    let surface = error_surface(&unknown);
    for err in [&rejected_url, &plugin_error] {
        assert_eq!(error_surface(err), surface);
    }
    let url = marked.returned.lock().unwrap()[0].expose().to_owned();
    let shown = format!("{surface:?} {rejected_url:?} {rejected_url}");
    assert!(!shown.contains("zzmarkzz") && !shown.contains(&url));

    let honest = UrlPlugin::honest();
    let started = env.start(A, &honest).unwrap();
    let url = honest.returned.lock().unwrap()[0].expose().to_owned();
    let state = started.outcome().state().expose().to_owned();
    let nonce = started.outcome().nonce().unwrap().expose().to_owned();
    for shown in [format!("{started:?}"), format!("{started:#?}")] {
        for value in [&url, &state, &nonce] {
            assert!(!shown.contains(value.as_str()));
        }
    }
}

/// 応答しない Plugin。
struct Silent;

impl PluginBeginPort for Silent {
    fn descriptor(&self) -> &PluginDescriptor {
        oidc_a()
    }

    async fn begin(&self, _: &BeginInput<'_>) -> Result<SecretString, PluginError> {
        std::future::pending().await
    }
}

// HOST-5: Plugin が応答しない間は結果が出ず、future を捨てても状態は保存されない。
#[test]
fn host5_a_pending_plugin_stores_nothing() {
    let env = StartEnv::new();
    {
        let mut future = std::pin::pin!(env.begin_future(A, &Silent));
        assert!(poll_once(future.as_mut()).is_pending());
        assert!(poll_once(future.as_mut()).is_pending());
    }
    assert_eq!(env.puts(), 0);
}
