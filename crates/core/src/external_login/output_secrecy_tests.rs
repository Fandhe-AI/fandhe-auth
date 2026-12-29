//! ログとイベントに出る表示に秘密値が出ないことの試験（TASK-741 4/6・5/6）。
//!
//! 根拠: `PLG-38`・`PLG-32`・`SECR-11`・`SECR-23`・`AAUD-30`・`AAUD-31`・`HOST-10`・`HOST-13`・`THRT-25`。
//! core はログを持たない（`DPOL-1`）。組込み先と Plugin が記録しうる値の `Display`・`Debug`・`{:#?}`・`source()` を、
//! `secrecy_scan` の登録簿に掛けて検出 0 件と、値・長さへの非依存を確かめる。走査の検出力は `secrecy_mutation_tests`。
//! この試験の合格を `PLG-38` を満たしたことと読まない（CG-2・ACPT-7）。
//! 失敗の文言には件数と面の名前だけを出す。登録簿の値は実行時に作り、ソースに置かない（`SECR-23`）。

use super::complete_error::CompleteRejectReason as R;
use super::plugin_error::PluginError as P;
use super::secrecy_scan::{
    Kind, Registry, assert_clean, assert_value_independent, dumps, error_surface, get, hex,
    random_bytes, registry,
};
use super::{
    BeginError, BeginOutcome, BeginPorts, BeginRejectReason, BeginRequest, BrowserBinding,
    CompleteError, ConnectionId, ConnectionLookup, FlowId, FlowPurpose, PluginId,
    RegisteredConnection, begin_external_login,
};
use crate::outbound_http::{OutboundError, OutboundMethod, OutboundRequest, OutboundResponse};
use crate::ports::{Rng, RngError};
use crate::secret_provider::ConnectionSecrets;
use fandhe_auth_secret::SecretString;

/// 乱数の代替。秘密値は持たない。
struct RandRng;

impl Rng for RandRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        buf.copy_from_slice(&random_bytes(buf.len()));
        Ok(())
    }
}

struct DownRng;

impl Rng for DownRng {
    fn fill(&self, _: &mut [u8]) -> Result<(), RngError> {
        Err(RngError::Unavailable)
    }
}

fn cid(s: &str) -> ConnectionId {
    ConnectionId::new(s).unwrap()
}

fn conn(c: &str) -> RegisteredConnection {
    RegisteredConnection::new(cid(c), PluginId::new("plugin-a").unwrap())
}

enum Lookup {
    Exact(&'static str),
    AlwaysOther,
}

impl ConnectionLookup for Lookup {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        match self {
            Self::Exact(c) => (id.as_str() == *c).then(|| conn(c)),
            Self::AlwaysOther => Some(conn("corp-idp")),
        }
    }
}

fn request(id: &str, purpose: FlowPurpose, binding: &SecretString) -> BeginRequest {
    BeginRequest::new(
        cid(id),
        purpose,
        BrowserBinding::new(SecretString::new(binding.expose().to_owned())),
    )
}

fn begin(req: &BeginRequest, lookup: &Lookup, rng: &dyn Rng) -> Result<BeginOutcome, BeginError> {
    begin_external_login(
        req,
        lookup,
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(1_000),
        BeginPorts {
            rng,

            binding: &super::binding_tests::MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
}

/// 開始の成功の面（結び付けの値は登録簿から取る）と、作られた `state`。
fn begin_success_surface(reg: &Registry) -> (Vec<String>, String) {
    let req = request("corp-idp", FlowPurpose::Login, get(reg, Kind::Binding));
    let out = begin(&req, &Lookup::Exact("corp-idp"), &RandRng).unwrap();
    let mut outs = Vec::new();
    outs.extend(dumps(&req));
    outs.extend(dumps(&out));
    outs.extend(dumps(out.flow_state()));
    outs.extend(dumps(out.pinned()));
    outs.extend(dumps(out.state()));
    (outs, out.state().expose().to_owned())
}

/// 開始の拒否 5 経路（`probe` は要求の `connection_id` に入る攻撃者の選べる値）。
fn begin_rejections(reg: &Registry) -> Vec<BeginError> {
    let binding = get(reg, Kind::Binding);
    let probe = get(reg, Kind::Probe).expose().to_owned();
    let login = |id: &str| request(id, FlowPurpose::Login, binding);
    vec![
        begin(&login(&probe), &Lookup::Exact("corp-idp"), &RandRng),
        begin(&login(&probe), &Lookup::AlwaysOther, &RandRng),
        begin(
            &request("corp-idp", FlowPurpose::Link, binding),
            &Lookup::Exact("corp-idp"),
            &RandRng,
        ),
        begin(
            &request("corp-idp", FlowPurpose::StepUp, binding),
            &Lookup::Exact("corp-idp"),
            &RandRng,
        ),
        begin(&login("corp-idp"), &Lookup::Exact("corp-idp"), &DownRng),
        begin_external_login(
            &login("corp-idp"),
            &Lookup::Exact("corp-idp"),
            &super::plugin_check_tests::registry_of(&[]),
            FlowId::new("flow-1").unwrap(),
            super::flow_ttl_tests::expiry_at(1_000),
            BeginPorts {
                rng: &RandRng,

                binding: &super::binding_tests::MapPort::new(),

                digest: &super::pkce_tests::NullDigest,
                verifier_cipher: &super::pkce_tests::MapCipher::new(),
                nonce: &super::nonce_tests::MapNoncePort::new(),
            },
        ),
    ]
    .into_iter()
    .map(Result::unwrap_err)
    .collect()
}

fn begin_rejection_surface(reg: &Registry) -> Vec<String> {
    begin_rejections(reg)
        .iter()
        .flat_map(error_surface)
        .collect()
}

/// 外部 IdP との交換を運ぶ型（秘密の入れ物・要求・応答・通信の誤り）の面。
fn exchange_surface(reg: &Registry) -> Vec<String> {
    let v = |k| get(reg, k);
    let secrets = ConnectionSecrets::new(cid("corp-idp"), v(Kind::ClientSecret).clone());
    // SECR-25: 秘密値を URL に載せない設計。URL には登録簿の値を入れない。
    let url = "https://idp.example.test/token".to_owned();
    let req = OutboundRequest::new(OutboundMethod::Post, url)
        .with_header(
            "authorization",
            SecretString::new(format!("Basic {}", v(Kind::ClientSecret).expose())),
        )
        .with_body(SecretString::new(format!(
            "code={}&code_verifier={}",
            v(Kind::Code).expose(),
            v(Kind::Verifier).expose()
        )));
    let resp = OutboundResponse::new(
        200,
        vec![("x-refresh".to_owned(), v(Kind::Refresh).clone())],
        SecretString::new(format!(
            "{{\"id_token\":\"{}\",\"access_token\":\"{}\",\"nonce\":\"{}\"}}",
            v(Kind::IdToken).expose(),
            v(Kind::AccessToken).expose(),
            v(Kind::Nonce).expose()
        )),
    );
    let mut outs = Vec::new();
    outs.extend(dumps(&secrets));
    outs.extend(dumps(&req));
    outs.extend(dumps(&resp));
    for e in [
        OutboundError::Denied,
        OutboundError::Tls,
        OutboundError::Timeout,
        OutboundError::Unavailable,
        OutboundError::InvalidResponse,
        OutboundError::Redirected,
    ] {
        // wildcard なしの網羅 match: 列挙子が増えたらここがコンパイルで失敗し、走査の漏れを検知する。
        match e {
            OutboundError::Denied
            | OutboundError::Tls
            | OutboundError::Timeout
            | OutboundError::Unavailable
            | OutboundError::InvalidResponse
            | OutboundError::Redirected => {}
        }
        outs.extend(error_surface(&e));
    }
    outs
}

// PLG-38: 開始の成功の出力（結び付けの値・`state`・進行中の状態）に登録簿の値が出ない。
#[test]
fn plg_38_begin_success_outputs_carry_no_registered_value() {
    let mut reg = registry();
    let (outs, state) = begin_success_surface(&reg);
    // registry() は既に Kind::State を持つ。重複させず、生成した state に差し替える。
    reg.retain(|(k, _)| *k != Kind::State);
    reg.push((Kind::State, SecretString::new(state.clone())));
    assert_clean("begin-success", &outs, &reg);
    // 陽性対照: 登録簿の値を出す面があれば数えられる。
    assert!(!super::secrecy_scan::scan(&[state], &reg).is_empty());
    assert_value_independent("begin-success", |r| begin_success_surface(r).0);
}

// PLG-32・PLG-38: 開始の拒否は全ての経路で一様で、登録簿の値を含まない。
#[test]
fn plg_32_plg_38_begin_rejections_are_uniform_and_clean() {
    let reg = registry();
    let errs = begin_rejections(&reg);
    // 全ての分類を通ったことを示す。
    let mut seen = [false; 5];
    for e in &errs {
        match e.reason() {
            BeginRejectReason::ConnectionUnknown => seen[0] = true,
            BeginRejectReason::LookupMismatch => seen[1] = true,
            BeginRejectReason::PurposeNotSupported => seen[2] = true,
            BeginRejectReason::RandomUnavailable => seen[3] = true,
            BeginRejectReason::PluginNotRegistered => seen[4] = true,
            // 結び付け・保存の拒否はこの試験の経路では出ない（binding_tests.rs・flow_store_tests.rs が確かめる）。
            // NonceProtectUnavailable は nonce_tests.rs が確かめる。
            // MethodNotSupported も出ない。SAML の記述子は今は登録できない（D-2026-12-02-4）ので、
            // 開始の入口ではこの拒否に届かない。
            // SecretUnavailable は入口の後の確かめで出る（connection_secrets_tests.rs）。
            // 登録値の不一致・接続の状態・Plugin・URL の拒否も入口の後で出る（start_url_tests.rs）。
            BeginRejectReason::BindingMissing
            | BeginRejectReason::BindingUnavailable
            | BeginRejectReason::MethodNotSupported
            | BeginRejectReason::VerifierSealUnavailable
            | BeginRejectReason::NonceProtectUnavailable
            | BeginRejectReason::StateStoreUnavailable
            | BeginRejectReason::SecretUnavailable
            | BeginRejectReason::RegistrationMismatch
            | BeginRejectReason::ConnectionDisabled
            | BeginRejectReason::ConnectionStatusUnavailable
            | BeginRejectReason::PluginRejected
            | BeginRejectReason::AuthorizationUrlRejected => {
                panic!("unexpected binding, method, store or secret rejection")
            }
        }
    }
    assert!(seen.iter().all(|s| *s), "not every rejection path was run");
    let (d, g) = (errs[0].to_string(), format!("{:?}", errs[0]));
    for (i, e) in errs.iter().enumerate() {
        assert!(
            e.to_string() == d && format!("{e:?}") == g,
            "rejection {i} differs"
        );
        assert!(
            std::error::Error::source(e).is_none(),
            "rejection {i} has a source"
        );
        assert_clean("begin-reject", &error_surface(e), &reg);
    }
    assert_value_independent("begin-reject", begin_rejection_surface);
}

// PLG-38: Plugin の誤りは、外部の応答を受けた後でも種別だけで、登録簿の値を含まない。
#[test]
fn plg_38_plugin_error_outputs_carry_no_registered_value() {
    let reg = registry();
    // 外部の応答（トークンを含む）を受けた後を想定する。応答は誤りへ入らない。
    let _resp = OutboundResponse::new(200, Vec::new(), get(&reg, Kind::AccessToken).clone());
    // wildcard なし: 種別を足すとここがコンパイルで落ちる。
    let all = [
        P::Signature,
        P::Issuer,
        P::Nonce,
        P::Claim,
        P::IdpUnavailable,
        P::InvalidResponse,
    ];
    for p in all {
        match p {
            P::Signature
            | P::Issuer
            | P::Nonce
            | P::Claim
            | P::IdpUnavailable
            | P::InvalidResponse => {}
        }
        assert_clean("plugin-error", &error_surface(&p), &reg);
    }
}

// PLG-32・PLG-38: 完了の誤りは全ての分類で同一の表示で、登録簿の値を含まない。
#[test]
fn plg_32_plg_38_complete_error_is_uniform_and_clean() {
    let reg = registry();
    let all = [
        R::StateMissing,
        R::StateConsumed,
        R::StateExpired,
        R::BindingMismatch,
        R::FlowMismatch,
        R::ConnectionMismatch,
        R::PurposeMismatch,
        R::ConnectionUnknown,
        R::ConnectionDisabled,
        R::PluginRejected,
        R::EvidenceMissing,
        R::EvidenceMismatch,
        R::MethodConfused,
        R::DescriptorMethodMismatch,
        R::DependencyUnavailable,
    ];
    // wildcard なし: 分類を足すとここがコンパイルで落ち、`all` の見直しを強いる。
    for r in all {
        match r {
            R::StateMissing
            | R::StateConsumed
            | R::StateExpired
            | R::BindingMismatch
            | R::FlowMismatch
            | R::ConnectionMismatch
            | R::PurposeMismatch
            | R::ConnectionUnknown
            | R::ConnectionDisabled
            | R::PluginRejected
            | R::EvidenceMissing
            | R::EvidenceMismatch
            | R::MethodConfused
            | R::DescriptorMethodMismatch
            | R::DependencyUnavailable => {}
        }
    }
    let first = CompleteError::new(all[0]);
    let (d, g) = (first.to_string(), format!("{first:?}"));
    for r in all {
        let e = CompleteError::new(r);
        assert!(e.to_string() == d && format!("{e:?}") == g, "{r:?} differs");
        assert!(std::error::Error::source(&e).is_none());
        assert_clean("complete-error", &error_surface(&e), &reg);
    }
}

// PLG-38・SECR-11: 外部 IdP との交換を運ぶ型の表示に登録簿の値が出ず、値・長さにも依らない。
#[test]
fn plg_38_external_exchange_carriers_do_not_print_secrets() {
    let reg = registry();
    assert_clean("exchange", &exchange_surface(&reg), &reg);
    assert_value_independent("exchange", exchange_surface);
}

// 補助の確認（面の試験ではない）: 登録簿の値が呼び出しごとに違うこと、hex の補助が期待どおりであること。
#[test]
fn registry_values_are_fresh_per_call() {
    let (a, b) = (registry(), registry());
    assert!(get(&a, Kind::Probe).expose() != get(&b, Kind::Probe).expose());
    assert!(hex(&[1, 2], false) == "0102");
}

// HOST-13: 外部ログインの種別の表示に登録簿の値が出ない。欄が無いので列挙子名だけの確認で、AAUD-30 を満たしたことではない。
#[test]
fn host_13_external_login_event_kinds_do_not_print_secrets() {
    use crate::auth_event_sink::AuthEvent as E;
    let reg = registry();
    let mut outs = Vec::new();
    outs.extend(dumps(&E::ExternalLoginStarted {}));
    outs.extend(dumps(&E::ExternalLoginBeginRejected {}));
    outs.extend(dumps(&E::ExternalLoginSucceeded {}));
    outs.extend(dumps(&E::ExternalLoginCompletionRejected {}));
    assert_clean("external-login-events", &outs, &reg);
}

// HOST-13: 連結・解除の拒否の種別も列挙子名だけの確認で、AAUD-30 を満たしたことではない。
#[test]
fn host_13_identity_link_event_kinds_do_not_print_secrets() {
    use crate::auth_event_sink::AuthEvent as E;
    let reg = registry();
    let mut outs = Vec::new();
    outs.extend(dumps(&E::ExternalIdentityLinkRejected {}));
    outs.extend(dumps(&E::ExternalIdentityUnlinkRejected {}));
    assert_clean("identity-link-events", &outs, &reg);
}

// HOST-13・AMTH-22: 方式の追加と管理操作の拒否の種別も列挙子名だけの確認で、AAUD-30・AMTH-22 の走査を満たしたことではない。
// 登録簿は外部ログインの値で、方式の秘密（TOTP の秘密・コード・API Key の値とハッシュ）の各形の走査は TASK-768。
#[test]
fn host_13_auth_method_event_kinds_do_not_print_secrets() {
    use crate::auth_event_sink::AuthEvent as E;
    let reg = registry();
    let mut outs = Vec::new();
    let detail = crate::auth_event_sink::ApiKeyEventDetail::sample();
    outs.extend(dumps(&E::ApiKeyRejected {
        detail: detail.clone(),
    }));
    outs.extend(dumps(&E::ApiKeyAccepted { detail }));
    outs.extend(dumps(&E::TotpRejected {}));
    outs.extend(dumps(&E::DeliveredCodeSendRequested {}));
    outs.extend(dumps(&E::DeliveredCodeRejected {}));
    let detail = crate::auth_event_sink::AdminActionEventDetail::sample();
    outs.extend(dumps(&E::AdminActionRejected { detail }));
    assert_clean("auth-method-events", &outs, &reg);
}

// TODO(TASK-752): 欄が入ったら、欄の値ごとの走査と値・長さへの非依存（assert_value_independent）に広げる。
