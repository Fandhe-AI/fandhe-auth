//! ログとイベントに出る表示に秘密値が出ないことの試験（TASK-741 4/6）。
//!
//! 根拠: `PLG-38`・`PLG-32`・`SECR-11`・`SECR-23`・`AAUD-30`・`AAUD-31`・`HOST-10`・`HOST-13`・`THRT-25`。
//! core はログを持たない（`DPOL-1`）。組込み先と Plugin が記録しうる値の `Display`・`Debug`・`{:#?}`・`source()` を、
//! 秘密値の登録簿（生・base64・base64url・16 進と JWT の形）に掛けて一致 0 件を確かめる。
//! この試験の合格を `PLG-38` を満たしたことと読まない（CG-2・ACPT-7）。走査の汎用化と変異の検知は #5494。
//! 失敗の文言には件数と面の名前だけを出す。登録簿の値は実行時に作り、ソースに置かない（`SECR-23`）。

use super::complete_error::CompleteRejectReason as R;
use super::plugin_error::PluginError as P;
use super::{
    BeginError, BeginOutcome, BeginRejectReason, BeginRequest, BrowserBinding, CompleteError,
    ConnectionId, ConnectionLookup, FlowId, FlowPurpose, PluginId, RegisteredConnection,
    begin_external_login,
};
use crate::outbound_http::{OutboundError, OutboundMethod, OutboundRequest, OutboundResponse};
use crate::ports::{Rng, RngError};
use crate::secret_provider::ConnectionSecrets;
use fandhe_auth_secret::SecretString;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// 実行ごとに違う `n` バイト。`RandomState` の種は実行ごとに変わる。
fn random_bytes(n: usize) -> Vec<u8> {
    let state = RandomState::new();
    let mut out = Vec::with_capacity(n + 8);
    let mut i = 0u64;
    while out.len() < n {
        let mut h = state.build_hasher();
        h.write_u64(i);
        out.extend_from_slice(&h.finish().to_be_bytes());
        i += 1;
    }
    out.truncate(n);
    out
}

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

fn hex(v: &[u8], upper: bool) -> String {
    v.iter()
        .map(|b| {
            if upper {
                format!("{b:02X}")
            } else {
                format!("{b:02x}")
            }
        })
        .collect()
}

fn base64_with(v: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::new();
    for c in v.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i < c.len() + 1 {
                out.push(char::from(alphabet[((n >> (18 - 6 * i)) & 63) as usize]));
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

/// 値ごとの照合の形: 生・base64（パディングあり・なし）・base64url（なし）・16 進（小文字・大文字）。
fn forms(v: &[u8]) -> Vec<Vec<u8>> {
    vec![
        v.to_vec(),
        base64_with(v, B64, true).into_bytes(),
        base64_with(v, B64, false).into_bytes(),
        base64_with(v, B64URL, false).into_bytes(),
        hex(v, false).into_bytes(),
        hex(v, true).into_bytes(),
    ]
}

/// 登録簿の値ごと・形ごとの一致の件数（`[値][形]`）。
fn match_counts(registry: &[SecretString], haystack: &str) -> Vec<Vec<usize>> {
    let h = haystack.as_bytes();
    registry
        .iter()
        .map(|s| {
            forms(s.expose().as_bytes())
                .iter()
                .map(|f| h.windows(f.len()).filter(|w| *w == f.as_slice()).count())
                .collect()
        })
        .collect()
}

fn count_matches(registry: &[SecretString], haystack: &str) -> usize {
    match_counts(registry, haystack).iter().flatten().sum()
}

/// `eyJ….eyJ….` の形（JWT の header と payload の始まり）の件数。
fn count_jwt_like(haystack: &str) -> usize {
    let h = haystack.as_bytes();
    let seg = |from: usize| {
        let mut i = from;
        while i < h.len() && (h[i].is_ascii_alphanumeric() || matches!(h[i], b'-' | b'_')) {
            i += 1;
        }
        i
    };
    (0..h.len())
        .filter(|&p| h[p..].starts_with(b"eyJ"))
        .filter(|&p| {
            let e1 = seg(p + 3);
            h[e1..].starts_with(b".eyJ") && h.get(seg(e1 + 4)) == Some(&b'.')
        })
        .count()
}

/// 実行時に組み立てた JWT の形の文字列（署名部は乱数）。
fn jwt_like() -> String {
    let head = base64_with(br#"{"alg":"ES256","typ":"JWT"}"#, B64URL, false);
    let body = base64_with(
        format!(r#"{{"sub":"{}"}}"#, hex(&random_bytes(8), false)).as_bytes(),
        B64URL,
        false,
    );
    format!(
        "{head}.{body}.{}",
        base64_with(&random_bytes(16), B64URL, false)
    )
}

/// 8 種の秘密値の登録簿（client secret・認可コード・`nonce`・`code_verifier`・refresh・アクセストークン・ID トークン）。
/// `state` は開始の成功で作られた値を `with_state` で足す。
fn registry() -> Vec<SecretString> {
    let enc = |n| SecretString::new(base64_with(&random_bytes(n), B64URL, false));
    vec![
        enc(32),
        enc(24),
        enc(16),
        enc(32),
        SecretString::new(hex(&random_bytes(24), false)),
        SecretString::new(jwt_like()),
        SecretString::new(jwt_like()),
    ]
}

fn with_state(mut r: Vec<SecretString>, state: &str) -> Vec<SecretString> {
    r.push(SecretString::new(state.to_owned()));
    r
}

/// 一致 0 件・JWT の形 0 件を確かめる。失敗の文言には件数と面の名前だけを出す。
fn assert_clean(label: &str, outputs: &[String], reg: &[SecretString]) {
    for (i, o) in outputs.iter().enumerate() {
        let n = count_matches(reg, o);
        let j = count_jwt_like(o);
        assert!(n == 0, "{label}[{i}]: {n} registered value match(es)");
        assert!(j == 0, "{label}[{i}]: {j} JWT-like word(s)");
    }
}

fn dumps<T: std::fmt::Debug>(v: &T) -> [String; 2] {
    [format!("{v:?}"), format!("{v:#?}")]
}

/// 誤りの `Display`・`Debug`・`{:#?}` と `source()` の連なり。
fn error_surface<E: std::error::Error>(e: &E) -> Vec<String> {
    let mut out = vec![e.to_string(), format!("{e:?}"), format!("{e:#?}")];
    let mut src = e.source();
    while let Some(s) = src {
        out.push(s.to_string());
        out.push(format!("{s:?}"));
        src = s.source();
    }
    out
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
        1_000,
        rng,
        &super::binding_tests::MapPort::new(),
    )
}

// AAUD-30: 符号化の誤りで「0 件」が空振りしないよう、既知の対で確かめる（RFC 4648 の 10 節と 16 進）。
#[test]
fn aaud_30_encoders_match_rfc4648_vectors() {
    let b64 = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];
    for (raw, enc) in b64 {
        assert_eq!(base64_with(raw.as_bytes(), B64, true), enc);
    }
    assert_eq!(base64_with(&[0xfb, 0xff, 0xbf], B64, true), "+/+/");
    assert_eq!(base64_with(&[0xfb, 0xff, 0xbf], B64URL, false), "-_-_");
    assert_eq!(hex(&[0x0a, 0xff], false), "0aff");
    assert_eq!(hex(&[0x0a, 0xff], true), "0AFF");
}

// AAUD-31: 最小の陽性対照。走査が全ての形と JWT の形を実際に数え、既知の出力では 0 件になる。
#[test]
fn aaud_31_scanner_detects_every_form_and_jwt_shape() {
    let reg = registry();
    for (i, s) in reg.iter().enumerate() {
        let raw = s.expose().as_bytes();
        for (k, f) in forms(raw).iter().enumerate() {
            let hay = format!("x{}y", String::from_utf8(f.clone()).unwrap());
            assert!(match_counts(&reg, &hay)[i][k] >= 1, "value {i} form {k}");
        }
    }
    assert!(count_jwt_like(&format!("a {} b", jwt_like())) >= 1);
    assert_clean("clean", &[String::from("BeginError")], &reg);
    assert_eq!(count_matches(&reg, "BeginError CompleteError"), 0);
}

// PLG-38: 開始の成功の出力（結び付けの値・`state`・進行中の状態）に登録簿の値が出ない。
#[test]
fn plg_38_begin_success_outputs_carry_no_registered_value() {
    let binding = SecretString::new(hex(&random_bytes(24), false));
    let req = request("corp-idp", FlowPurpose::Login, &binding);
    let out = begin(&req, &Lookup::Exact("corp-idp"), &RandRng).unwrap();
    let mut reg = with_state(registry(), out.state().expose());
    reg.push(binding);
    let mut outs = Vec::new();
    outs.extend(dumps(&req));
    outs.extend(dumps(&out));
    outs.extend(dumps(out.flow_state()));
    outs.extend(dumps(out.pinned()));
    outs.extend(dumps(out.state()));
    assert_clean("begin-success", &outs, &reg);
    // 陽性対照: 登録簿の値を出す面があれば数えられる。
    assert!(count_matches(&reg, out.state().expose()) >= 1);
}

// PLG-32・PLG-38: 開始の拒否は全ての経路で一様で、登録簿の値を含まない。
#[test]
fn plg_32_plg_38_begin_rejections_are_uniform_and_clean() {
    let binding = SecretString::new(hex(&random_bytes(24), false));
    let mut reg = registry();
    reg.push(SecretString::new(binding.expose().to_owned()));
    let probe = hex(&random_bytes(8), false);
    reg.push(SecretString::new(probe.clone()));
    let login = |id: &str| request(id, FlowPurpose::Login, &binding);
    let errs = [
        begin(&login(&probe), &Lookup::Exact("corp-idp"), &RandRng),
        begin(&login(&probe), &Lookup::AlwaysOther, &RandRng),
        begin(
            &request("corp-idp", FlowPurpose::Link, &binding),
            &Lookup::Exact("corp-idp"),
            &RandRng,
        ),
        begin(
            &request("corp-idp", FlowPurpose::StepUp, &binding),
            &Lookup::Exact("corp-idp"),
            &RandRng,
        ),
        begin(&login("corp-idp"), &Lookup::Exact("corp-idp"), &DownRng),
        begin_external_login(
            &login("corp-idp"),
            &Lookup::Exact("corp-idp"),
            &super::plugin_check_tests::registry_of(&[]),
            FlowId::new("flow-1").unwrap(),
            1_000,
            &RandRng,
            &super::binding_tests::MapPort::new(),
        ),
    ]
    .map(Result::unwrap_err);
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
            BeginRejectReason::BindingMissing
            | BeginRejectReason::BindingUnavailable
            | BeginRejectReason::StateStoreUnavailable => {
                panic!("unexpected binding or store rejection")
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
}

// PLG-38: Plugin の誤りは、外部の応答を受けた後でも種別だけで、登録簿の値を含まない。
#[test]
fn plg_38_plugin_error_outputs_carry_no_registered_value() {
    let reg = registry();
    // 外部の応答（トークンを含む）を受けた後を想定する。応答は誤りへ入らない。
    let _resp = OutboundResponse::new(200, Vec::new(), reg[5].clone());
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

// PLG-38・SECR-11: 外部 IdP との交換を運ぶ型（秘密の入れ物・要求・応答・通信の誤り）の表示。
#[test]
fn plg_38_external_exchange_carriers_do_not_print_secrets() {
    let state = hex(&random_bytes(16), false);
    let reg = with_state(registry(), &state);
    let secrets = ConnectionSecrets::new(cid("corp-idp"), reg[0].clone());
    let url = format!("https://idp.example.test/token?state={state}");
    let req = OutboundRequest::new(OutboundMethod::Post, url)
        .with_header(
            "authorization",
            SecretString::new(format!("Basic {}", reg[0].expose())),
        )
        .with_body(SecretString::new(format!(
            "code={}&code_verifier={}",
            reg[1].expose(),
            reg[3].expose()
        )));
    let resp = OutboundResponse::new(
        200,
        vec![("x-refresh".to_owned(), reg[4].clone())],
        SecretString::new(format!(
            "{{\"id_token\":\"{}\",\"access_token\":\"{}\",\"nonce\":\"{}\"}}",
            reg[6].expose(),
            reg[5].expose(),
            reg[2].expose()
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
    ] {
        // wildcard なしの網羅 match: 列挙子が増えたらここがコンパイルで失敗し、走査の漏れを検知する。
        match e {
            OutboundError::Denied
            | OutboundError::Tls
            | OutboundError::Timeout
            | OutboundError::Unavailable
            | OutboundError::InvalidResponse => {}
        }
        outs.extend(error_surface(&e));
    }
    assert_clean("exchange", &outs, &reg);
}

// TODO(TASK-724): AuthEvent に種別を足したら、この登録簿の走査を各種別に掛ける（HOST-10・HOST-13）。
