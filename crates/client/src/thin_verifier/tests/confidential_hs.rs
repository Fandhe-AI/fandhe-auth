//! 機密クライアントで HS 系を拒否する対照（`OCL-52`・`OCL-50`・`SIGN-5`・`SIGN-6`・`TASK-322` 4/6）。
//! client secret を持つ構成と偽の discovery は、この試験の中だけのモデル〔モック〕。署名は secret から作る印で、本物の暗号は計算しない。
//! 通っても `OCL-52` を満たしたことにはならない（`ACPT-7`・`CG-2`）。失敗の表示は区分名と件数だけで、トークン・署名・secret は出さない（`SECR-23`）。

use super::*;

const PER_CONFIG: usize = 200;
const FAKE_DISCOVERY_ALGS: [&str; 5] = ["HS256", "HS384", "HS512", "ES256", "RS256"];

/// 機密クライアントの構成。登録の方式と client secret を持つ。
struct ConfidentialRp {
    client_secret: SecretString,
    registered: Vec<AllowedAlg>,
}

fn configs() -> Vec<ConfidentialRp> {
    [
        vec![AllowedAlg::Es256],
        vec![AllowedAlg::Rs256],
        vec![AllowedAlg::Es256, AllowedAlg::Rs256],
    ]
    .into_iter()
    .enumerate()
    .map(|(i, registered)| ConfidentialRp {
        client_secret: SecretString::new(format!("cs{i}")),
        registered,
    })
    .collect()
}

fn jwks(rp: &ConfidentialRp) -> Vec<JwkEntry> {
    let mut v = Vec::new();
    if rp.registered.contains(&AllowedAlg::Es256) {
        v.push(key_for("k-es", AllowedAlg::Es256));
    }
    if rp.registered.contains(&AllowedAlg::Rs256) {
        v.push(key_for("k-rs", AllowedAlg::Rs256));
    }
    v
}

fn shared_stamp(rp: &ConfidentialRp, n: usize) -> String {
    format!("shared:{}:{n}", rp.client_secret.expose())
}

/// secret から作った印だけを受理する偽の口。呼び出しを数える。
struct SharedKeyPort {
    alg: AllowedAlg,
    prefix: SecretString,
    calls: Cell<usize>,
}

impl SharedKeyPort {
    fn new(rp: &ConfidentialRp) -> Self {
        Self {
            alg: rp.registered[0],
            prefix: SecretString::new(format!("shared:{}:", rp.client_secret.expose())),
            calls: Cell::new(0),
        }
    }
}

impl ThinJwsVerifyPort for SharedKeyPort {
    fn alg(&self) -> AllowedAlg {
        self.alg
    }
    fn verify(
        &self,
        _: &JwkEntry,
        _: &SecretString,
        signature: &SecretString,
    ) -> Result<(), SignatureRejected> {
        self.calls.set(self.calls.get() + 1);
        if signature.expose().starts_with(self.prefix.expose()) {
            Ok(())
        } else {
            Err(SignatureRejected)
        }
    }
}

fn entries_for(n: usize) -> Vec<(String, ClaimValue)> {
    let mut e = with_claim(
        TokenKind::Id,
        "exp",
        Some(ClaimValue::Int(NOW + 10 + n as i64)),
    );
    e.retain(|(name, _)| name != "sub");
    e.push(("sub".to_owned(), s(&format!("user-{n}"))));
    e
}

/// HS 系の ID トークン。`kid` は構成の鍵・無し・未知を回す。
fn hs_token(rp: &ConfidentialRp, alg: &str, n: usize) -> DecodedJws {
    let kid = match n % 3 {
        0 => Some(if rp.registered[0] == AllowedAlg::Es256 {
            "k-es"
        } else {
            "k-rs"
        }),
        1 => None,
        _ => Some("k-unknown"),
    };
    jws_with(
        alg,
        Some(TokenKind::Id.typ()),
        kid,
        entries_for(n),
        &shared_stamp(rp, n),
    )
}

#[derive(Default)]
struct Tally {
    accepted: usize,
    alg_not_allowed: usize,
    other: usize,
    port_calls: usize,
}

/// 構成ごとに `algs` のトークンを `PER_CONFIG` 件流す。`allowed` が方針の許可リスト。
fn run_hs(algs: &[&str], allowed: impl Fn(&ConfidentialRp) -> Vec<AllowedAlg>) -> Tally {
    let mut t = Tally::default();
    for rp in configs() {
        let policy = policy_with(TokenKind::Id, allowed(&rp));
        let keys = jwks(&rp);
        let port = SharedKeyPort::new(&rp);
        for alg in algs {
            for n in 0..PER_CONFIG {
                match run_with(&policy, hs_token(&rp, alg, n), &keys, &port, NOW) {
                    Ok(_) => t.accepted += 1,
                    Err(Rejection::AlgNotAllowed) => t.alg_not_allowed += 1,
                    Err(_) => t.other += 1,
                }
            }
        }
        t.port_calls += port.calls.get();
    }
    t
}

fn assert_all_alg_rejected(t: &Tally, total: usize, label: &str) {
    assert_eq!(t.accepted, 0, "{label} accepted");
    assert_eq!(t.alg_not_allowed, total, "{label} alg_not_allowed");
    assert_eq!(t.other, 0, "{label} other rejections");
    assert_eq!(t.port_calls, 0, "{label} port calls");
}

#[test]
fn ocl52_confidential_rp_rejects_hs256_under_registered_policy() {
    let t = run_hs(&["HS256"], |rp| rp.registered.clone());
    assert_all_alg_rejected(&t, PER_CONFIG * 3, "P");
}

#[test]
fn ocl52_confidential_rp_rejects_hs256_even_with_fake_discovery() {
    assert_eq!(
        allowed_from_discovery(&FAKE_DISCOVERY_ALGS),
        vec![AllowedAlg::Es256, AllowedAlg::Rs256]
    );
    let t = run_hs(&["HS256"], |_| allowed_from_discovery(&FAKE_DISCOVERY_ALGS));
    assert_all_alg_rejected(&t, PER_CONFIG * 3, "D");
}

#[test]
fn ocl52_hs_only_discovery_cannot_build_a_policy() {
    let allowed = allowed_from_discovery(&["HS256", "HS384", "HS512"]);
    assert!(allowed.is_empty());
    let r = VerifierPolicy::new(
        ExpectedIssuer::new(ISS).unwrap(),
        ExpectedAudience::new(AUD).unwrap(),
        policy_kind(TokenKind::Id),
        allowed,
        64,
    );
    assert_eq!(r.unwrap_err(), PolicyRejected::NoAllowedAlg);
}

#[test]
fn ocl52_other_hs_names_are_rejected_for_confidential_rp() {
    let names = ["HS384", "HS512", "hs256", "HS256 ", "HS256\0"];
    let total = names.len() * PER_CONFIG * 3;
    let p = run_hs(&names, |rp| rp.registered.clone());
    assert_all_alg_rejected(&p, total, "P");
    let d = run_hs(&names, |_| allowed_from_discovery(&FAKE_DISCOVERY_ALGS));
    assert_all_alg_rejected(&d, total, "D");
}

#[test]
fn ocl52_control_registered_alg_tokens_are_accepted() {
    // 陽性対照: 登録の方式で正しく署名されたトークンは全件通る（「0 件」が空振りでない裏付け）。
    for rp in configs() {
        let alg = rp.registered[0];
        let kid = if alg == AllowedAlg::Es256 {
            "k-es"
        } else {
            "k-rs"
        };
        let policy = policy_with(TokenKind::Id, rp.registered.clone());
        let keys = jwks(&rp);
        let port = KeyBoundPort::new(alg);
        let ok = (0..PER_CONFIG)
            .filter(|n| {
                let j = jws_with(
                    alg_name(alg),
                    Some(TokenKind::Id.typ()),
                    Some(kid),
                    entries_for(*n),
                    &format!("sig-for-{kid}"),
                );
                run_with(&policy, j, &keys, &port, NOW).is_ok()
            })
            .count();
        assert_eq!(ok, PER_CONFIG, "control accepted");
    }
}

#[test]
fn ocl52_control_shared_key_port_would_accept_if_reached() {
    // 陽性対照: 口は共有鍵の印を受理する。0 件は口の不具合ではなく `alg` の関門の結果。
    let rp = &configs()[0];
    let port = SharedKeyPort::new(rp);
    let key = key_for("k-es", AllowedAlg::Es256);
    let input = SecretString::new("input");
    assert!(
        port.verify(&key, &input, &SecretString::new(shared_stamp(rp, 1)))
            .is_ok()
    );
    assert!(
        port.verify(&key, &input, &SecretString::new("other"))
            .is_err()
    );
}
