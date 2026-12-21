//! 許可リストを discovery から導かない対照（`OCL-50`・`OCL-59` の (b)・`SIGN-6`・`TASK-322` 2/6）。
//! D（discovery の広告から許可リストを組む構成）はこの試験の中だけのモデル〔モック〕で、本番には導く経路を置かない。
//! 通っても `OCL-50`・`OCL-59` を満たしたことにはならない（`ACPT-7`・`CG-2`）。失敗の表示は区分名と件数だけで、トークンは出さない（`SECR-23`）。

use super::*;

const PER_DIR: usize = 300;

/// D のモデル。広告された名前の列をそのまま許可リストにする。
fn allowed_from_discovery(advertised: &[&str]) -> Vec<AllowedAlg> {
    advertised
        .iter()
        .filter_map(|n| AllowedAlg::from_exact_name(n))
        .collect()
}

/// 方式ごとに `PER_DIR` 件の ID トークン。その方式の鍵で正しく署名された体（`sig-for-<kid>`）。
fn tokens() -> Vec<(AllowedAlg, DecodedJws)> {
    let mut out = Vec::new();
    for alg in ALGS {
        let kid = if alg == AllowedAlg::Es256 {
            "k-es"
        } else {
            "k-rs"
        };
        for n in 0..PER_DIR {
            let mut entries = with_claim(
                TokenKind::Id,
                "exp",
                Some(ClaimValue::Int(NOW + 10 + n as i64)),
            );
            entries.retain(|(name, _)| name != "sub");
            entries.push(("sub".to_owned(), s(&format!("user-{n}"))));
            out.push((
                alg,
                jws_with(
                    alg_name(alg),
                    Some(TokenKind::Id.typ()),
                    Some(kid),
                    entries,
                    &format!("sig-for-{kid}"),
                ),
            ));
        }
    }
    out
}

fn keys() -> [JwkEntry; 2] {
    [
        key_for("k-es", AllowedAlg::Es256),
        key_for("k-rs", AllowedAlg::Rs256),
    ]
}

/// 方針ごとの結果。受理数・拒否の区分ごとの件数・口の呼び出し数。
struct Outcome {
    accepted: usize,
    alg_not_allowed: usize,
    other_rejected: usize,
    per_dir_accepted: [usize; 2],
    port_calls: usize,
}

fn run_all(make_allowed: impl Fn(AllowedAlg) -> Vec<AllowedAlg>) -> Outcome {
    let ports = [
        KeyBoundPort::new(AllowedAlg::Es256),
        KeyBoundPort::new(AllowedAlg::Rs256),
    ];
    let keys = keys();
    let mut o = Outcome {
        accepted: 0,
        alg_not_allowed: 0,
        other_rejected: 0,
        per_dir_accepted: [0, 0],
        port_calls: 0,
    };
    for (alg, jws) in tokens() {
        let idx = usize::from(alg == AllowedAlg::Rs256);
        let policy = policy_with(TokenKind::Id, make_allowed(alg));
        match run_with(&policy, jws, &keys, &ports[idx], NOW) {
            Ok(_) => {
                o.accepted += 1;
                o.per_dir_accepted[idx] += 1;
            }
            Err(Rejection::AlgNotAllowed) => o.alg_not_allowed += 1,
            Err(_) => o.other_rejected += 1,
        }
    }
    o.port_calls = ports.iter().map(|p| p.calls.get()).sum();
    o
}

#[test]
fn ocl50_registered_policy_rejects_all_and_discovery_derived_accepts_all() {
    let total = PER_DIR * ALGS.len();

    // 陽性対照: 登録の方式がトークンの方式と同じなら全件通る（器が受理を検出できる）。
    let c = run_all(|alg| vec![alg]);
    assert_eq!(c.accepted, total, "control accepted");
    assert_eq!(
        c.per_dir_accepted,
        [PER_DIR, PER_DIR],
        "control per direction"
    );

    // P: 登録の設定（トークンと別の方式）から作った方針。
    let p = run_all(|alg| vec![other_alg(alg)]);
    assert_eq!(p.accepted, 0, "P accepted");
    assert_eq!(p.alg_not_allowed, total, "P alg_not_allowed");
    assert_eq!(p.other_rejected, 0, "P other rejections");
    assert_eq!(p.port_calls, 0, "P port calls");

    // D: discovery の広告から導いた許可リスト。同じ 600 件が全て通る。
    let d = run_all(|_| allowed_from_discovery(&["ES256", "RS256"]));
    assert_eq!(d.accepted, total, "D accepted");
    assert_eq!(d.per_dir_accepted, [PER_DIR, PER_DIR], "D per direction");
    assert_eq!(d.port_calls, total, "D port calls");
}

#[test]
fn ocl50_discovery_derived_list_still_checks_the_signature() {
    let policy = policy_with(TokenKind::Id, allowed_from_discovery(&["ES256", "RS256"]));
    let port = KeyBoundPort::new(AllowedAlg::Es256);
    let jws = jws_with(
        "ES256",
        Some(TokenKind::Id.typ()),
        Some("k-es"),
        claims(TokenKind::Id),
        "sig-for-other",
    );
    let r = run_with(&policy, jws, &keys(), &port, NOW);
    assert_eq!(r.unwrap_err(), Rejection::BadSignature);
}
