//! `org*` を持たない正常な本人トークンの試験データの生成器と、データ自体の試験（TASK-371・SIGN-48）。
//! - 生成は引数 `(kind, alg, n)` だけで決まる。時計・乱数・環境・ファイルを使わない。
//! - 解析と署名は偽物〔モック〕の形で、値は全て合成。
//! - クレーム名は検証部の表（`required_claims`）から引かずリテラルで持つ。表の誤りをデータに写さないため。
//! - ここでは検証部に流さない。SIGN-48 を満たしたことにしない（ACPT-7・CG-2）。
//! - 失敗の表示に出すのは種別・方式・件目・件数・パターンだけで、トークンとクレームの値は出さない。

use std::collections::BTreeSet;
use std::hash::{BuildHasher, RandomState};

use super::downstream_negative_run::{Claims, Input, MAX_LEN, Parts, Val, payload_part};
use super::*;

/// 1 区画の件数。PoC-5 の水準を初期値にしたもので要件の値ではない（`TASK-125` が流し直す）。
pub(super) const VALID_PER_CELL: usize = 1_000;

fn text(value: impl Into<String>) -> Val {
    Val::Str(SecretString::new(value))
}

/// 種別ごとの正常なクレーム。ID の形は〔案〕（`SIGN-12` は検討中）で、`nonce` は偶数の `n` だけに載せる。
pub(super) fn positive_claims(kind: TokenKind, n: usize) -> Claims {
    let step = i64::try_from(n).unwrap();
    let iat = NOW - 1 - step % 60;
    // ID トークンは他の `aud` を持てないので、配列の形も 1 要素にする。
    let aud = if n.is_multiple_of(2) {
        text(AUD)
    } else {
        Val::Arr(SecretString::new(AUD))
    };
    let mut c: Claims = vec![
        ("iss", text(ISS)),
        ("sub", text(format!("sub-{n}"))),
        ("aud", aud),
        ("exp", Val::Int(NOW + 1 + step)),
        ("iat", Val::Int(iat)),
        ("sid", text(format!("sid-{n}"))),
    ];
    if kind != TokenKind::Logout {
        c.extend([
            ("auth_time", Val::Int(iat - 5)),
            ("acr", text("synthetic-acr")),
            ("amr", Val::Arr(SecretString::new("synthetic-amr"))),
            (
                "https://issuer.example/claims/auth_event_id",
                text(format!("event-{n}")),
            ),
        ]);
    }
    match kind {
        TokenKind::Access => c.extend([
            ("jti", text(format!("jti-{n}"))),
            ("client_id", text("synthetic-client")),
            ("scope", text("openid")),
        ]),
        TokenKind::Id => {
            // 合成の文字列で、アクセストークンから計算した値ではない。
            c.push(("at_hash", text(format!("at-hash-{n}"))));
            if n.is_multiple_of(2) {
                c.push(("nonce", text(format!("nonce-{n}"))));
            }
        }
        TokenKind::Logout => c.extend([("jti", text(format!("jti-{n}"))), ("events", Val::Events)]),
    }
    c
}

/// `n` 件目の正常な入力。
pub(super) fn positive(kind: TokenKind, alg: AllowedAlg, n: usize) -> Input {
    let mut parts = Parts::valid(kind, alg, n);
    parts.claims = positive_claims(kind, n);
    parts.build(kind, alg)
}

/// 6 区画（種別 × 方式）。
pub(super) fn cells() -> impl Iterator<Item = (TokenKind, AllowedAlg)> {
    KINDS
        .into_iter()
        .flat_map(|kind| ALGS.map(|alg| (kind, alg)))
}

/// トークンのヘッダ部とペイロード部。
fn header_and_payload(input: &Input) -> (&str, &str) {
    let parts: Vec<&str> = input.token.expose().split('.').collect();
    assert!(parts.len() == 3, "parts={}", parts.len());
    (parts[0], parts[1])
}

/// 生成したトークンのペイロードと一致することを確かめたクレーム。
fn claims_in_token(kind: TokenKind, alg: AllowedAlg, n: usize) -> Claims {
    let claims = positive_claims(kind, n);
    let input = positive(kind, alg, n);
    let (_, payload) = header_and_payload(&input);
    assert!(
        payload == payload_part(&claims).expose(),
        "{kind:?} {alg:?} n={n}"
    );
    claims
}

/// `CLM-3` の名前のパターン。名前の全体と最後の `/` の後ろを、大文字小文字を区別せず見る。
fn is_forbidden_name(name: &str) -> bool {
    const EXACT: [&str; 3] = ["act", "group", "groups"];
    const PREFIXES: [&str; 8] = [
        "org",
        "act_",
        "account",
        "member",
        "consent",
        "tenant",
        "workspace",
        "role",
    ];
    let full = name.to_ascii_lowercase();
    let last = full.rsplit('/').next().unwrap_or(&full);
    [full.as_str(), last]
        .iter()
        .any(|s| EXACT.contains(s) || PREFIXES.iter().any(|p| s.starts_with(p)))
}

#[test]
fn downstream_positive_cells_have_1000_distinct_tokens() {
    // SIGN-48・SIGN-9
    let (mut count, mut total) = (0, 0);
    for (kind, alg) in cells() {
        let typ = match kind {
            TokenKind::Id => "JWT",
            TokenKind::Access => "at+jwt",
            TokenKind::Logout => "logout+jwt",
        };
        let want = format!("alg={};typ={typ};kid=k1", alg_name(alg));
        // 重複の検査はハッシュで行い、トークンを集めて持たない。
        let hasher = RandomState::new();
        let mut seen = BTreeSet::new();
        for n in 0..VALID_PER_CELL {
            let input = positive(kind, alg, n);
            let (header, _) = header_and_payload(&input);
            assert!(header == want, "{kind:?} {alg:?} n={n}");
            seen.insert(hasher.hash_one(input.token.expose()));
        }
        assert_eq!(seen.len(), 1_000, "{kind:?} {alg:?}");
        println!("{kind:?} {alg:?} distinct={}", seen.len());
        count += 1;
        total += seen.len();
    }
    println!("positive cells={count} total={total}");
    assert_eq!((count, total), (6, 6_000));
}

#[test]
fn downstream_positive_generation_is_reproducible() {
    // SIGN-48。降順にも作り、生成の順序に依存しないことを見る。
    for (kind, alg) in cells() {
        let first: Vec<SecretString> = (0..VALID_PER_CELL)
            .map(|n| positive(kind, alg, n).token)
            .collect();
        let mut same = 0;
        for n in (0..VALID_PER_CELL).rev() {
            let again = positive(kind, alg, n).token;
            assert!(
                again.expose() == first[n].expose(),
                "{kind:?} {alg:?} n={n}"
            );
            same += 1;
        }
        assert_eq!(same, VALID_PER_CELL, "{kind:?} {alg:?}");
    }
}

#[test]
fn downstream_positive_tokens_have_no_org_claims() {
    // SIGN-48・CLM-3
    for name in [
        "org_id",
        "ORG_name",
        "https://issuer.example/claims/org_id",
        "act",
        "https://issuer.example/claims/Roles",
    ] {
        assert!(is_forbidden_name(name), "{name}");
    }
    let (mut total, mut hits) = (0, 0);
    for (kind, alg) in cells() {
        for n in 0..VALID_PER_CELL {
            let claims = claims_in_token(kind, alg, n);
            hits += claims
                .iter()
                .filter(|(name, _)| is_forbidden_name(name))
                .count();
            total += 1;
        }
    }
    println!("positive total={total} forbidden_names={hits}");
    assert_eq!((total, hits), (6_000, 0));
}

#[test]
fn downstream_positive_claim_names_match_literals() {
    // CLM-1・CLM-2・CLM-17・RVPG-7。期待の名前は生成器と共有しない。
    const EVENT: &str = "https://issuer.example/claims/auth_event_id";
    #[rustfmt::skip]
    let access = [
        "iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope", "sid",
        "auth_time", "acr", "amr", EVENT,
    ];
    #[rustfmt::skip]
    let id = [
        "iss", "sub", "aud", "exp", "iat", "sid", "auth_time", "acr", "amr", "at_hash", EVENT,
    ];
    let logout = ["iss", "sub", "aud", "exp", "iat", "jti", "sid", "events"];
    for (kind, alg) in cells() {
        let mut with_nonce = 0;
        for n in 0..VALID_PER_CELL {
            let claims = claims_in_token(kind, alg, n);
            let mut got: Vec<&str> = claims.iter().map(|(name, _)| *name).collect();
            let mut want: Vec<&str> = match kind {
                TokenKind::Access => access.to_vec(),
                TokenKind::Id => id.to_vec(),
                TokenKind::Logout => logout.to_vec(),
            };
            if kind == TokenKind::Id && got.contains(&"nonce") {
                want.push("nonce");
                with_nonce += 1;
            }
            got.sort_unstable();
            want.sort_unstable();
            assert!(got == want, "{kind:?} {alg:?} n={n}");
        }
        let want = if kind == TokenKind::Id { 500 } else { 0 };
        assert_eq!(with_nonce, want, "{kind:?} {alg:?}");
    }
}

#[test]
fn downstream_positive_values_are_valid_at_now() {
    // SIGN-16・SIGN-17
    for (kind, alg) in cells() {
        for n in 0..VALID_PER_CELL {
            let claims = claims_in_token(kind, alg, n);
            let int = |key: &str| {
                claims.iter().find_map(|(name, v)| match v {
                    Val::Int(x) if *name == key => Some(*x),
                    _ => None,
                })
            };
            let at = (kind, alg, n);
            assert!(int("exp").is_some_and(|x| x > NOW), "{at:?}");
            assert!(int("iat").is_some_and(|x| x < NOW), "{at:?}");
            match int("auth_time") {
                Some(x) => assert!(int("iat").is_some_and(|iat| x <= iat), "{at:?}"),
                None => assert!(kind == TokenKind::Logout, "{at:?}"),
            }
            assert!(claims.iter().all(|(name, _)| *name != "nbf"), "{at:?}");
            let len = positive(kind, alg, n).token.expose().len();
            assert!(len < MAX_LEN, "{at:?}");
        }
    }
}
