//! 発行したトークンのクレーム名を `SIGN-11`・`SIGN-12` の集合と比べる（`SIGN-51`・`ACPT-45`）。
//!
//! - 照合は署名の段だけを通ったペイロードに当てる。全段を通した後では欠けと禁止が現れない。
//! - 「一覧に無い名前」は形の不一致と別に数える（Claude の案。採否は人が決める）。値は照合しない。
//! - core の発行経路だけの参考の結果で、通っても `SIGN-11`・`SIGN-12`・`SIGN-51`・`ACPT-45` を満たしたことにならない（ACPT-7）。
//! - ID のペイロードは試験側の組み立てで照合が循環し、`SIGN-12` の合格に数えない（TODO(TASK-284)）。
//! - 表示は区画のラベルと件数だけで、トークンとクレームの値を出さない（SECR-23）。

use std::collections::BTreeMap;

use fandhe_auth_secret::SecretString;

use super::claim_presence_matrix_tests::{
    ACCESS_FORB, ACCESS_REQ, ID_FORB, ID_REQ, LOGOUT_EVENT, LOGOUT_FORB, LOGOUT_ONE_OF, LOGOUT_REQ,
};
use super::issued_tokens_acceptance_tests::{
    Ports, audience, cell_label, check_stage, verify, verify_signature,
};
use super::signature_stage::VerifyKeySet;
use super::signature_stage_tests::key_set_from;
use super::{SigningAlg, TokenKind};
use crate::dpop::base64url;
use crate::dpop::json_shape::{decode_string, top_level_members};
use crate::jws_issue::issued_tokens::{
    AwsLcRs256, ES_KID, IssuedSet, IssuedToken, RS_KID, issue_provider_tokens,
};
use crate::jws_issue::test_support::{RingEs256, registered, test_jwks_with_modulus};
use crate::jws_issue::{IssueKey, issue_compact};
use crate::rs256_sign::accept_rs256_key;

/// `SIGN-11`・`SIGN-12` の必須・禁止の外で、発行に載ってよい追加のクレーム（`CLM-2`・`CLM-17`）。
const ACCESS_EXTRA: [&str; 4] = [
    "auth_time",
    "acr",
    "amr",
    "https://issuer.example.test/claims/auth_event_id",
];
/// ID はアクセスの追加に加えて `nonce`・`at_hash`（`OPRV-38`）。
const ID_EXTRA: [&str; 6] = [
    "auth_time",
    "acr",
    "amr",
    "https://issuer.example.test/claims/auth_event_id",
    "nonce",
    "at_hash",
];

/// 形の不一致。持つのは試験側のリテラルの名前だけ。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum ShapeDiff {
    Missing(&'static str),
    Forbidden(&'static str),
    NoneOfSubSid,
    EventNameMissing,
}

/// 種別ごとの（必須、禁止、追加）。
fn expected(
    kind: TokenKind,
) -> (
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
) {
    match kind {
        TokenKind::Access => (&ACCESS_REQ, &ACCESS_FORB, &ACCESS_EXTRA),
        TokenKind::Id => (&ID_REQ, &ID_FORB, &ID_EXTRA),
        TokenKind::Logout => (&LOGOUT_REQ, &LOGOUT_FORB, &[]),
    }
}

fn decode_payload(payload_part: &str) -> Option<String> {
    String::from_utf8(base64url::decode(payload_part.as_bytes())?).ok()
}

/// 形の不一致の一覧と、一覧に無い名前の件数。読めないペイロードは `None`。
fn shape_diff(kind: TokenKind, payload_part: &str) -> Option<(Vec<ShapeDiff>, usize)> {
    let text = decode_payload(payload_part)?;
    let members = top_level_members(&text)?;
    let has = |name: &str| members.iter().any(|m| m.key == name);
    let (required, forbidden, extra) = expected(kind);
    let one_of: &[&str] = match kind {
        TokenKind::Logout => &LOGOUT_ONE_OF,
        TokenKind::Access | TokenKind::Id => &[],
    };
    let mut diffs: Vec<ShapeDiff> = required
        .iter()
        .filter(|n| !has(n))
        .map(|n| ShapeDiff::Missing(n))
        .collect();
    diffs.extend(
        forbidden
            .iter()
            .filter(|n| has(n))
            .map(|n| ShapeDiff::Forbidden(n)),
    );
    if !one_of.is_empty() && !one_of.iter().any(|n| has(n)) {
        diffs.push(ShapeDiff::NoneOfSubSid);
    }
    // `events` 自体の欠けは `Missing` だけで数える。
    if kind == TokenKind::Logout
        && let Some(events) = members.iter().find(|m| m.key == "events")
        && !top_level_members(events.raw).is_some_and(|e| e.iter().any(|m| m.key == LOGOUT_EVENT))
    {
        diffs.push(ShapeDiff::EventNameMissing);
    }
    let unlisted = members
        .iter()
        .filter(|m| {
            let key = m.key.as_str();
            ![required, forbidden, one_of, extra]
                .iter()
                .any(|list| list.contains(&key))
        })
        .count();
    Some((diffs, unlisted))
}

/// 1 区画の件数。`failed` は署名の段かクレームの段の失敗。
#[derive(Default, PartialEq, Eq, Debug)]
struct ShapeTally {
    presented: usize,
    failed: usize,
    mismatched: usize,
    unreadable: usize,
    unlisted: usize,
}

#[test]
fn acpt45_thousand_provider_tokens_per_cell_match_the_claim_sets() {
    let set = issue_provider_tokens(1_000);
    let keys = key_set_from(&set.jwks);
    let ports = Ports::new();
    let mut cells: BTreeMap<(&str, &str), ShapeTally> = BTreeMap::new();
    for t in &set.tokens {
        let tally = cells.entry(cell_label(t)).or_default();
        tally.presented += 1;
        let aud = audience(&set, t.kind);
        let Ok(checked) = verify_signature(&set, t, t.token.expose(), aud, &keys, &ports) else {
            tally.failed += 1;
            continue;
        };
        match shape_diff(t.kind, checked.payload_part()) {
            Some((diffs, unlisted)) => {
                tally.mismatched += usize::from(!diffs.is_empty());
                tally.unlisted += usize::from(unlisted > 0);
            }
            None => tally.unreadable += 1,
        }
        tally.failed += usize::from(check_stage(&set, t, aud, checked, set.issued_at).is_err());
    }

    // ID は照合が循環するので、合計に入れない。
    let mut total = ShapeTally::default();
    for ((kind, alg), c) in &cells {
        let note = if *kind == "id" { " (circular)" } else { "" };
        println!(
            "claim_shape {kind} {alg} presented={} failed={} mismatched={} unreadable={} unlisted={}{note}",
            c.presented, c.failed, c.mismatched, c.unreadable, c.unlisted
        );
        if *kind != "id" {
            total.presented += c.presented;
            total.failed += c.failed;
            total.mismatched += c.mismatched;
            total.unreadable += c.unreadable;
            total.unlisted += c.unlisted;
        }
    }
    println!(
        "claim_shape total_without_id presented={} failed={} mismatched={} unreadable={} unlisted={}",
        total.presented, total.failed, total.mismatched, total.unreadable, total.unlisted
    );

    let clean = |presented| ShapeTally {
        presented,
        ..ShapeTally::default()
    };
    assert_eq!(cells.len(), 6, "cells");
    for (label, tally) in &cells {
        assert_eq!(*tally, clean(1_000), "{label:?}");
    }
    assert_eq!(total, clean(4_000), "total without id");
}

/// ペイロードの変え方。
#[derive(Clone, Copy, Debug)]
enum Change {
    Keep,
    Drop(&'static str),
    Add(&'static str),
    DropSubAndSid,
    EmptyEvents,
}

/// 最上位のメンバーの並びを組み直す。
fn rewrite(payload_part: &str, change: Change) -> SecretString {
    let text = SecretString::new(decode_payload(payload_part).expect("payload"));
    let members = top_level_members(text.expose()).expect("object");
    let has = |name: &str| members.iter().any(|m| m.key == name);
    match change {
        Change::Drop(name) => assert!(has(name), "drop target absent: {name}"),
        Change::Add(name) => assert!(!has(name), "add target present: {name}"),
        Change::Keep | Change::DropSubAndSid | Change::EmptyEvents => {}
    }
    let mut body: Vec<String> = members
        .iter()
        .filter(|m| match change {
            Change::Drop(name) => m.key != name,
            Change::DropSubAndSid => !LOGOUT_ONE_OF.contains(&m.key.as_str()),
            _ => true,
        })
        .map(|m| {
            let raw = match change {
                Change::EmptyEvents if m.key == "events" => "{}",
                _ => m.raw,
            };
            // 生の値を写すので、名前はエスケープの要らないものだけを扱う。
            let quoted = format!("\"{}\"", m.key);
            assert!(
                decode_string(&quoted).as_deref() == Some(m.key.as_str()),
                "plain name"
            );
            format!("{quoted}:{raw}")
        })
        .collect();
    if let Change::Add(name) = change {
        body.push(format!("\"{name}\":\"x\""));
    }
    SecretString::new(format!("{{{}}}", body.join(",")))
}

/// 元の発行の署名の段を通ったペイロードを持つ 1 件。
struct Original<'a> {
    token: &'a IssuedToken,
    payload: &'a str,
}

/// 試験の中で作った鍵と、その公開鍵の集合を持つ束で `f` を呼ぶ。生成器の鍵は外に出ないため。
fn with_resigner(f: impl FnOnce(&[Original<'_>], &Resigner<'_>)) {
    let source = issue_provider_tokens(2);
    let source_keys = key_set_from(&source.jwks);
    let source_ports = Ports::new();
    let originals: Vec<Original<'_>> = source
        .tokens
        .iter()
        .map(|t| {
            let aud = audience(&source, t.kind);
            let token = t.token.expose();
            let checked = verify_signature(&source, t, token, aud, &source_keys, &source_ports)
                .unwrap_or_else(|e| panic!("original: {}", e.reason()));
            Original {
                token: t,
                payload: checked.payload_part(),
            }
        })
        .collect();

    let es = RingEs256::new();
    let rs = AwsLcRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit modulus");
    let es_reg = registered(ES_KID, SigningAlg::Es256);
    let rs_reg = registered(RS_KID, SigningAlg::Rs256);
    let set = IssuedSet {
        jwks: test_jwks_with_modulus(&es, es_reg.kid(), rs_reg.kid(), rs_key.public_modulus()),
        iss: source.iss,
        api_audience: source.api_audience,
        client_id: source.client_id,
        // ペイロードの期限は元の発行のまま。
        issued_at: source.issued_at,
        tokens: Vec::new(),
    };
    let resigner = Resigner {
        keys: [
            IssueKey::es256(&es_reg, &es).expect("es"),
            IssueKey::rs256(&rs_reg, &rs_key).expect("rs"),
        ],
        verify_keys: key_set_from(&set.jwks),
        set,
        ports: Ports::new(),
    };
    f(&originals, &resigner);
}

struct Resigner<'a> {
    keys: [IssueKey<'a>; 2],
    set: IssuedSet,
    verify_keys: VerifyKeySet,
    ports: Ports,
}

/// 署名し直した 1 件の、形の差分と全段の結果。
type Observed = (Option<(Vec<ShapeDiff>, usize)>, Result<(), &'static str>);

impl Resigner<'_> {
    /// `payload` を署名して検証する。署名の段を通らなければ落ちる。
    fn observe(&self, of: &IssuedToken, payload: &SecretString) -> Observed {
        let key = match of.alg {
            SigningAlg::Es256 => &self.keys[0],
            SigningAlg::Rs256 => &self.keys[1],
        };
        let token = issue_compact(of.kind, key, payload.expose().as_bytes()).expect("issue");
        let (aud, set) = (audience(&self.set, of.kind), &self.set);
        let token = token.expose();
        let checked = verify_signature(set, of, token, aud, &self.verify_keys, &self.ports)
            .unwrap_or_else(|e| panic!("{:?} signature stage: {}", cell_label(of), e.reason()));
        let diff = shape_diff(of.kind, checked.payload_part());
        let full = verify(
            set,
            of,
            token,
            aud,
            &self.verify_keys,
            &self.ports,
            set.issued_at,
        )
        .map(|_| ())
        .map_err(|e| e.reason());
        (diff, full)
    }
}

/// 種別の変え方と、期待する差分と全段の拒否の理由。
fn breaking_changes(kind: TokenKind) -> Vec<(Change, ShapeDiff, &'static str)> {
    let (required, forbidden, _) = expected(kind);
    let mut out: Vec<_> = required
        .iter()
        .map(|n| (Change::Drop(n), ShapeDiff::Missing(n), "missing_claim"))
        .collect();
    out.extend(
        forbidden
            .iter()
            .map(|n| (Change::Add(n), ShapeDiff::Forbidden(n), "forbidden_claim")),
    );
    if kind == TokenKind::Logout {
        out.push((
            Change::DropSubAndSid,
            ShapeDiff::NoneOfSubSid,
            "missing_claim",
        ));
        out.push((
            Change::EmptyEvents,
            ShapeDiff::EventNameMissing,
            "missing_claim",
        ));
    }
    out
}

#[test]
fn sign11_sign12_shape_diff_reports_each_missing_and_forbidden_name() {
    let changes: usize = TokenKind::ALL
        .iter()
        .map(|&k| breaking_changes(k).len())
        .sum();
    assert_eq!(changes, 34, "changes");
    let mut cases = 0;
    with_resigner(|originals, resigner| {
        for o in originals {
            let label = cell_label(o.token);
            for (change, diff, reason) in breaking_changes(o.token.kind) {
                let (shape, full) = resigner.observe(o.token, &rewrite(o.payload, change));
                assert_eq!(shape, Some((vec![diff], 0)), "{label:?} {change:?}");
                assert_eq!(full, Err(reason), "{label:?} {change:?}");
                cases += 1;
            }
        }
    });
    assert_eq!(cases, 34 * 2 * 2, "cases");
}

#[test]
fn sign12_shape_diff_accepts_allowed_variants_and_counts_unlisted_names() {
    let mut cases = 0;
    with_resigner(|originals, resigner| {
        for o in originals {
            let label = cell_label(o.token);
            let mut allowed = vec![(Change::Keep, 0)];
            match o.token.kind {
                TokenKind::Logout => {
                    allowed.push((Change::Drop("sub"), 0));
                    allowed.push((Change::Drop("sid"), 0));
                }
                TokenKind::Access | TokenKind::Id => {}
            }
            allowed.push((Change::Add("unlisted_name"), 1));
            for (change, unlisted) in allowed {
                let (shape, full) = resigner.observe(o.token, &rewrite(o.payload, change));
                assert_eq!(shape, Some((vec![], unlisted)), "{label:?} {change:?}");
                assert_eq!(full, Ok(()), "{label:?} {change:?}");
                cases += 1;
            }
        }
    });
    // 3 種 × 2 方式 × 2 件の 2 通りと、Logout の片方だけを外す 2 通り。
    assert_eq!(cases, 12 * 2 + 4 * 2, "cases");

    // 重複キーは読めないとして数え、差分 0 にしない。
    let duplicated = base64url::encode(br#"{"iss":"a","iss":"b"}"#);
    for kind in TokenKind::ALL {
        assert_eq!(shape_diff(kind, &duplicated), None, "{kind:?} duplicated");
    }
}
