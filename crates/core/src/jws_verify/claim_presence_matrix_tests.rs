//! 必須を 1 つ欠いた形と禁止を 1 つ足した形の拒否の件数（SIGN-11・SIGN-12。TASK-352 の 5/8）。〔モック〕
//! 種別ごとに、必須の名前を 1 つずつ外したトークンは `missing_claim`、禁止の名前を 1 つずつ足したトークンは
//! `forbidden_claim` で、区画（変異 × 方式）ごとに 100 件を検証して受理が 0 件であることを数える。
//! 名前の並びは本番の集合とは独立のリテラルで持ち、集合と一致することも確かめる。Logout の補助の区画は
//! 「`sub` も `sid` も無い」「`events` にイベント名が無い」。変異の無い基本形は陽性対照で、全段を通る。
//! ES256 は試験専用 `ring` の実署名・実検証、RS256 は合成の署名と既知の組の口。本番の口は ES256 が TODO(#7172)、RS256 が TODO(#8434)。
//! 通っても SIGN-11・SIGN-12 を確定にしない（ACPT-7）。失敗の表示は種別・変異・方式・件の番号だけで、トークンを出さない（SECR-23）。

use fandhe_auth_secret::SecretString;

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{RingEs256, SyntheticRs256, kid, test_jwks};
use crate::jws_issue::{IssueKey, issue_compact};
use crate::rs256_sign::accept_rs256_key;

const PER_CELL: usize = 100;
const NOW_MS: i64 = 1_700_000_000_000;
const NOW_S: i64 = NOW_MS / 1000;
pub(super) const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

pub(super) const ACCESS_REQ: [&str; 9] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "jti",
    "client_id",
    "scope",
    "sid",
];
pub(super) const ACCESS_FORB: [&str; 3] = ["events", "nonce", "at_hash"];
pub(super) const ID_REQ: [&str; 6] = ["iss", "sub", "aud", "exp", "iat", "sid"];
pub(super) const ID_FORB: [&str; 4] = ["events", "scope", "client_id", "jti"];
pub(super) const LOGOUT_REQ: [&str; 6] = ["iss", "aud", "exp", "iat", "jti", "events"];
pub(super) const LOGOUT_FORB: [&str; 4] = ["nonce", "scope", "at_hash", "client_id"];
pub(super) const LOGOUT_ONE_OF: [&str; 2] = ["sub", "sid"];

fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

type Members = Vec<(&'static str, String)>;

/// 種別の基本形（必須を全て持ち、禁止を 1 つも持たない）。`n` で決定的に変化させる。
fn base(kind: TokenKind, n: usize) -> Members {
    let aud = if n.is_multiple_of(2) {
        "\"svc-a\"".to_owned()
    } else {
        "[\"other\",\"svc-a\"]".to_owned()
    };
    let s = || "\"x\"".to_owned();
    let mut m: Members = vec![
        ("iss", "\"https://issuer.example\"".to_owned()),
        ("aud", aud),
        ("exp", (NOW_S + 600 + n as i64).to_string()),
        ("iat", "1700000000".to_owned()),
    ];
    match kind {
        TokenKind::Access => {
            for k in ["sub", "jti", "client_id", "scope", "sid"] {
                m.push((k, s()));
            }
        }
        TokenKind::Id => {
            m.push(("sub", s()));
            m.push(("sid", s()));
            // 禁止ではない名前。載っても拒否の理由は変わらない（OPRV-38）。
            if n % 2 == 1 {
                m.push(("nonce", s()));
            }
            if n % 4 == 3 {
                m.push(("at_hash", s()));
            }
        }
        TokenKind::Logout => {
            m.push(("jti", s()));
            m.push((if n % 2 == 1 { "sub" } else { "sid" }, s()));
            m.push(("events", format!("{{\"{LOGOUT_EVENT}\":{{}}}}")));
        }
    }
    m
}

fn render(m: &Members) -> String {
    let body: Vec<String> = m.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
    format!("{{{}}}", body.join(","))
}

#[derive(Clone, Copy, Debug)]
enum Mutation {
    Base,
    Drop(&'static str),
    Add(&'static str),
    /// Logout: `sub` も `sid` も無い。
    DropOneOf,
    /// Logout: `events` は object のままイベント名だけ無い。
    EventsWithoutName,
}

impl Mutation {
    fn want(self) -> Option<&'static str> {
        match self {
            Mutation::Base => None,
            Mutation::Add(_) => Some("forbidden_claim"),
            _ => Some("missing_claim"),
        }
    }

    fn apply(self, mut m: Members, n: usize) -> Members {
        match self {
            Mutation::Base => {}
            Mutation::Drop(name) => m.retain(|(k, _)| *k != name),
            // 値の型を巡回させ、名前だけで拒むことを示す。
            Mutation::Add(name) => {
                let v = ["\"x\"", "1", "{}", "null"][n % 4];
                assert!(m.iter().all(|(k, _)| *k != name), "name already present");
                m.push((name, v.to_owned()));
            }
            Mutation::DropOneOf => m.retain(|(k, _)| !LOGOUT_ONE_OF.contains(k)),
            Mutation::EventsWithoutName => {
                for e in m.iter_mut().filter(|(k, _)| *k == "events") {
                    e.1 = "{}".to_owned();
                }
            }
        }
        m
    }
}

struct Env<'a> {
    keys: [IssueKey<'a>; 2],
    vkeys: VerifyKeySet,
}

fn with_env<R>(f: impl FnOnce(&Env<'_>) -> R) -> R {
    let es = RingEs256::new();
    let rs = SyntheticRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit modulus");
    let (es_kid, rs_kid) = (kid("es-test-key.1"), kid("rs-test-key.1"));
    let vkeys = key_set_from(&test_jwks(&es, &es_kid, &rs_kid));
    let env = Env {
        keys: [
            IssueKey::Es256 {
                kid: &es_kid,
                port: &es,
            },
            IssueKey::Rs256 {
                kid: &rs_kid,
                key: &rs_key,
            },
        ],
        vkeys,
    };
    f(&env)
}

fn triple(t: &SecretString) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let token = t.expose();
    let (signing_input, sig) = token.rsplit_once('.').expect("compact");
    (
        SyntheticRs256::modulus(),
        signing_input.as_bytes().to_vec(),
        base64url::decode(sig.as_bytes()).expect("b64"),
    )
}

/// 1 区画（種別 × 変異 × 方式）の `PER_CELL` 件を全段で検証し、件ごとの結果（`Err` は理由の綴り）を返す。
/// 署名の口が件数ぶん呼ばれたこと（拒否がクレームの段で起きたこと）も確かめる。
fn cell(
    env: &Env<'_>,
    kind: TokenKind,
    alg: SigningAlg,
    m: Mutation,
) -> Vec<Result<(), &'static str>> {
    let key = match alg {
        SigningAlg::Es256 => &env.keys[0],
        SigningAlg::Rs256 => &env.keys[1],
    };
    let tokens: Vec<SecretString> = (0..PER_CELL)
        .map(|n| {
            let payload = render(&m.apply(base(kind, n), n));
            issue_compact(kind, key, payload.as_bytes()).expect("issue")
        })
        .collect();
    let known = if alg == SigningAlg::Rs256 {
        tokens.iter().map(triple).collect()
    } else {
        Vec::new()
    };
    let (es_v, rs_v) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
    let ports = VerifyPorts {
        es256: &es_v,
        rs256: &rs_v,
    };
    let out = tokens
        .iter()
        .map(|t| {
            config(kind, alg)
                .allowlist()
                .verify_compact(t.expose(), &env.vkeys, &ports)
                .and_then(|c| config(kind, alg).check_claims(c, NOW_MS))
                .map(|_| ())
                .map_err(|e| e.reason())
        })
        .collect();
    let calls = if alg == SigningAlg::Es256 {
        es_v.calls.get()
    } else {
        rs_v.calls.get()
    };
    assert_eq!(calls, PER_CELL, "signature port calls {kind:?} {alg:?}");
    out
}

/// 変異の一覧を全方式で検証し、区画の数を返す。受理は 0 件で、理由は期待と完全一致する。
fn run(env: &Env<'_>, kind: TokenKind, muts: &[Mutation]) -> usize {
    let mut cells = 0;
    for m in muts {
        let want = m.want().expect("mutated");
        for alg in SigningAlg::ALL {
            let res = cell(env, kind, alg, *m);
            assert_eq!(res.len(), PER_CELL, "cell size {kind:?} {alg:?}");
            for (n, r) in res.iter().enumerate() {
                // 受理（Ok）も理由の違いも、ここで落ちる。トークンは出さない（SECR-23）。
                assert_eq!(*r, Err(want), "{kind:?} {m:?} {alg:?} index {n}");
            }
            cells += 1;
        }
    }
    cells
}

fn muts(req: &[&'static str], forb: &[&'static str]) -> Vec<Mutation> {
    let mut v: Vec<Mutation> = req.iter().map(|n| Mutation::Drop(n)).collect();
    v.extend(forb.iter().map(|n| Mutation::Add(n)));
    v
}

fn assert_names(kind: TokenKind, req: &[&str], forb: &[&str]) {
    let sets = config(kind, SigningAlg::Es256).claim_sets();
    assert_eq!(sets.names(), (req, forb), "names {kind:?}");
}

#[test]
fn sign11_access_drop_one_required_and_add_one_forbidden_100_per_alg() {
    assert_names(TokenKind::Access, &ACCESS_REQ, &ACCESS_FORB);
    let ms = muts(&ACCESS_REQ, &ACCESS_FORB);
    let cells = with_env(|env| run(env, TokenKind::Access, &ms));
    assert_eq!(cells, 2 * (9 + 3));
}

#[test]
fn sign12_id_drop_one_required_and_add_one_forbidden_100_per_alg() {
    assert_names(TokenKind::Id, &ID_REQ, &ID_FORB);
    let ms = muts(&ID_REQ, &ID_FORB);
    let cells = with_env(|env| run(env, TokenKind::Id, &ms));
    assert_eq!(cells, 2 * (6 + 4));
}

#[test]
fn sign12_logout_drop_one_required_and_add_one_forbidden_100_per_alg() {
    assert_names(TokenKind::Logout, &LOGOUT_REQ, &LOGOUT_FORB);
    let sets = config(TokenKind::Logout, SigningAlg::Es256).claim_sets();
    assert_eq!(
        sets.extra_names(),
        (&LOGOUT_ONE_OF[..], Some(LOGOUT_EVENT)),
        "logout extra names"
    );
    let ms = muts(&LOGOUT_REQ, &LOGOUT_FORB);
    let (main, aux) = with_env(|env| {
        let main = run(env, TokenKind::Logout, &ms);
        let aux = run(
            env,
            TokenKind::Logout,
            &[Mutation::DropOneOf, Mutation::EventsWithoutName],
        );
        (main, aux)
    });
    assert_eq!(main, 2 * (6 + 4));
    assert_eq!(aux, 4);
}

#[test]
fn unmutated_base_positive_control_passes_every_stage() {
    with_env(|env| {
        for kind in TokenKind::ALL {
            for alg in SigningAlg::ALL {
                let res = cell(env, kind, alg, Mutation::Base);
                assert_eq!(res.len(), PER_CELL);
                for (n, r) in res.iter().enumerate() {
                    assert_eq!(*r, Ok(()), "base {kind:?} {alg:?} index {n}");
                }
            }
        }
    });
}
