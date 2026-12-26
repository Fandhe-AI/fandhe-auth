//! 負の入力の一覧（`downstream_negative_cases.txt`）を薄い検証部に流し、受理数を数える（TASK-371・SIGN-48）。
//! 解析と署名の口は偽物〔モック〕で、本物の暗号も base64url・JSON の解析も通らない。
//! 受理 0 件はこの範囲だけの結果で、下流の実物では未検証。SIGN-48 を満たしたことにしない（ACPT-7・CG-2）。
//! 失敗の表示に出るのは case id・種別・方式・件数・理由だけで、トークンとクレームの値は出さない。

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, RandomState};

use super::downstream_negative_cases::{PER_CELL, Row, rows};
use super::*;

const KID: &str = "k1";
pub(super) const MAX_LEN: usize = 4_096;

pub(super) enum Val {
    Str(SecretString),
    Arr(SecretString),
    Int(i64),
    Events,
}

pub(super) type Claims = Vec<(&'static str, Val)>;

/// 秘密値を持つ試験の入れ物の `Debug` は固定の文字列だけを出す（SECR-11・SECR-30）。
macro_rules! redacted_debug {
    ($($name:ident),+) => {$(
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    )+};
}

redacted_debug!(Val, Input, ExactDecoder, Parts);

fn kind_of(name: &str) -> TokenKind {
    match name {
        "id" => TokenKind::Id,
        "access" => TokenKind::Access,
        "logout" => TokenKind::Logout,
        _ => panic!("unknown kind {name}"),
    }
}

/// 種別の正しい形のクレーム。`n` で `sub`・`jti` を変え、`aud` は文字列と 1 要素の配列を交互にする。
fn valid_claims(kind: TokenKind, n: usize) -> Claims {
    let mut c: Claims = kind
        .required_claims()
        .iter()
        .map(|&name| {
            let v = match name {
                "iss" => Val::Str(SecretString::new(ISS)),
                "aud" if n.is_multiple_of(2) => Val::Str(SecretString::new(AUD)),
                "aud" => Val::Arr(SecretString::new(AUD)),
                "exp" => Val::Int(NOW + 10),
                "iat" => Val::Int(NOW - 10),
                "events" => Val::Events,
                _ => Val::Str(SecretString::new(format!("{name}-{n}"))),
            };
            (name, v)
        })
        .collect();
    if kind == TokenKind::Logout {
        c.push(("sid", Val::Str(SecretString::new(format!("sid-{n}")))));
    }
    c
}

fn set(claims: &mut Claims, name: &'static str, value: Val) {
    claims.retain(|(k, _)| *k != name);
    claims.push((name, value));
}

/// 署名の印。鍵の名前と署名の対象の両方に結び付く。
fn stamp(signer: &str, signing_input: &str) -> SecretString {
    SecretString::new(format!("sig:{signer}:{}", signing_input.replace('.', ":")))
}

fn header_part(alg: &str, typ: &str, kid: &str) -> String {
    format!("alg={alg};typ={typ};kid={kid}")
}

/// クレームの名前・型・値を 1 本の部分にする。区切りの `.` は含めない。
pub(super) fn payload_part(claims: &Claims) -> SecretString {
    let parts: Vec<String> = claims
        .iter()
        .map(|(name, v)| match v {
            Val::Str(x) => format!("{name}=s:{}", x.expose()),
            Val::Arr(x) => format!("{name}=a:{}", x.expose()),
            Val::Int(x) => format!("{name}=i:{x}"),
            Val::Events => format!("{name}=events"),
        })
        .collect();
    SecretString::new(parts.join(";").replace('.', "~"))
}

/// 提示する 1 件と、その件の鍵・署名の口の方式・検証時刻。
pub(super) struct Input {
    pub(super) token: SecretString,
    decoder: ExactDecoder,
    policy: VerifierPolicy,
    keys: Vec<JwkEntry>,
    port_alg: AllowedAlg,
    now: i64,
}

/// 提示されるヘッダ・ペイロードが用意したものと一致するときだけ解析の結果を返す偽の口。
struct ExactDecoder {
    header: SecretString,
    payload: SecretString,
    alg: String,
    typ: String,
    kid: String,
    claims: Claims,
    calls: Cell<usize>,
}

impl JwsDecodePort for ExactDecoder {
    fn decode(
        &self,
        header: &SecretString,
        payload: &SecretString,
    ) -> Result<DecodedSegments, DecodeFailed> {
        self.calls.set(self.calls.get() + 1);
        if header.expose() != self.header.expose() || payload.expose() != self.payload.expose() {
            return Err(DecodeFailed);
        }
        let claims = self
            .claims
            .iter()
            .map(|(name, v)| {
                let v = match v {
                    Val::Str(x) => ClaimValue::Str(x.clone()),
                    Val::Arr(x) => ClaimValue::StrArray(vec![x.clone()]),
                    Val::Int(x) => ClaimValue::Int(*x),
                    Val::Events => {
                        ClaimValue::Object(vec![SecretString::new(BACKCHANNEL_LOGOUT_EVENT)])
                    }
                };
                ((*name).to_owned(), v)
            })
            .collect();
        Ok(DecodedSegments {
            alg: self.alg.clone(),
            typ: Some(self.typ.clone()),
            kid: Some(self.kid.clone()),
            claims: ClaimSet::new(claims).ok_or(DecodeFailed)?,
        })
    }
}

struct StampPort {
    alg: AllowedAlg,
    calls: Cell<usize>,
}

impl ThinJwsVerifyPort for StampPort {
    fn alg(&self) -> AllowedAlg {
        self.alg
    }
    fn verify(
        &self,
        key: &JwkEntry,
        signing_input: &SecretString,
        signature: &SecretString,
    ) -> Result<(), SignatureRejected> {
        self.calls.set(self.calls.get() + 1);
        if signature.expose() == stamp(&key.kid, signing_input.expose()).expose() {
            Ok(())
        } else {
            Err(SignatureRejected)
        }
    }
}

/// 正しい入力の部品。負の入力は 1 区分につき 1 つの観点だけを変え、関係する欄はまとめて変える。
pub(super) struct Parts {
    alg: &'static str,
    typ: &'static str,
    kid: String,
    pub(super) claims: Claims,
    signer: String,
    /// 署名の後にヘッダの `alg` を書き換える値。
    rewritten_alg: Option<&'static str>,
    empty_signature: bool,
    key_alg: AllowedAlg,
    port_alg: AllowedAlg,
    now: i64,
}

impl Parts {
    pub(super) fn valid(kind: TokenKind, alg: AllowedAlg, n: usize) -> Self {
        Self {
            alg: alg_name(alg),
            typ: kind.typ(),
            kid: KID.into(),
            claims: valid_claims(kind, n),
            signer: KID.into(),
            rewritten_alg: None,
            empty_signature: false,
            key_alg: alg,
            port_alg: alg,
            now: NOW,
        }
    }

    /// `verifier` の種別と登録の方式 `alg` の方針で流す入力に組む。
    pub(super) fn build(self, verifier: TokenKind, alg: AllowedAlg) -> Input {
        let payload = payload_part(&self.claims);
        let signed_header = header_part(self.alg, self.typ, &self.kid);
        let signature = if self.empty_signature {
            SecretString::new("")
        } else {
            let signing_input = format!("{signed_header}.{}", payload.expose());
            stamp(&self.signer, &signing_input)
        };
        let shown_alg = self.rewritten_alg.unwrap_or(self.alg);
        let header = header_part(shown_alg, self.typ, &self.kid);
        Input {
            token: SecretString::new(format!(
                "{header}.{}.{}",
                payload.expose(),
                signature.expose()
            )),
            decoder: ExactDecoder {
                header: SecretString::new(header),
                payload,
                alg: shown_alg.into(),
                typ: self.typ.into(),
                kid: self.kid,
                claims: self.claims,
                calls: Cell::new(0),
            },
            policy: VerifierPolicy::new(
                ExpectedIssuer::new(ISS).unwrap(),
                ExpectedAudience::new(AUD).unwrap(),
                policy_kind(verifier),
                vec![alg],
                MAX_LEN,
            )
            .unwrap(),
            keys: vec![key_for(KID, self.key_alg)],
            port_alg: self.port_alg,
            now: self.now,
        }
    }
}

/// 一覧の 1 行を `n` 件目の入力にする。知らない case id は読み飛ばさず失敗にする。
fn negative(row: &Row, from: TokenKind, to: TokenKind, alg: AllowedAlg, n: usize) -> Input {
    let other = other_alg(alg);
    let mut p = Parts::valid(to, alg, n);
    match row.case_id {
        "alg_none" => p.alg = "none",
        "alg_hs256" => {
            p.alg = "HS256";
            p.signer = "public-key-as-shared-secret".into();
        }
        "alg_rewritten" => {
            p.rewritten_alg = Some([alg_name(other), "none", "HS256"][n % 3]);
        }
        "alg_outside_allowlist" => {
            p.alg = alg_name(other);
            p.key_alg = other;
            p.port_alg = other;
        }
        "key_alg_mismatch" => p.key_alg = other,
        "unknown_kid" => {
            p.kid = format!("unknown-{n}");
            p.signer = p.kid.clone();
        }
        "foreign_signature" => p.signer = "another-key".into(),
        "iss_mismatch" => {
            let iss = [
                "https://other.example",
                "https://issuer.example/",
                "http://issuer.example",
                "https://ISSUER.example",
            ][n % 4];
            set(&mut p.claims, "iss", Val::Str(SecretString::new(iss)));
        }
        "aud_mismatch" => {
            let aud = match n % 3 {
                0 => Val::Str(SecretString::new("other")),
                1 => Val::Arr(SecretString::new("other")),
                _ => Val::Str(SecretString::new(format!("{AUD}x"))),
            };
            set(&mut p.claims, "aud", aud);
        }
        "expired_past" => {
            let exp = NOW - 1 - i64::try_from(n).unwrap();
            set(&mut p.claims, "exp", Val::Int(exp));
        }
        "exp_equal_now" => {
            p.now = NOW + i64::try_from(n).unwrap();
            set(&mut p.claims, "exp", Val::Int(p.now));
        }
        id if id == format!("typ_{}_to_{}", row.from, row.to) => {
            p.typ = from.typ();
            p.claims = valid_claims(from, n);
        }
        id if id == format!("shape_{}_to_{}", row.from, row.to) => {
            p.claims = valid_claims(from, n);
            // ID の形は `nonce` の有無を交互にし、禁止と必須の欠けの両方を通す。
            if from == TokenKind::Id && n.is_multiple_of(2) {
                let nonce = SecretString::new(format!("nonce-{n}"));
                p.claims.push(("nonce", Val::Str(nonce)));
            }
        }
        unknown => panic!("unknown case id {unknown}"),
    }
    p.build(to, alg)
}

pub(super) struct Outcome {
    pub(super) result: Result<(), Rejection>,
    pub(super) decode_calls: usize,
    pub(super) signature_calls: usize,
}

/// 形・解析・ヘッダ・鍵の選び・署名・クレームの 6 段を通しで流す。
pub(super) fn run_input(input: &Input) -> Outcome {
    let port = StampPort {
        alg: input.port_alg,
        calls: Cell::new(0),
    };
    let token = PresentedToken::new(input.token.clone());
    let result = (|| {
        let jws = check_shape(&input.policy, token)?.decode(&input.decoder)?;
        let header = check_header(&input.policy, jws)?;
        let selected = select_key(header, &input.keys)?;
        let accepted = verify_signature(selected, &port)?;
        check_claims(accepted, input.now).map(|_| ())
    })();
    Outcome {
        result,
        decode_calls: input.decoder.calls.get(),
        signature_calls: port.calls.get(),
    }
}

/// 記録（`task-371-acceptance.md` の 2/8）の表の、行ごとの拒否の理由と件数。
fn expected_reasons(case_id: &str, total: usize) -> BTreeMap<&'static str, usize> {
    let reason = match case_id {
        // ID の形を流す 2 行は、禁止と必須の欠けを半分ずつ通す。
        "shape_id_to_access" | "shape_id_to_logout" => {
            return BTreeMap::from([("forbidden_claim", PER_CELL), ("missing_claim", PER_CELL)]);
        }
        "alg_none" | "alg_hs256" | "alg_rewritten" | "alg_outside_allowlist" => "alg_not_allowed",
        "key_alg_mismatch" => "key_alg_mismatch",
        "unknown_kid" => "unknown_kid",
        "foreign_signature" => "bad_signature",
        "iss_mismatch" => "iss_mismatch",
        "aud_mismatch" => "aud_mismatch",
        "expired_past" | "exp_equal_now" => "expired",
        id if id.starts_with("typ_") => "typ_mismatch",
        id if id.starts_with("shape_") => "forbidden_claim",
        unknown => panic!("unknown case id {unknown}"),
    };
    BTreeMap::from([(reason, total)])
}

#[test]
fn downstream_run_accepts_none_of_the_listed_inputs() {
    // SIGN-48・SIGN-5・SIGN-10・SIGN-11・SIGN-12・SIGN-17
    let (mut cells, mut total, mut accepted) = (0, 0, 0);
    for row in rows() {
        let verifiers = match row.to {
            "each" => KINDS.to_vec(),
            to => vec![kind_of(to)],
        };
        let mut reasons: BTreeMap<&str, usize> = BTreeMap::new();
        let (mut row_total, mut row_accepted) = (0, 0);
        for to in verifiers {
            let from = if row.from == "each" {
                to
            } else {
                kind_of(row.from)
            };
            for alg in ALGS {
                // 重複の検査はハッシュで行い、トークンを集めて持たない。
                let hasher = RandomState::new();
                let mut tokens = BTreeSet::new();
                for n in 0..PER_CELL {
                    let input = negative(&row, from, to, alg, n);
                    let out = run_input(&input);
                    tokens.insert(hasher.hash_one(input.token.expose()));
                    let at = (row.case_id, to, alg, n);
                    // 解析はヘッダ・鍵の検査より前の段なので、一覧の全ての入力で 1 回呼ばれる。
                    assert_eq!(out.decode_calls, 1, "{at:?}");
                    let Err(reason) = out.result else {
                        row_accepted += 1;
                        continue;
                    };
                    let reason = reason.as_str();
                    assert!(
                        row.reasons.split('|').any(|r| r == reason),
                        "{at:?} {reason}"
                    );
                    let stops_before_port = [
                        "alg_not_allowed",
                        "key_alg_mismatch",
                        "unknown_kid",
                        "typ_mismatch",
                    ]
                    .contains(&reason);
                    let want = usize::from(!stops_before_port);
                    assert_eq!(out.signature_calls, want, "{at:?} {reason}");
                    *reasons.entry(reason).or_default() += 1;
                }
                assert_eq!(tokens.len(), PER_CELL, "{} {to:?} {alg:?}", row.case_id);
                cells += 1;
                row_total += PER_CELL;
            }
        }
        // 記録の表の内訳を全ての行で固定し、別の理由の拒否で通らないようにする。
        let want = expected_reasons(row.case_id, row_total);
        assert_eq!(reasons, want, "{}", row.case_id);
        println!(
            "{} total={row_total} accepted={row_accepted} {reasons:?}",
            row.case_id
        );
        total += row_total;
        accepted += row_accepted;
    }
    println!("cells={cells} total={total} accepted={accepted}");
    assert_eq!(accepted, 0);
    assert_eq!((cells, total), (90, 9_000));
}

/// 対照: 変更前の入力は同じ道で全て受理され、受理 0 件が空振りでないことを示す。
#[test]
fn downstream_run_counts_valid_tokens_as_accepted() {
    let (mut total, mut accepted) = (0, 0);
    for kind in KINDS {
        for alg in ALGS {
            for n in 0..PER_CELL {
                let out = run_input(&Parts::valid(kind, alg, n).build(kind, alg));
                total += 1;
                accepted += usize::from(out.result.is_ok());
            }
        }
    }
    println!("valid total={total} accepted={accepted}");
    assert_eq!((total, accepted), (600, 600));
}

/// 一覧の理由は `alg_not_allowed` だが、署名部が空の形は形の段で `malformed` になる（差は緩めず残す。AUDB-6）。
#[test]
fn downstream_run_rejects_alg_none_with_empty_signature() {
    // SIGN-5
    let (mut total, mut rejected) = (0, 0);
    for kind in KINDS {
        for alg in ALGS {
            for n in 0..PER_CELL {
                let mut p = Parts::valid(kind, alg, n);
                p.alg = "none";
                p.empty_signature = true;
                let out = run_input(&p.build(kind, alg));
                total += 1;
                let at = (kind, alg, n);
                assert_eq!(out.result, Err(Rejection::Malformed), "{at:?}");
                assert_eq!((out.decode_calls, out.signature_calls), (0, 0), "{at:?}");
                rejected += 1;
            }
        }
    }
    println!("empty_signature total={total} rejected={rejected}");
    assert_eq!((total, rejected), (600, 600));
}

/// 秘密値を持つ入れ物の `Debug` は固定の文字列と完全に一致し、値・長さ・ハッシュが出ない。
#[test]
fn downstream_containers_debug_is_fixed() {
    // SECR-11・SECR-13・SECR-30
    fn assert_fixed(value: &dyn std::fmt::Debug, want: &str) {
        // 失敗の表示に出力を載せない。
        assert!(format!("{value:?}") == want, "{want}");
        assert!(format!("{value:#?}") == want, "{want}");
    }
    let secret = || SecretString::new("MARKVALUE");
    for val in [
        Val::Str(secret()),
        Val::Arr(secret()),
        Val::Int(NOW),
        Val::Events,
    ] {
        assert_fixed(&val, "Val(<redacted>)");
    }
    let parts = || Parts::valid(TokenKind::Id, AllowedAlg::Es256, 0);
    assert_fixed(&parts(), "Parts(<redacted>)");
    let input = parts().build(TokenKind::Id, AllowedAlg::Es256);
    assert_fixed(&input, "Input(<redacted>)");
    assert_fixed(&input.decoder, "ExactDecoder(<redacted>)");
}
