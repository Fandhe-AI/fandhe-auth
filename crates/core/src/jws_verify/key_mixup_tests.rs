//! 鍵・署名の取り違えの拒否の件数の行列（SIGN-5。TASK-353 の 4/8）。区分 4 × 種別 3 × 方式 2 × 各 100 件。
//! ES256 は試験専用 `ring` の実署名・実検証、RS256 は合成の署名と既知の組の口〔モック〕。通っても SIGN-5 を満たしたことにはならない（ACPT-7）。
//! 失敗の表示は区分名と件数だけで、トークンを出さない（SECR-23）。

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::{Es256VerifyPort, base64url};
use crate::es256_sign::Es256SignPort;
use crate::jws_issue::test_support::{
    AltSyntheticRs256, IssuedRecord, RingEs256, SyntheticRs256, header_fields, issue_matrix,
};
use crate::rs256_sign::Rs256SignPort;

const PER_CELL: usize = 100;

fn allowlist(kind: TokenKind, alg: SigningAlg) -> AlgAllowlist {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
    .allowlist()
}

fn parts(token: &str) -> (String, String, String) {
    let mut it = token.split('.');
    let mut next = || it.next().unwrap().to_owned();
    (next(), next(), next())
}

fn cell(r: &IssuedRecord) -> usize {
    TokenKind::ALL.iter().position(|k| *k == r.kind).unwrap() * 2
        + SigningAlg::ALL.iter().position(|a| *a == r.alg).unwrap()
}

fn other_alg(a: SigningAlg) -> SigningAlg {
    *SigningAlg::ALL.iter().find(|x| **x != a).unwrap()
}

#[test]
fn f2_key_and_signature_mixup_matrix_is_all_rejected() {
    let m = issue_matrix(PER_CELL);
    assert_eq!(m.records.len(), 3 * 2 * PER_CELL);
    let keys = key_set_from(&m.jwks);
    let known: Vec<_> = m
        .records
        .iter()
        .filter(|r| r.alg == SigningAlg::Rs256)
        .map(|r| {
            let (h, p, s) = parts(r.token.expose());
            (
                SyntheticRs256::modulus(),
                format!("{h}.{p}").into_bytes(),
                base64url::decode(s.as_bytes()).unwrap(),
            )
        })
        .collect();
    let (es_v, rs_v) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
    let ports = VerifyPorts {
        es256: &es_v,
        rs256: &rs_v,
    };
    let kid_of = |alg: SigningAlg| {
        if alg == SigningAlg::Es256 {
            m.es_kid.clone()
        } else {
            m.rs_kid.clone()
        }
    };

    // 陽性対照 1: 正規の 600 件は同じ鍵・口・設定で署名の段を通る。
    for r in &m.records {
        let res = allowlist(r.kind, r.alg).verify_compact(r.token.expose(), &keys, &ports);
        assert_eq!(res.map(|c| c.alg()).ok(), Some(r.alg));
    }
    assert!(es_v.calls.get() > 0 && rs_v.calls.get() > 0);

    let (es_calls, rs_calls) = (es_v.calls.get(), rs_v.calls.get());
    let mut counts = [[0usize; 6]; 4];
    let mut accepted = 0usize;
    let mut record = |class: usize, r: &IssuedRecord, res: Result<(), VerifyRejection>, want| {
        if res.is_ok() {
            accepted += 1;
        }
        assert_eq!(res.err(), Some(want), "class {class}");
        counts[class][cell(r)] += 1;
    };

    // (a)(b)(c): 署名の口を呼ばずに拒否される。
    for r in &m.records {
        let f = header_fields(r.token.expose()).expect("canonical header");
        let (_, p, s) = parts(r.token.expose());
        // (a) 設定の方式だけをもう一方にする。
        let res = allowlist(r.kind, other_alg(r.alg))
            .verify_compact(r.token.expose(), &keys, &ports)
            .map(|_| ());
        record(0, r, res, VerifyRejection::AlgNotAllowed);
        // (b) kid だけをもう一方の方式の鍵のものにする。
        let hdr = format!(
            "{{\"alg\":\"{}\",\"kid\":\"{}\",\"typ\":\"{}\"}}",
            f.alg,
            kid_of(other_alg(r.alg)),
            f.typ
        );
        let t = format!("{}.{p}.{s}", base64url::encode(hdr.as_bytes()));
        let res = allowlist(r.kind, r.alg)
            .verify_compact(&t, &keys, &ports)
            .map(|_| ());
        record(1, r, res, VerifyRejection::KeyAlgMismatch);
        // (c) 鍵の集合からその kid だけを除く。
        let without = key_set_from(&m.jwks.without(&r.kid));
        let res = allowlist(r.kind, r.alg)
            .verify_compact(r.token.expose(), &without, &ports)
            .map(|_| ());
        record(2, r, res, VerifyRejection::UnknownKid);
    }
    assert_eq!((es_v.calls.get(), rs_v.calls.get()), (es_calls, rs_calls));

    // (d): ヘッダとペイロードはそのまま、別の鍵の署名に差し替える。
    let es_other = RingEs256::new();
    let mut other_point = [0u8; 65];
    other_point.copy_from_slice(&es_other.public());
    let alt = AltSyntheticRs256;
    let alt_sig = alt.sign_rs256(b"").unwrap();
    // 陽性対照 2: 偽造した署名は、その別の鍵で検証すれば通る（誤りは鍵の取り違えの 1 点だけ）。
    {
        let input = b"probe";
        let sig = es_other.sign_es256(input).unwrap();
        assert!(es_v.verify_es256(&other_point, input, &sig).is_ok());
        let alt_known = ExactRs256Verify::new(vec![(
            alt.public_modulus().unwrap(),
            input.to_vec(),
            alt_sig.clone(),
        )]);
        assert!(
            alt_known
                .verify_rs256(&alt.public_modulus().unwrap(), &[1, 0, 1], input, &alt_sig)
                .is_ok()
        );
    }
    for r in &m.records {
        let (h, p, _) = parts(r.token.expose());
        let sig = if r.alg == SigningAlg::Es256 {
            es_other
                .sign_es256(format!("{h}.{p}").as_bytes())
                .unwrap()
                .to_vec()
        } else {
            alt_sig.clone()
        };
        let t = format!("{h}.{p}.{}", base64url::encode(&sig));
        let res = allowlist(r.kind, r.alg)
            .verify_compact(&t, &keys, &ports)
            .map(|_| ());
        record(3, r, res, VerifyRejection::BadSignature);
    }

    assert_eq!(accepted, 0, "accepted count");
    for (class, per_class) in counts.iter().enumerate() {
        assert_eq!(*per_class, [PER_CELL; 6], "class {class}");
        assert_eq!(per_class.iter().sum::<usize>(), 6 * PER_CELL);
    }
    assert_eq!(counts.iter().flatten().sum::<usize>(), 4 * 6 * PER_CELL);
}
