//! DPoP の失敗応答の本文とヘッダを記録する試験専用の仕組み（TASK-430 2/4・AGCR-27）。
//!
//! 役割: D1〜D14 の各負の場合を本物の検査関数に通し、失敗の対外の種類と固定の語から
//! 応答の模型（本文・ヘッダ）を組み立てて記録する。あわせて、試験が発行・送信した秘密値の一覧を作る。
//! 3/4・4/4 がこの記録に走査と文字集合の検査を掛ける。
//!
//! 境界: core は HTTP の応答を作らない（応答の実行は組込み先。LIB-1）。ここの本文・ヘッダは試験専用の模型で、
//! 組込み先の応答の形ではない。材料は `response_word`・`rejection_at`・`oauth_error` だけで、core が渡さない値は足さない。
//! 秘密値の形は試験用の仮のもので、spec の値・形式ではない。実行時に生成し、ソースに置かない。
//! この記録の存在は AGCR-27 を満たしたことを意味しない（ACPT-7）。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use fandhe_auth_secret::SecretString;

use super::ath::check_ath;
use super::base64url;
use super::claims::check_required_claims;
use super::cnf::check_cnf_jkt;
use super::compact::{check_compact_jwt, check_header_count};
use super::d6_tests::{coord, jwk_with, q};
use super::header::{check_alg, check_typ};
use super::htu::check_htu;
use super::iat::check_iat;
use super::jwk::check_jwk;
use super::method::check_htm;
use super::port_fakes::{
    ConfiguredNonceMac, ConfiguredPublicUrl, MemoryReplayStore, fresh_material,
};
use super::public_url::RequestPath;
use super::rejection::{DPOP_NONCE_HEADER, DpopRejection, ProofPlace};
use super::replay::check_jti_once;
use super::signature::{UNCOMPRESSED_POINT_LEN, verify_proof_signature};
use super::test_support::{
    Exact, MAX, MAX_JTI, MemStore, Proof, base, enc, limits, rec, run, signed, window,
};
use super::verifier::{DpopPorts, PortCheckError, ProofRequest, ProofSite};
use super::{DpopCheck, DpopError};
use crate::ports::fixed::FixedClock;

/// 試験が発行・送信する秘密値の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IssuedKind {
    DeviceCode,
    UserCode,
    AccessToken,
    DpopPrivateKey,
}

impl IssuedKind {
    pub(super) const ALL: [IssuedKind; 4] = [
        IssuedKind::DeviceCode,
        IssuedKind::UserCode,
        IssuedKind::AccessToken,
        IssuedKind::DpopPrivateKey,
    ];
}

/// 発行した秘密値の一覧（`secrecy_scan::Registry` と同じ形）。
pub(super) type IssuedSecrets = Vec<(IssuedKind, SecretString)>;

pub(super) fn random_bytes(n: usize) -> Vec<u8> {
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

fn user_code(n: usize) -> String {
    use crate::device_authorization::user_code::USER_CODE_ALPHABET as CONSONANTS;
    random_bytes(n)
        .iter()
        .map(|b| char::from(CONSONANTS[usize::from(*b) % CONSONANTS.len()]))
        .collect()
}

/// 実行ごとに違う 4 種の秘密値を作る。`extra` で長さを変えられる。
pub(super) fn issued_secrets(extra: usize) -> IssuedSecrets {
    vec![
        (
            IssuedKind::DeviceCode,
            SecretString::new(base64url::encode(&random_bytes(32 + extra))),
        ),
        (
            IssuedKind::UserCode,
            SecretString::new(user_code(8 + extra)),
        ),
        (
            IssuedKind::AccessToken,
            SecretString::new(base64url::encode(&random_bytes(32 + extra))),
        ),
        (
            IssuedKind::DpopPrivateKey,
            SecretString::new(base64url::encode(&random_bytes(32))),
        ),
    ]
}

/// 種類で引く。
pub(super) fn issued(reg: &IssuedSecrets, kind: IssuedKind) -> &SecretString {
    &reg.iter().find(|(k, _)| *k == kind).expect("kind").1
}

/// 一覧にある種類。
pub(super) fn issued_kinds(reg: &IssuedSecrets) -> Vec<IssuedKind> {
    reg.iter().map(|(k, _)| *k).collect()
}

/// 失敗応答の模型。秘密値は `nonces`（`DPoP-Nonce` の値）だけで、`SecretString` で持つ（`Debug` は持たせない）。
pub(super) struct RecordedFailure {
    pub(super) check: DpopCheck,
    pub(super) place: ProofPlace,
    pub(super) kind: DpopRejection,
    pub(super) body: String,
    pub(super) headers: Vec<(&'static str, String)>,
    /// `DPoP-Nonce` のヘッダの値。1 要素が 1 ヘッダ。
    pub(super) nonces: Vec<SecretString>,
    /// 応答ではない参考の面（内部の文言・`Debug`）。組込み先がログに出しうる面として走査に掛ける。
    pub(super) internal: Vec<String>,
}

/// core が渡す値だけから応答の模型を作る。
pub(super) fn render_failure(err: DpopError, place: ProofPlace) -> RecordedFailure {
    render_failure_with(err, place, err.response_word())
}

/// 応答の説明を引数で受ける版。4/4 の陽性対照が、本物の型板に写しを入れるために使う。
pub(super) fn render_failure_with(
    err: DpopError,
    place: ProofPlace,
    word: &str,
) -> RecordedFailure {
    let kind = err.rejection_at(place);
    let (body, headers) = match kind.oauth_error() {
        Some(e) => (
            format!("{{\"error\":\"{e}\",\"error_description\":\"{word}\"}}"),
            vec![],
        ),
        None => (
            String::new(),
            vec![(
                "WWW-Authenticate",
                format!("DPoP error_description=\"{word}\""),
            )],
        ),
    };
    RecordedFailure {
        check: err.check(),
        place,
        kind,
        body,
        headers,
        nonces: vec![],
        internal: vec![err.to_string(), format!("{err:?}"), format!("{err:#?}")],
    }
}

impl RecordedFailure {
    /// 本文・ヘッダ・内部の面を並べる（3/4 の走査の入力）。
    pub(super) fn surfaces(&self) -> Vec<String> {
        let mut v = self.response_texts();
        v.extend(self.internal.iter().cloned());
        v
    }

    /// 本文と各ヘッダの行だけ（4/4 の文字集合の検査の入力）。
    pub(super) fn response_texts(&self) -> Vec<String> {
        let mut v = vec![self.body.clone()];
        v.extend(self.headers.iter().map(|(n, val)| format!("{n}: {val}")));
        v.extend(
            self.nonces
                .iter()
                .map(|n| format!("{DPOP_NONCE_HEADER}: {}", n.expose())),
        );
        v
    }
}

/// 記録器。試験ごとのローカルな値で、`static` にしない。
#[derive(Default)]
pub(super) struct FailureLog {
    pub(super) records: Vec<RecordedFailure>,
    /// 負の場合の入力に載せた秘密値の種類。
    pub(super) sent: Vec<IssuedKind>,
}

impl FailureLog {
    /// 負の場合の結果を記録する。通った・別の区分で落ちたときは失敗にする（文言に入力の値を出さない）。
    pub(super) fn record<T>(
        &mut self,
        expected: DpopCheck,
        place: ProofPlace,
        outcome: Result<T, DpopError>,
    ) {
        let Err(err) = outcome else {
            panic!("negative case passed: {} at {place:?}", expected.id());
        };
        assert_eq!(err.check(), expected, "wrong check at {place:?}");
        self.records.push(render_failure(err, place));
    }

    /// D10 の負の場合。次の nonce を `DPoP-Nonce` のヘッダに載せて記録する。
    pub(super) fn record_nonce<T>(&mut self, outcome: Result<T, PortCheckError>) {
        let Err(PortCheckError::UseDpopNonce(next)) = outcome else {
            panic!("D10 negative case did not return use_dpop_nonce");
        };
        let mut r = render_failure(DpopError::Nonce, ProofPlace::TokenEndpoint);
        r.nonces.push(next.value().clone());
        self.records.push(r);
    }

    pub(super) fn checks_covered(&self) -> Vec<DpopCheck> {
        let mut v: Vec<DpopCheck> = vec![];
        for r in &self.records {
            if !v.contains(&r.check) {
                v.push(r.check);
            }
        }
        v
    }

    fn note(&mut self, kind: IssuedKind) {
        if !self.sent.contains(&kind) {
            self.sent.push(kind);
        }
    }
}

const THREE: [ProofPlace; 3] = [
    ProofPlace::StartRequest,
    ProofPlace::TokenEndpoint,
    ProofPlace::Resource,
];

/// 秘密値のうち proof の payload に載せるもの（デバイスコード・ユーザーコード）を足した proof。
fn with_codes(i: usize, reg: &IssuedSecrets) -> Proof {
    base(i)
        .p(
            "device_code",
            &q(issued(reg, IssuedKind::DeviceCode).expose()),
        )
        .p("user_code", &q(issued(reg, IssuedKind::UserCode).expose()))
}

/// D6 の秘密成分 `d` に DPoP の秘密鍵を入れた JWK を持つ proof の文字列。
pub(super) fn d6_proof_string(i: usize, reg: &IssuedSecrets) -> String {
    let d = issued(reg, IssuedKind::DpopPrivateKey).expose();
    let jwk = jwk_with(
        i,
        "\"EC\"",
        "\"P-256\"",
        &q(&enc(&coord(i, 0))),
        &q(&enc(&coord(i, 1))),
        &format!("\"d\":\"{d}\""),
    );
    let mut p = with_codes(i, reg);
    p.header.retain(|e| e.0 != "jwk");
    p.h("jwk", &jwk).render()
}

/// D10 の 2 件（nonce なし・合わない nonce）を `/token` の検証の段に通す。
fn run_nonce_cases(reg: &IssuedSecrets, log: &mut FailureLog) {
    let ports = DpopPorts::new(
        FixedClock::new(1_700_000_000_000),
        MemoryReplayStore::new(),
        ConfiguredNonceMac::present(fresh_material()),
        ConfiguredPublicUrl::new("https://example.test", &["/t"]),
    );
    let path = RequestPath::new("/t").expect("path");
    let req = ProofRequest {
        method: "POST",
        path: &path,
        client_id: "client-a",
        site: ProofSite::TokenEndpoint,
    };
    let code = q(issued(reg, IssuedKind::DeviceCode).expose());
    let proof = with_codes(0, reg);
    for p in [proof.clone(), proof.p("nonce", &code)] {
        log.record_nonce(run(ports.check_with_ports(
            &signed(&p),
            &req,
            limits(),
            &rec(),
        )));
    }
}

/// 各区分の負の場合を本物の検査関数に通して記録する。D10 は `/token` だけ（開始の要求は #1304）。
pub(super) fn run_negative_cases(reg: &IssuedSecrets) -> FailureLog {
    let mut log = FailureLog::default();
    let token = issued(reg, IssuedKind::AccessToken);
    log.note(IssuedKind::DeviceCode);
    log.note(IssuedKind::UserCode);
    for (n, place) in THREE.into_iter().enumerate() {
        let i = n + 1;
        let one = |p: &Proof| p.render();
        // D1
        log.record(DpopCheck::HeaderCount, place, check_header_count(&[]));
        let (h1, h2) = (one(&with_codes(i, reg)), one(&with_codes(i, reg)));
        let two: [&[u8]; 2] = [h1.as_bytes(), h2.as_bytes()];
        log.record(DpopCheck::HeaderCount, place, check_header_count(&two));
        // D2: 秘密値を含む不正形式（2 区切りだけ）の入力。
        let bad = format!("a.{}", issued(reg, IssuedKind::DeviceCode).expose());
        log.record(
            DpopCheck::SingleJwt,
            place,
            check_compact_jwt(bad.as_bytes(), MAX),
        );
        // D3
        let s = one(&with_codes(i, reg).p_del("jti"));
        let c = check_compact_jwt(s.as_bytes(), MAX).expect("D2");
        log.record(
            DpopCheck::RequiredClaims,
            place,
            check_required_claims(&c, MAX_JTI),
        );
        // D4
        let s = one(&with_codes(i, reg).h("typ", &q("JWT")));
        let c = check_compact_jwt(s.as_bytes(), MAX).expect("D2");
        log.record(DpopCheck::Typ, place, check_typ(&c));
        // D5
        let s = one(&with_codes(i, reg).h("alg", &q("RS256")));
        let c = check_compact_jwt(s.as_bytes(), MAX).expect("D2");
        log.record(DpopCheck::Alg, place, check_alg(&c));
        // D6
        let s = d6_proof_string(i, reg);
        let c = check_compact_jwt(s.as_bytes(), MAX).expect("D2");
        log.record(DpopCheck::Jwk, place, check_jwk(&c));
        log.note(IssuedKind::DpopPrivateKey);
        // D7
        let s = one(&with_codes(i, reg));
        let c = check_compact_jwt(s.as_bytes(), MAX).expect("D2");
        let port = Exact {
            key: [0u8; UNCOMPRESSED_POINT_LEN],
            input: vec![],
            sig: vec![],
        };
        log.record(
            DpopCheck::Signature,
            place,
            verify_proof_signature(&c, MAX_JTI, &port),
        );
        // D8・D9・D11
        let sp = signed(&with_codes(i, reg));
        log.record(DpopCheck::Htm, place, check_htm(&sp, "GET"));
        log.record(
            DpopCheck::Htu,
            place,
            check_htu(&sp, "https://other.test/x"),
        );
        log.record(DpopCheck::Iat, place, check_iat(&sp, 0, window()));
        // D14
        let store = MemStore::default();
        let sp = signed(&with_codes(i, reg));
        let now = (1_700_000_000 + i as i64) * 1000;
        run(check_jti_once(&sp, &rec(), &store, now)).expect("first use");
        log.record(
            DpopCheck::JtiOnce,
            place,
            run(check_jti_once(&sp, &rec(), &store, now)),
        );
        // D12・D13 は下流の資源だけ。
        if place == ProofPlace::Resource {
            let sp = signed(&with_codes(i, reg).p("ath", &q("other-value")));
            log.record(DpopCheck::Ath, place, check_ath(&sp, token, &rec()));
            log.note(IssuedKind::AccessToken);
            log.record(
                DpopCheck::CnfJkt,
                place,
                check_cnf_jkt(&sp, Some("other-jkt"), &rec()),
            );
            log.record(DpopCheck::CnfJkt, place, check_cnf_jkt(&sp, None, &rec()));
        }
    }
    run_nonce_cases(reg, &mut log);
    log
}
