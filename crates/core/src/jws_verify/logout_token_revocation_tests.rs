//! 250 人 × 4 クライアントの失効で作る Logout Token の受理と、`sid`・`sub` の照合（TASK-379 の 3/8・4/8。`RVPG-7`）。〔モック〕
//! 照合の相手は、同じクライアントのアクセストークンと ID トークンの検証を通ったペイロードから読み戻した値。
//! ID トークンは試験の中で作る最小の形で、本番の発行の経路（TASK-284）ではない。失効は試験の中の状態の遷移で表す。
//! `jti` は失効の時点で通知ごとに乱数 16 バイトで採番し、検証後に読み戻した値の重複を数える。
//! この採番は試験の中だけのもの。文字列への写しは本体の組み立てで、再送での不変は `logout_token_resend_tests.rs`。
//! 範囲外: 期限の長さ・送出・保存した `sid`・`sub` を引く経路（`CLM-41`。結線は TASK-708。通知の側は同じ鍵から導き直す）。
//! 合格しても `RVPG-7` を満たしたことにはならない（ACPT-7）。失敗の表示は件数と固定のラベルだけ（SECR-23）。

use std::collections::{BTreeMap, HashSet};

use ring::rand::{SecureRandom, SystemRandom};

use super::claims_stage::ClaimsChecked;
use super::logout_token_issue_tests::{FORBIDDEN, ISSUED_NAMES, top_level_names, with_keys};
use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify};
use super::*;
use crate::access_claims::AccessTokenClaims;
use crate::access_claims::draft::AccessTokenClaimsDraft;
use crate::access_claims::payload::write_json_string;
use crate::access_claims::sid::constancy_tests::{KeyMaterial, RingSidMac};
use crate::access_claims::sid::{SidLineageId, derive_sid};
use crate::access_claims::sub::issuance_tests::RingSubMac;
use crate::access_claims::sub::{SubjectSector, derive_sub};
use crate::auth_config::AuthConfig;
use crate::db_contract::{OutboxJti, PrincipalId};
use crate::dpop::base64url;
use crate::dpop::json_shape::{decode_string, top_level_members};
use crate::jws_issue::test_support::header_fields;
use crate::jws_issue::{IssueKeys, issue_for_client};
use crate::logout_token::{
    LogoutTokenClaimParts, LogoutTokenClaims, LogoutTokenLifetime, issue_logout_token,
};

const ISS: &str = "https://issuer.example";
const RS_AUD: &str = "https://rs.example";
const CLIENTS: [&str; 4] = ["rp-a", "rp-b", "rp-c", "rp-d"];
const PRINCIPALS: usize = 250;
/// 対照は検出力の確認だけなので、本人を減らす。
const CONTROL_PRINCIPALS: usize = 10;
const ISSUED_AT: u64 = 1_700_000_000;
const REVOKED_AT: u64 = ISSUED_AT + 60;
/// 合成の期限の長さ。要求値ではない。
const TOKEN_LIFETIME: u64 = 600;
const LOGOUT_LIFETIME: u64 = 100;
/// 検証側・発行側の定数と共有しない期待値。
const EXPECTED_EVENTS: &str = "{\"http://schemas.openid.net/event/backchannel-logout\":{},\
    \"https://issuer.example/event/session-revoked\":{}}";

struct Session {
    principal: PrincipalId,
    lineage: SidLineageId,
}

/// `jti` の出どころ。`Random` 以外は重複の数え上げの対照。
#[derive(Clone, Copy)]
enum JtiSource {
    Random,
    Constant,
    PerSession,
}

fn random_jti(rng: &SystemRandom) -> OutboxJti {
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).expect("rng");
    OutboxJti::new(bytes.to_vec()).expect("jti")
}

/// 失効済みのセッション。通知はこの型からだけ作る。`jtis` は宛先の順で、失効の時点で固定する。
struct RevokedSession {
    session: Session,
    jtis: [OutboxJti; CLIENTS.len()],
}

impl Session {
    fn nth(i: usize) -> Self {
        Self {
            principal: PrincipalId::new(format!("principal-{i:03}").into_bytes())
                .expect("principal"),
            lineage: SidLineageId::new(format!("lineage-{i:03}").into_bytes()).expect("lineage"),
        }
    }

    fn revoke(self, source: JtiSource) -> RevokedSession {
        let rng = SystemRandom::new();
        let jtis = match source {
            JtiSource::Random => std::array::from_fn(|_| random_jti(&rng)),
            JtiSource::Constant => {
                let jti = OutboxJti::new(vec![0x5a; 16]).expect("jti");
                std::array::from_fn(|_| jti.clone())
            }
            JtiSource::PerSession => {
                let jti = random_jti(&rng);
                std::array::from_fn(|_| jti.clone())
            }
        };
        RevokedSession {
            session: self,
            jtis,
        }
    }
}

/// 検証を通ったペイロードから読み戻した値。`Debug` は付けない（SECR-23）。
struct SidSub {
    sid: String,
    sub: String,
}

struct ClientTokens {
    access: SidSub,
    id: SidSub,
}

/// 通知の側の条件。`value_shift`・`verifier_shift` は対照で隣のクライアントを指すためのずれ。
struct NoticeSide {
    sid_port: RingSidMac,
    sub_port: RingSubMac,
    value_shift: usize,
    verifier_shift: usize,
    jti_source: JtiSource,
}

/// 件数と固定の理由の綴りだけを持つ。
#[derive(Default)]
struct Tally {
    issued: usize,
    accepted: usize,
    rejected: BTreeMap<&'static str, usize>,
    bad_header: usize,
    bad_names: usize,
    forbidden: usize,
    bad_events: usize,
    compared: usize,
    sid_vs_access: usize,
    sid_vs_id: usize,
    sub_vs_access: usize,
    sub_vs_id: usize,
    distinct_sid: usize,
    distinct_sub: usize,
    jti_mismatch: usize,
    distinct_jti: usize,
    es256_calls: usize,
    rs256_calls: usize,
}

impl Tally {
    /// `[sid×アクセス, sid×ID, sub×アクセス, sub×ID]`
    fn mismatches(&self) -> [usize; 4] {
        [
            self.sid_vs_access,
            self.sid_vs_id,
            self.sub_vs_access,
            self.sub_vs_id,
        ]
    }
}

struct Verifiers<'a> {
    set: &'a VerifyKeySet,
    es256: RingEs256Verify,
    rs256: ExactRs256Verify,
}

impl Verifiers<'_> {
    fn verify<'t>(
        &self,
        compact: &'t str,
        kind: TokenKind,
        aud: &str,
        now_secs: u64,
    ) -> Result<ClaimsChecked<'t>, VerifyRejection> {
        let cfg = VerifierConfig::new(
            VerifyIssuer::new(ISS).expect("iss"),
            VerifyAudience::new(aud).expect("aud"),
            kind,
            SigningAlg::Es256,
        );
        let ports = VerifyPorts {
            es256: &self.es256,
            rs256: &self.rs256,
        };
        let now_ms = i64::try_from(now_secs * 1000).expect("now");
        cfg.allowlist()
            .verify_compact(compact, self.set, &ports)
            .and_then(|c| cfg.check_claims(c, now_ms))
    }
}

fn payload_text(checked: &ClaimsChecked<'_>) -> String {
    let bytes = base64url::decode(checked.payload_part().as_bytes()).expect("payload b64");
    std::str::from_utf8(&bytes).expect("utf-8").to_owned()
}

fn member<'a>(payload: &'a str, name: &str) -> &'a str {
    let members = top_level_members(payload).expect("object");
    members
        .iter()
        .find(|m| m.key == name)
        .map(|m| m.raw)
        .expect("member")
}

fn sid_sub(payload: &str) -> SidSub {
    SidSub {
        sid: decode_string(member(payload, "sid")).expect("sid"),
        sub: decode_string(member(payload, "sub")).expect("sub"),
    }
}

/// 1 人 × 1 クライアントのアクセストークンと ID トークンを発行し、検証を通ったペイロードから読み戻す。
fn issue_tokens(
    session: &Session,
    client: &str,
    keys: &IssueKeys<'_>,
    sid_port: &RingSidMac,
    sub_port: &RingSubMac,
    verifiers: &Verifiers<'_>,
) -> ClientTokens {
    let sid = derive_sid(&session.lineage, client, sid_port).expect("sid");
    let sector = SubjectSector::ClientIdDeemed(client);
    let sub = derive_sub(&session.principal, &sector, sub_port).expect("sub");
    let exp = ISSUED_AT + TOKEN_LIFETIME;

    let access = AccessTokenClaims::from_draft(AccessTokenClaimsDraft {
        iss: Some(ISS),
        sub: Some(sub.as_str()),
        aud: Some(&[RS_AUD]),
        iat: Some(ISSUED_AT),
        exp: Some(exp),
        jti: Some("access-jti"),
        sid: Some(sid.as_str()),
        client_id: Some(client),
        scope: Some("scope-a"),
        auth_time: ISSUED_AT,
        acr: "acr-a",
        amr: &["amr-a"],
        auth_event_id: "event-a",
    })
    .expect("access claims")
    .to_json_payload();

    let mut id = String::from("{\"iss\":");
    write_json_string(&mut id, ISS);
    for (name, value) in [
        ("sub", sub.as_str()),
        ("aud", client),
        ("sid", sid.as_str()),
    ] {
        id.push(',');
        write_json_string(&mut id, name);
        id.push(':');
        write_json_string(&mut id, value);
    }
    id.push_str(&format!(",\"iat\":{ISSUED_AT},\"exp\":{exp}}}"));

    let read = |kind, aud, payload: &str| {
        let token = issue_for_client(kind, None, keys, payload.as_bytes()).expect("issue");
        let checked = verifiers
            .verify(token.expose(), kind, aud, ISSUED_AT)
            .expect("token accepted");
        sid_sub(&payload_text(&checked))
    };
    ClientTokens {
        access: read(TokenKind::Access, RS_AUD, access.expose()),
        id: read(TokenKind::Id, client, &id),
    }
}

/// 失効済みのセッション 1 つ × 宛先 1 つの Logout Token を発行し、検証して数える。
/// 戻り値は検証を通ったペイロードの `jti`（拒否なら `None`）。
fn notify(
    revoked: &RevokedSession,
    client_index: usize,
    keys: &IssueKeys<'_>,
    side: &NoticeSide,
    verifiers: &Verifiers<'_>,
    tokens: &ClientTokens,
    tally: &mut Tally,
) -> Option<String> {
    let RevokedSession { session, jtis } = revoked;
    let aud = CLIENTS[client_index];
    let value_client = CLIENTS[(client_index + side.value_shift) % CLIENTS.len()];
    let sid = derive_sid(&session.lineage, value_client, &side.sid_port).expect("sid");
    let sector = SubjectSector::ClientIdDeemed(value_client);
    let sub = derive_sub(&session.principal, &sector, &side.sub_port).expect("sub");
    let claims = LogoutTokenClaims::new(LogoutTokenClaimParts {
        iss: ISS,
        sub: sub.as_str(),
        aud,
        jti: &jtis[client_index],
        sid: sid.as_str(),
    })
    .expect("logout claims");
    let now_ms = i64::try_from(REVOKED_AT * 1000).expect("now");
    let config = AuthConfig::new()
        .with_logout_token_lifetime(std::time::Duration::from_secs(LOGOUT_LIFETIME));
    let lifetime = LogoutTokenLifetime::from_config(&config).expect("accepted");
    let token = issue_logout_token(&claims, now_ms, lifetime, None, keys).expect("issue");
    tally.issued += 1;

    let header = header_fields(token.expose()).expect("header");
    tally.bad_header += usize::from(header.typ != "logout+jwt" || header.alg != "ES256");

    let verifier_aud = CLIENTS[(client_index + side.verifier_shift) % CLIENTS.len()];
    let checked =
        match verifiers.verify(token.expose(), TokenKind::Logout, verifier_aud, REVOKED_AT) {
            Ok(checked) => checked,
            Err(e) => {
                *tally.rejected.entry(e.reason()).or_default() += 1;
                return None;
            }
        };
    tally.accepted += 1;

    let names = top_level_names(&checked);
    tally.bad_names += usize::from(names != ISSUED_NAMES);
    tally.forbidden += usize::from(names.iter().any(|n| FORBIDDEN.contains(&n.as_str())));
    let payload = payload_text(&checked);
    tally.bad_events += usize::from(member(&payload, "events") != EXPECTED_EVENTS);

    let notice = sid_sub(&payload);
    tally.compared += 1;
    tally.sid_vs_access += usize::from(notice.sid != tokens.access.sid);
    tally.sid_vs_id += usize::from(notice.sid != tokens.id.sid);
    tally.sub_vs_access += usize::from(notice.sub != tokens.access.sub);
    tally.sub_vs_id += usize::from(notice.sub != tokens.id.sub);

    let read_jti = decode_string(member(&payload, "jti")).expect("jti");
    let expected_jti = base64url::encode(jtis[client_index].as_bytes());
    tally.jti_mismatch += usize::from(read_jti != expected_jti);
    Some(read_jti)
}

/// 発行 → 失効 → 通知の順に `principals` 人 × 4 クライアントを流す。通知の側の条件は `side` が作る。
fn run(principals: usize, side: impl FnOnce(&KeyMaterial, &RingSubMac) -> NoticeSide) -> Tally {
    let material = KeyMaterial::random();
    let sid_port = RingSidMac::new(&material);
    let sub_port = RingSubMac::random();
    let side = side(&material, &sub_port);
    let mut tally = Tally::default();

    with_keys(|keys, _, set| {
        let verifiers = Verifiers {
            set,
            es256: RingEs256Verify::new(),
            rs256: ExactRs256Verify::new(vec![]),
        };
        let sessions: Vec<Session> = (0..principals).map(Session::nth).collect();
        let tokens: Vec<Vec<ClientTokens>> = sessions
            .iter()
            .map(|s| {
                CLIENTS
                    .iter()
                    .map(|c| issue_tokens(s, c, keys, &sid_port, &sub_port, &verifiers))
                    .collect()
            })
            .collect();
        let all = || tokens.iter().flatten();
        tally.distinct_sid = all().map(|t| &t.access.sid).collect::<HashSet<_>>().len();
        tally.distinct_sub = all().map(|t| &t.access.sub).collect::<HashSet<_>>().len();

        let revoked: Vec<RevokedSession> = sessions
            .into_iter()
            .map(|s| s.revoke(side.jti_source))
            .collect();
        let mut jtis = HashSet::new();
        for (session, per_client) in revoked.iter().zip(&tokens) {
            // 発行と逆の順にたどり、値が導出の順に依らないことも通す。
            for (c, t) in per_client.iter().enumerate().rev() {
                jtis.extend(notify(session, c, keys, &side, &verifiers, t, &mut tally));
            }
        }
        tally.distinct_jti = jtis.len();
        tally.es256_calls = verifiers.es256.calls.get();
        tally.rs256_calls = verifiers.rs256.calls.get();
    });
    tally
}

/// 鍵を共有する通知の側。`sid` の口は別のインスタンスにする。
fn same_keys(material: &KeyMaterial, sub_port: &RingSubMac) -> NoticeSide {
    NoticeSide {
        sid_port: RingSidMac::new(material),
        sub_port: sub_port.clone(),
        value_shift: 0,
        verifier_shift: 0,
        jti_source: JtiSource::Random,
    }
}

#[test]
fn rvpg7_250_principals_by_4_clients_all_verified_and_matched() {
    const TOTAL: usize = PRINCIPALS * CLIENTS.len();
    assert_eq!(TOTAL, 1_000);

    let t = run(PRINCIPALS, same_keys);

    assert_eq!(t.issued, TOTAL, "issued");
    assert_eq!(t.rejected, BTreeMap::new(), "rejected by reason");
    assert_eq!(t.accepted, TOTAL, "accepted");
    assert_eq!(t.bad_header, 0, "typ or alg");
    assert_eq!(t.bad_names, 0, "claim names");
    assert_eq!(t.forbidden, 0, "forbidden claims");
    assert_eq!(t.bad_events, 0, "events shape");
    assert_eq!(t.compared, TOTAL, "compared");
    assert_eq!(t.mismatches(), [0; 4], "sid/sub mismatches");
    assert_eq!(t.distinct_sid, TOTAL, "distinct sid");
    assert_eq!(t.distinct_sub, TOTAL, "distinct sub");
    assert_eq!(t.jti_mismatch, 0, "jti round trip");
    assert_eq!(t.distinct_jti, TOTAL, "distinct jti");
    // アクセス・ID・Logout の全件が署名の段に届き、RS256 の口は使わない。
    assert_eq!(t.es256_calls, 3 * TOTAL, "es256 verify calls");
    assert_eq!(t.rs256_calls, 0, "rs256 verify calls");
}

const CONTROL_TOTAL: usize = CONTROL_PRINCIPALS * CLIENTS.len();

#[test]
fn rvpg7_counter_detects_sid_from_another_key() {
    let t = run(CONTROL_PRINCIPALS, |material, sub_port| NoticeSide {
        sid_port: RingSidMac::new(&KeyMaterial::random()),
        ..same_keys(material, sub_port)
    });
    assert_eq!(t.accepted, CONTROL_TOTAL);
    assert_eq!(t.mismatches(), [CONTROL_TOTAL, CONTROL_TOTAL, 0, 0]);
}

#[test]
fn rvpg7_counter_detects_sub_from_another_key() {
    let t = run(CONTROL_PRINCIPALS, |material, sub_port| NoticeSide {
        sub_port: RingSubMac::random(),
        ..same_keys(material, sub_port)
    });
    assert_eq!(t.accepted, CONTROL_TOTAL);
    assert_eq!(t.mismatches(), [0, 0, CONTROL_TOTAL, CONTROL_TOTAL]);
}

#[test]
fn rvpg7_counter_detects_values_of_neighbor_client() {
    let t = run(CONTROL_PRINCIPALS, |material, sub_port| NoticeSide {
        value_shift: 1,
        ..same_keys(material, sub_port)
    });
    assert_eq!(t.accepted, CONTROL_TOTAL);
    assert_eq!(t.mismatches(), [CONTROL_TOTAL; 4]);
}

#[test]
fn rvpg7_logout_token_for_another_client_is_rejected() {
    let t = run(CONTROL_PRINCIPALS, |material, sub_port| NoticeSide {
        verifier_shift: 1,
        ..same_keys(material, sub_port)
    });
    assert_eq!(t.accepted, 0);
    assert_eq!(
        t.rejected,
        BTreeMap::from([("aud_mismatch", CONTROL_TOTAL)])
    );
}

#[test]
fn rvpg7_counter_detects_constant_jti() {
    let t = run(CONTROL_PRINCIPALS, |material, sub_port| NoticeSide {
        jti_source: JtiSource::Constant,
        ..same_keys(material, sub_port)
    });
    assert_eq!(t.accepted, CONTROL_TOTAL);
    assert_eq!(t.mismatches(), [0; 4]);
    assert_eq!(t.distinct_jti, 1);
}

#[test]
fn rvpg7_counter_detects_jti_shared_within_session() {
    let t = run(CONTROL_PRINCIPALS, |material, sub_port| NoticeSide {
        jti_source: JtiSource::PerSession,
        ..same_keys(material, sub_port)
    });
    assert_eq!(t.accepted, CONTROL_TOTAL);
    assert_eq!(t.mismatches(), [0; 4]);
    assert_eq!(t.distinct_jti, CONTROL_PRINCIPALS);
}
