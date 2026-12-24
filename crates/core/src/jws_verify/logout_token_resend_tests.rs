//! 初回・再送・pull の各送出で `iat`・`exp` を取り直し、期限切れを送らないこと（TASK-379 の 5/8。`RVPG-9`）と、
//! `jti` が変わらないこと（TASK-380 の 1/4。`RVPG-8`）の試験。〔モック〕
//! 受け口は模擬で、pull は同じ関数を呼ぶ 1 回の送出として表す。実際の送出はしない。
//! 合格しても確定にしない（ACPT-7）。失敗の表示は件数と固定のラベルだけ（SECR-23）。

use std::collections::HashSet;
use std::time::Duration;

use super::logout_token_issue_tests::{verify_es256_only, with_keys};
use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify};
use super::*;
use crate::auth_config::AuthConfig;
use crate::db_contract::OutboxJti;
use crate::dpop::base64url;
use crate::dpop::json_shape::{decode_string, top_level_members};
use crate::logout_token::{
    LogoutTokenClaimParts, LogoutTokenClaims, LogoutTokenLifetime, issue_logout_token,
};

/// 既定の `exp − iat` の期待値。本体の定数とは共有しない（`RVPG-9`）。
const EXPECTED_SPAN_SECS: i64 = 120;
/// 初回の送出の時刻。秒の端数を持たせる。
const FIRST_SEND_MS: i64 = 1_700_000_000_750;
/// 最初のトークンの `exp`（秒の切り捨て + 期限の長さ）のミリ秒。
const FIRST_EXP_MS: i64 = 1_700_000_120_000;
/// 失効の記録が持つ `jti` のバイト列と、クレームに出る綴りの期待値（本体の写しを通さない固定の値）。
const EVENT_JTIS: [(&[u8], &str); 3] = [
    (b"jti-1", "anRpLTE"),
    (b"jti-2", "anRpLTI"),
    (b"jti-3", "anRpLTM"),
];
/// 初回・再送・最初の `exp` ちょうどの再送・pull。
const SEND_TIMES_MS: [i64; 4] = [
    FIRST_SEND_MS,
    FIRST_SEND_MS + 30_000,
    FIRST_EXP_MS,
    FIRST_SEND_MS + 600_000,
];

fn claims() -> LogoutTokenClaims {
    claims_with(EVENT_JTIS[0].0)
}

/// 保存した `jti` のバイト列を読み直して組み立てる（送信器の取り直しの模擬）。
fn claims_with(stored: &[u8]) -> LogoutTokenClaims {
    let jti = OutboxJti::new(stored.to_vec()).expect("jti");
    LogoutTokenClaims::new(LogoutTokenClaimParts {
        iss: "https://issuer.example",
        sub: "user-1",
        aud: "svc-a",
        jti: &jti,
        sid: "sid-1",
    })
    .expect("claims")
}

fn send_with(
    config: &AuthConfig,
    claims: &LogoutTokenClaims,
    now_ms: i64,
    keys: &crate::jws_issue::IssueKeys<'_>,
) -> String {
    let lifetime = LogoutTokenLifetime::from_config(config).expect("accepted");
    issue_logout_token(claims, now_ms, lifetime, None, keys)
        .expect("issue")
        .expose()
        .to_owned()
}

/// 既定の設定で 1 回送る。
fn send(claims: &LogoutTokenClaims, now_ms: i64, keys: &crate::jws_issue::IssueKeys<'_>) -> String {
    send_with(&AuthConfig::new(), claims, now_ms, keys)
}

/// 検証を通ったトークンから読み戻した値。`Debug` は付けない（SECR-23）。
struct Read {
    iat: i64,
    exp: i64,
    jti: String,
}

fn verify(compact: &str, set: &VerifyKeySet, now_ms: i64) -> Result<Read, VerifyRejection> {
    let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(vec![]));
    let checked = verify_es256_only(compact, set, &es, &rs, now_ms)?;
    let bytes = base64url::decode(checked.payload_part().as_bytes()).expect("payload b64");
    let text = std::str::from_utf8(&bytes).expect("utf-8");
    let members = top_level_members(text).expect("object");
    let raw = |name: &str| {
        members
            .iter()
            .find(|m| m.key == name)
            .map(|m| m.raw)
            .expect("member")
    };
    Ok(Read {
        iat: raw("iat").parse().expect("iat"),
        exp: raw("exp").parse().expect("exp"),
        jti: decode_string(raw("jti")).expect("jti"),
    })
}

/// 受け口の模擬。受け取ったトークンを受け取った時刻で検証し、結果を数える。
#[derive(Default)]
struct Receiver {
    accepted: usize,
    expired: usize,
    bad_iat: usize,
    bad_exp: usize,
    bad_jti: usize,
    bad_span: usize,
    windows: HashSet<(i64, i64)>,
    jtis: HashSet<String>,
}

impl Receiver {
    fn accept(&mut self, compact: &str, set: &VerifyKeySet, now_ms: i64) {
        match verify(compact, set, now_ms) {
            Ok(read) => {
                self.accepted += 1;
                self.bad_iat += usize::from(read.iat != now_ms / 1000);
                self.bad_exp += usize::from(read.exp * 1000 <= now_ms);
                self.bad_jti += usize::from(read.jti != EVENT_JTIS[0].1);
                self.bad_span += usize::from(read.exp - read.iat != EXPECTED_SPAN_SECS);
                self.windows.insert((read.iat, read.exp));
                self.jtis.insert(read.jti);
            }
            Err(VerifyRejection::Expired) => self.expired += 1,
            Err(_) => {}
        }
    }
}

#[test]
fn rvpg9_every_send_takes_new_iat_and_exp_and_none_is_expired() {
    with_keys(|keys, _, set| {
        let claims = claims();
        let mut receiver = Receiver::default();
        for now_ms in SEND_TIMES_MS {
            receiver.accept(&send(&claims, now_ms, keys), set, now_ms);
        }
        let sends = SEND_TIMES_MS.len();
        assert_eq!(
            (receiver.accepted, receiver.expired),
            (sends, 0),
            "accepted, expired"
        );
        assert_eq!(
            (receiver.bad_iat, receiver.bad_exp, receiver.bad_jti),
            (0, 0, 0),
            "iat, exp, jti"
        );
        assert_eq!(receiver.windows.len(), sends, "distinct iat/exp pairs");
        assert_eq!(receiver.bad_span, 0, "exp - iat");
    });
}

/// `RVPG-8`: 事象ごとに、送出を繰り返しても `jti` は 1 種類で、変わるのは `iat`・`exp` だけ。〔モック〕
#[test]
fn rvpg8_jti_is_fixed_to_the_revocation_across_sends() {
    with_keys(|keys, _, set| {
        let sends = SEND_TIMES_MS.len();
        let mut all_jtis = HashSet::new();
        for (stored, expected) in EVENT_JTIS {
            let mut receiver = Receiver::default();
            for now_ms in SEND_TIMES_MS {
                let token = send(&claims_with(stored), now_ms, keys);
                receiver.accept(&token, set, now_ms);
            }
            assert_eq!(
                (receiver.accepted, receiver.expired),
                (sends, 0),
                "accepted, expired"
            );
            assert_eq!(
                (receiver.jtis.len(), receiver.windows.len()),
                (1, sends),
                "distinct jti, iat/exp pairs"
            );
            assert!(receiver.jtis.contains(expected), "jti spelling");
            all_jtis.extend(receiver.jtis);
        }
        assert_eq!(all_jtis.len(), EVENT_JTIS.len(), "distinct jti over events");
    });
}

/// 対照: 送出のたびに別の `OutboxJti` を使うと、`jti` の種類が送出の回数になる。
#[test]
fn rvpg8_counter_detects_new_jti_per_send() {
    with_keys(|keys, _, set| {
        let mut receiver = Receiver::default();
        for (n, now_ms) in (0u8..).zip(SEND_TIMES_MS) {
            let token = send(&claims_with(&[b'n', n]), now_ms, keys);
            receiver.accept(&token, set, now_ms);
        }
        let sends = SEND_TIMES_MS.len();
        assert_eq!(
            (receiver.accepted, receiver.jtis.len()),
            (sends, sends),
            "accepted, distinct jti"
        );
    });
}

/// 対照: 期限を 10 秒に設定すると、全ての送出の差が既定の期待値と違う。
#[test]
fn rvpg9_counter_detects_configured_span() {
    with_keys(|keys, _, set| {
        let config = AuthConfig::new().with_logout_token_lifetime(Duration::from_secs(10));
        let claims = claims();
        let mut receiver = Receiver::default();
        for now_ms in SEND_TIMES_MS {
            receiver.accept(&send_with(&config, &claims, now_ms, keys), set, now_ms);
        }
        let sends = SEND_TIMES_MS.len();
        assert_eq!(
            (receiver.accepted, receiver.bad_span),
            (sends, sends),
            "accepted, exp - iat"
        );
    });
}

/// 対照: 最初のトークンを取り直さずに使い回すと、最初の `exp` 以後の 2 件が期限切れになる。
#[test]
fn rvpg9_counter_detects_reused_first_token() {
    with_keys(|keys, _, set| {
        let token = send(&claims(), FIRST_SEND_MS, keys);
        let mut receiver = Receiver::default();
        for now_ms in SEND_TIMES_MS {
            receiver.accept(&token, set, now_ms);
        }
        assert_eq!(
            (receiver.accepted, receiver.expired),
            (2, 2),
            "accepted, expired"
        );
    });
}

/// 境界: `exp` の 1 ミリ秒前は受理し、`exp` ちょうどは拒む（SIGN-17）。
#[test]
fn first_token_expires_exactly_at_exp() {
    with_keys(|keys, _, set| {
        let token = send(&claims(), FIRST_SEND_MS, keys);
        assert!(verify(&token, set, FIRST_EXP_MS - 1).is_ok(), "before exp");
        assert!(
            matches!(
                verify(&token, set, FIRST_EXP_MS),
                Err(VerifyRejection::Expired)
            ),
            "at exp"
        );
    });
}
