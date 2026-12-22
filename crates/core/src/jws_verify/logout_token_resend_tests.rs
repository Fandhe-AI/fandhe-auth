//! 初回・再送・pull の各送出で `iat`・`exp` を取り直し、期限切れを送らないことの試験（TASK-379 の 5/8。`RVPG-9`）。〔モック〕
//! 受け口は模擬で、pull は同じ関数を呼ぶ 1 回の送出として表す。実際の送出はしない。
//! 合格しても確定にしない（ACPT-7）。失敗の表示は件数と固定のラベルだけ（SECR-23）。

use std::cell::Cell;
use std::collections::HashSet;

use super::logout_token_issue_tests::{verify_es256_only, with_keys};
use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify};
use super::*;
use crate::dpop::base64url;
use crate::dpop::json_shape::{decode_string, top_level_members};
use crate::logout_token::{
    LogoutTokenClaimParts, LogoutTokenClaims, LogoutTokenLifetime, issue_logout_token,
};

/// 合成の期限の長さ。要求値でも既定値でもない。
const LIFETIME_SECS: u32 = 120;
/// 初回の送出の時刻。秒の端数を持たせる。
const FIRST_SEND_MS: i64 = 1_700_000_000_750;
/// 最初のトークンの `exp`（秒の切り捨て + 期限の長さ）のミリ秒。
const FIRST_EXP_MS: i64 = 1_700_000_120_000;
/// 初回・再送・最初の `exp` ちょうどの再送・pull。
const SEND_TIMES_MS: [i64; 4] = [
    FIRST_SEND_MS,
    FIRST_SEND_MS + 30_000,
    FIRST_EXP_MS,
    FIRST_SEND_MS + 600_000,
];

fn claims() -> LogoutTokenClaims {
    LogoutTokenClaims::new(LogoutTokenClaimParts {
        iss: "https://issuer.example",
        sub: "user-1",
        aud: "svc-a",
        jti: "jti-1",
        sid: "sid-1",
    })
    .expect("claims")
}

fn send(claims: &LogoutTokenClaims, now_ms: i64, keys: &crate::jws_issue::IssueKeys<'_>) -> String {
    let lifetime = LogoutTokenLifetime::from_secs(LIFETIME_SECS).expect("non zero");
    issue_logout_token(claims, now_ms, lifetime, None, keys)
        .expect("issue")
        .expose()
        .to_owned()
}

/// 受け口の模擬。1 回目は失敗を返す。
#[derive(Default)]
struct Receiver {
    received: Cell<usize>,
}

impl Receiver {
    fn accept(&self) -> bool {
        self.received.set(self.received.get() + 1);
        self.received.get() > 1
    }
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

#[test]
fn rvpg9_every_send_takes_new_iat_and_exp_and_none_is_expired() {
    with_keys(|keys, _, set| {
        let claims = claims();
        let receiver = Receiver::default();
        let (mut delivered, mut accepted, mut expired) = (0, 0, 0);
        let (mut bad_iat, mut bad_exp, mut bad_jti) = (0, 0, 0);
        let mut windows = HashSet::new();
        for now_ms in SEND_TIMES_MS {
            let token = send(&claims, now_ms, keys);
            delivered += usize::from(receiver.accept());
            match verify(&token, set, now_ms) {
                Ok(read) => {
                    accepted += 1;
                    bad_iat += usize::from(read.iat != now_ms / 1000);
                    bad_exp += usize::from(read.exp * 1000 <= now_ms);
                    bad_jti += usize::from(read.jti != "jti-1");
                    windows.insert((read.iat, read.exp));
                }
                Err(VerifyRejection::Expired) => expired += 1,
                Err(_) => {}
            }
        }
        let sends = SEND_TIMES_MS.len();
        assert_eq!((receiver.received.get(), delivered), (sends, sends - 1));
        assert_eq!((accepted, expired), (sends, 0), "accepted, expired");
        assert_eq!((bad_iat, bad_exp, bad_jti), (0, 0, 0), "iat, exp, jti");
        assert_eq!(windows.len(), sends, "distinct iat/exp pairs");
    });
}

/// 対照: 最初のトークンを取り直さずに使い回すと、最初の `exp` 以後の 2 件が期限切れになる。
#[test]
fn rvpg9_counter_detects_reused_first_token() {
    with_keys(|keys, _, set| {
        let token = send(&claims(), FIRST_SEND_MS, keys);
        let (mut accepted, mut expired) = (0, 0);
        for now_ms in SEND_TIMES_MS {
            match verify(&token, set, now_ms) {
                Ok(_) => accepted += 1,
                Err(VerifyRejection::Expired) => expired += 1,
                Err(_) => {}
            }
        }
        assert_eq!((accepted, expired), (2, 2), "accepted, expired");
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
