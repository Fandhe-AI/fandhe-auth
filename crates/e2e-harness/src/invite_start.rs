//! 招待の開始（`POST /invite/start`）をブラウザのページから 1 回送り、観測した結果を返す手順（TASK-246 6/6、`LIFE-9`）。
//!
//! 役割: 受付の判定は呼び出し側の受付（試験用）が持つ。ここは送って観測するだけで、拒否を判定しない。
//! 拒否に数えるのは [`InviteStartObservation::InviteInvalid`]（401 かつ本文が `invite_invalid`）だけで、
//! 通信の失敗・時間切れ・想定外の状態コードを拒否と読まない（A04）。結果は〔仮想〕の環境での観測で、実機に数えない（ACPT-7）。
//!
//! 安全: スクリプトは定数で、値は引数で渡す（A03）。招待の値は `SecretString` で受け、`Debug`・誤り・戻り値に載せない（SECR-11）。

use serde_json::{Value, json};

use fandhe_auth_secret::SecretString;

use crate::component::E2eComponentKind;
use crate::driver_process::DriverHandle;
use crate::harness::{E2eError, E2eErrorKind};

/// `arguments[0]` が期待する origin、`arguments[1]` が招待の値（無ければ null）。
const START_SCRIPT: &str = r#"
// 打ち切り時間（ミリ秒）。ハーネスの WebAuthn の timeout（10 秒）に揃えた仮置きで、要件の値ではない。
// 超えたときは拒否に数えず `TimedOut` として返す。
const FETCH_TIMEOUT_MS = 10000;
const done = arguments[arguments.length - 1];
const expectedOrigin = arguments[0];
const invite = arguments[1];
(async () => {
    if (location.origin !== expectedOrigin) {
        done({ kind: 'preflight' });
        return;
    }
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), FETCH_TIMEOUT_MS);
    try {
        const body = invite === null ? {} : { invite: invite };
        const r = await fetch('/invite/start', {
            method: 'POST',
            redirect: 'error',
            credentials: 'omit',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            signal: ctl.signal
        });
        let err = null;
        try { const j = await r.json(); err = (j && typeof j.error === 'string') ? j.error : null; } catch (_) {}
        done({ kind: 'response', status: r.status, invalid: r.status === 401 && err === 'invite_invalid' });
    } catch (e) {
        done({ kind: (e && e.name === 'AbortError') ? 'timeout' : 'notDelivered' });
    } finally {
        clearTimeout(timer);
    }
})();
"#;

/// 1 回の送信で観測した結果。招待の値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteStartObservation {
    /// 200 を受け取った。
    Accepted,
    /// 401 で本文が `invite_invalid`（拒否として数える唯一の観測）。
    InviteInvalid,
    /// 上の 2 つ以外の状態コード。
    Unexpected {
        /// 受け取った状態コード。
        status: u16,
    },
    /// 通信の失敗・遮断（CSP を含む）。拒否に数えない。
    NotDelivered,
    /// 打ち切り時間を超えた。拒否に数えない。
    TimedOut,
    /// ページの origin が期待と違い、送らなかった。
    PreflightFailed,
}

impl InviteStartObservation {
    /// 拒否として数えてよいか。`InviteInvalid` だけが真。
    pub fn is_rejection(self) -> bool {
        matches!(self, Self::InviteInvalid)
    }

    pub(crate) fn from_value(v: &Value) -> Option<Self> {
        Some(match v.get("kind")?.as_str()? {
            "preflight" => Self::PreflightFailed,
            "timeout" => Self::TimedOut,
            "notDelivered" => Self::NotDelivered,
            "response" => {
                let status = u16::try_from(v.get("status")?.as_u64()?).ok()?;
                if v.get("invalid")?.as_bool()? {
                    Self::InviteInvalid
                } else if status == 200 {
                    Self::Accepted
                } else {
                    Self::Unexpected { status }
                }
            }
            _ => return None,
        })
    }
}

/// 呼ぶ前に `expected_origin` へ移動済みであること。`invite` が `None` なら値なしで送る。
pub fn post_invite_start_once(
    handle: &DriverHandle,
    expected_origin: &str,
    invite: Option<&SecretString>,
) -> Result<InviteStartObservation, E2eError> {
    // 招待の値は `execute_async` の引数にだけ入る。`E2eError` は種別と部品の種類だけを持ち、
    // 引数・スクリプト本文・応答を含まない（SECR-11・SECR-23）。
    let value = invite.map_or(Value::Null, |s| json!(s.expose()));
    let v = handle.execute_async(START_SCRIPT, &[json!(expected_origin), value])?;
    InviteStartObservation::from_value(&v).ok_or(E2eError::new(
        E2eErrorKind::CommandFailed,
        E2eComponentKind::BrowserDriver,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_401_with_invite_invalid_is_a_rejection() {
        let cases = [
            (json!({"kind":"response","status":401,"invalid":true}), true),
            (
                json!({"kind":"response","status":401,"invalid":false}),
                false,
            ),
            (
                json!({"kind":"response","status":200,"invalid":false}),
                false,
            ),
            (
                json!({"kind":"response","status":500,"invalid":false}),
                false,
            ),
            (json!({"kind":"notDelivered"}), false),
            (json!({"kind":"timeout"}), false),
            (json!({"kind":"preflight"}), false),
        ];
        for (v, want) in cases {
            let o = InviteStartObservation::from_value(&v).unwrap();
            assert_eq!(o.is_rejection(), want, "{v}");
        }
    }

    #[test]
    fn malformed_values_are_not_observations() {
        for v in [
            json!({}),
            json!({"kind":"x"}),
            json!({"kind":"response"}),
            json!({"kind":"response","status":70000,"invalid":false}),
        ] {
            assert!(InviteStartObservation::from_value(&v).is_none(), "{v}");
        }
    }

    #[test]
    fn status_200_is_accepted_and_others_keep_the_code() {
        let ok = json!({"kind":"response","status":200,"invalid":false});
        assert_eq!(
            InviteStartObservation::from_value(&ok),
            Some(InviteStartObservation::Accepted)
        );
        let odd = json!({"kind":"response","status":403,"invalid":false});
        assert_eq!(
            InviteStartObservation::from_value(&odd),
            Some(InviteStartObservation::Unexpected { status: 403 })
        );
    }
}
