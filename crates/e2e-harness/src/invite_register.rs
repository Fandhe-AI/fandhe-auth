//! 招待の開始の後の登録と完了の送信を、ブラウザのページから 1 回通す手順（TASK-247 7/8、`LIFE-10`）。
//!
//! 役割: options を受け、`navigator.credentials.create()` を呼び、完了を送って観測するだけ。完了の判定も
//! WebAuthn の検証もせず、呼び出し側の受付（試験用の模擬）が持つ。結果は〔仮想〕で、実機に数えない（ACPT-7）。
//! 前提: 招待の開始（`post_invite_start_once`）が受理され、仮想 authenticator を足してあること。招待の値は受け取らない。
//!
//! 安全: スクリプトは定数で値は引数（A03）。RP ID は `localhost`、送信先は同じ origin だけ（A10）。
//! state・challenge・`clientDataJSON` は戻り値に載せない（SECR-11）。

use serde_json::{Value, json};

use crate::component::E2eComponentKind;
use crate::driver_process::DriverHandle;
use crate::harness::{E2eError, E2eErrorKind};
use crate::registration::RegistrationOutcome;

/// `arguments[0]` が期待する origin。打ち切り（create 10 秒・fetch 各 5 秒）はハーネスの仮の値で、
/// 呼び出し側の script timeout はその合計より長くする。
const INVITED_REGISTER_SCRIPT: &str = r#"
const CREATE_TIMEOUT_MS = 10000;
const FETCH_TIMEOUT_MS = 5000;
const done = arguments[arguments.length - 1];
const expectedOrigin = arguments[0];
(async () => {
    const notSent = { kind: 'notSent' };
    // 'call' の間の例外だけをブラウザの拒否として name で返し、ほかは固定名 HarnessScript にする。
    let phase = 'pre';
    const post = async (path, body) => {
        const ctl = new AbortController();
        const timer = setTimeout(() => ctl.abort(), FETCH_TIMEOUT_MS);
        try {
            const r = await fetch(path, {
                method: 'POST',
                redirect: 'error',
                credentials: 'omit',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body),
                signal: ctl.signal
            });
            let j = null;
            try { j = await r.json(); } catch (_) {}
            return { kind: 'response', status: r.status, json: j };
        } catch (e) {
            return { kind: (e && e.name === 'AbortError') ? 'timeout' : 'notDelivered' };
        } finally {
            clearTimeout(timer);
        }
    };
    try {
        if (location.origin !== expectedOrigin) {
            done({ ok: false, errorName: 'OriginMismatch', finish: notSent });
            return;
        }
        const issued = await post('/invite/register/options', {});
        const o = issued.json;
        if (issued.status !== 200 || !o || typeof o.state !== 'string'
            || typeof o.challenge !== 'string' || typeof o.userId !== 'string') {
            done({ ok: false, errorName: 'HarnessScript', finish: notSent });
            return;
        }
        const b64u = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
        const opts = { publicKey: {
            rp: { id: 'localhost', name: 'e2e' },
            user: { id: unb64u(o.userId), name: 'e2e-user', displayName: 'e2e-user' },
            challenge: unb64u(o.challenge),
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
            authenticatorSelection: { residentKey: 'discouraged', userVerification: 'required' },
            attestation: 'none',
            timeout: CREATE_TIMEOUT_MS
        }};
        phase = 'invoke';
        const pending = navigator.credentials.create(opts);
        phase = 'call';
        const cred = await pending;
        phase = 'post';
        const clientData = new TextDecoder().decode(cred.response.clientDataJSON);
        const cd = JSON.parse(clientData);
        const credentialId = b64u(new Uint8Array(cred.rawId));
        const attestationLen = cred.response.attestationObject.byteLength;
        const sent = await post('/invite/register/finish', {
            state: o.state,
            credentialId: credentialId,
            clientDataJSON: clientData,
            attestationLen: attestationLen
        });
        const finish = sent.kind === 'response'
            ? { kind: 'response', status: sent.status,
                failed: sent.status === 401 && !!sent.json && sent.json.error === 'register_failed' }
            : { kind: sent.kind };
        done({
            ok: true,
            credentialId: credentialId,
            idOk: cred.id === credentialId,
            typeOk: cred.type === 'public-key',
            attestationLen: attestationLen,
            clientDataTypeOk: cd.type === 'webauthn.create',
            originOk: cd.origin === expectedOrigin && location.origin === expectedOrigin,
            challengeOk: cd.challenge === o.challenge,
            finish: finish
        });
    } catch (e) {
        done({ ok: false, errorName: phase === 'call' ? String((e && e.name) || 'Error') : 'HarnessScript', finish: notSent });
    }
})();
"#;

/// 完了の送信で観測した結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterFinishObservation {
    /// 200 を受け取った。
    Accepted,
    /// 401 で本文が `register_failed`（拒否として数える唯一の観測。状態コードは試験用の仮の値）。
    RegisterFailed,
    /// 上の 2 つ以外の状態コード。
    Unexpected {
        /// 受け取った状態コード。
        status: u16,
    },
    /// 通信の失敗・遮断（CSP を含む）。拒否に数えない。
    NotDelivered,
    /// 打ち切り時間を超えた。拒否に数えない。
    TimedOut,
    /// 完了を送る前に止まった。
    NotSent,
}

impl RegisterFinishObservation {
    /// 拒否として数えてよいか。`RegisterFailed` だけが真。
    pub fn is_rejection(self) -> bool {
        matches!(self, Self::RegisterFailed)
    }

    fn from_value(v: &Value) -> Option<Self> {
        Some(match v.get("kind")?.as_str()? {
            "notSent" => Self::NotSent,
            "timeout" => Self::TimedOut,
            "notDelivered" => Self::NotDelivered,
            "response" => {
                let status = u16::try_from(v.get("status")?.as_u64()?).ok()?;
                let failed = v.get("failed")?.as_bool()?;
                match status {
                    401 if failed => Self::RegisterFailed,
                    200 => Self::Accepted,
                    status => Self::Unexpected { status },
                }
            }
            _ => return None,
        })
    }
}

/// 登録と完了の送信 1 回の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitedRegistrationOutcome {
    registration: RegistrationOutcome,
    finish: RegisterFinishObservation,
}

impl InvitedRegistrationOutcome {
    /// ブラウザの登録の結果。
    pub fn registration(&self) -> &RegistrationOutcome {
        &self.registration
    }

    /// 完了の観測。
    pub fn finish(&self) -> RegisterFinishObservation {
        self.finish
    }

    /// ブラウザの登録が成功し、かつ受付が完了を受理したか。
    pub fn established(&self) -> bool {
        self.registration.succeeded() && self.finish == RegisterFinishObservation::Accepted
    }

    fn from_value(v: &Value) -> Option<Self> {
        Some(Self {
            registration: RegistrationOutcome::from_value(v)?,
            finish: RegisterFinishObservation::from_value(v.get("finish")?)?,
        })
    }
}

/// 呼ぶ前に `expected_origin`（`http://localhost:<port>`）へ移動済みであること。
pub fn register_invited_once(
    handle: &DriverHandle,
    expected_origin: &str,
) -> Result<InvitedRegistrationOutcome, E2eError> {
    let v = handle.execute_async(INVITED_REGISTER_SCRIPT, &[json!(expected_origin)])?;
    InvitedRegistrationOutcome::from_value(&v).ok_or(E2eError::new(
        E2eErrorKind::CommandFailed,
        E2eComponentKind::BrowserDriver,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webauthn_error::WebAuthnErrorName;

    fn success(finish: Value) -> Value {
        json!({
            "ok": true, "credentialId": "AbCd", "idOk": true, "typeOk": true,
            "attestationLen": 10, "clientDataTypeOk": true, "originOk": true, "challengeOk": true,
            "finish": finish
        })
    }

    fn response(status: u16, failed: bool) -> Value {
        json!({"kind": "response", "status": status, "failed": failed})
    }

    #[test]
    fn only_200_with_a_successful_registration_is_established() {
        use RegisterFinishObservation as O;
        let cases = [
            (response(200, false), O::Accepted),
            (response(401, true), O::RegisterFailed),
            (response(401, false), O::Unexpected { status: 401 }),
            (response(500, true), O::Unexpected { status: 500 }),
            (json!({"kind": "notDelivered"}), O::NotDelivered),
            (json!({"kind": "timeout"}), O::TimedOut),
            (json!({"kind": "notSent"}), O::NotSent),
        ];
        for (finish, want) in cases {
            let o = InvitedRegistrationOutcome::from_value(&success(finish)).unwrap();
            assert_eq!(o.finish(), want);
            assert_eq!(o.established(), want == O::Accepted, "{want:?}");
            assert_eq!(want.is_rejection(), want == O::RegisterFailed, "{want:?}");
        }
        let mut v = success(response(200, false));
        v["challengeOk"] = json!(false);
        assert!(
            !InvitedRegistrationOutcome::from_value(&v)
                .unwrap()
                .established()
        );
    }

    #[test]
    fn malformed_values_are_not_outcomes() {
        for finish in [
            json!({}),
            json!({"kind": "x"}),
            json!({"kind": "response"}),
            json!({"kind": "response", "status": 70000, "failed": false}),
        ] {
            assert!(InvitedRegistrationOutcome::from_value(&success(finish)).is_none());
        }
        let mut v = success(response(200, false));
        v.as_object_mut().unwrap().remove("finish");
        assert!(InvitedRegistrationOutcome::from_value(&v).is_none());
    }

    #[test]
    fn unknown_error_name_is_not_printed() {
        let v = json!({"ok": false, "errorName": "leaky-value-123", "finish": {"kind": "notSent"}});
        let o = InvitedRegistrationOutcome::from_value(&v).unwrap();
        assert!(!format!("{o:?}").contains("leaky-value-123"));
        assert_eq!(
            o.registration().error_name(),
            Some(WebAuthnErrorName::Other)
        );
        assert!(!o.established());
    }

    #[test]
    fn script_orders_options_create_and_finish() {
        let at = |needle: &str| INVITED_REGISTER_SCRIPT.find(needle).unwrap();
        let order = [
            at("post('/invite/register/options'"),
            at("phase = 'invoke'"),
            at("navigator.credentials.create(opts)"),
            at("phase = 'call'"),
            at("phase = 'post'"),
            at("post('/invite/register/finish'"),
        ];
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}");
    }
}
