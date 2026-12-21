//! handle なしのログイン（`allowCredentials` が空の認証）と resident key の登録の手順（`TASK-33` 2/8。
//! 手順の下書きは `docs/harness/handle-less-login.md`）。
//!
//! 役割: `residentKey` を選べる登録と、モーダル・conditional の handle なし認証を 1 回通し、ページ内で比べた真偽・長さ・
//! 失敗の名前だけを返す。サーバー側の検証（`PKEY-47` 等）は `TASK-716` 待ちで扱わない。結果は〔仮想〕で、`PKEY-30` を確定にしない
//! （ACPT-7・ACPT-8）。`mediation` の指定はこのファイルにだけ置く（`authentication.rs` は 0 件を保つ）。
//!
//! 安全: スクリプトは定数で、値は `args`（JSON）で渡す。`residentKey`・`mediation` は列挙から固定の語に写す（A03）。
//! 登録時の `user.id` はページ内のグローバルにだけ保持する。登録は credential ID を、後続のハンドル入力の認証用に
//! 不透明な `CredentialRef` としてだけ Rust へ渡し、`Debug` や記録へ出さない。認証（handle なし）は `userHandle`・署名・
//! `authenticatorData`・credential ID を返さない（SECR-11・SECR-23）。

use serde_json::{Value, json};

use crate::authentication::origin_host;
use crate::browser::{AuthenticatorKind, Evidence};
use crate::component::E2eComponentKind;
use crate::driver_process::DriverHandle;
use crate::harness::{E2eError, E2eErrorKind};
use crate::registration::RegistrationOutcome;
use crate::webauthn_error::WebAuthnErrorName;

/// 登録時の `residentKey`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResidentKeyRequirement {
    /// `'required'`（ケース A）。
    Required,
    /// `'discouraged'`（ケース B）。
    Discouraged,
}

impl ResidentKeyRequirement {
    fn as_js(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Discouraged => "discouraged",
        }
    }
}

/// handle なし認証の呼び方。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mediation {
    /// `mediation` を指定しない（H2）。
    Modal,
    /// `mediation: 'conditional'` と入力欄（H3）。
    Conditional,
}

impl Mediation {
    fn as_js(self) -> &'static str {
        match self {
            Self::Modal => "modal",
            Self::Conditional => "conditional",
        }
    }
}

/// resident key の登録のスクリプト。`[0]` RP ID、`[1]` origin、`[2]` residentKey。登録時の `user.id` は
/// ページ内のグローバルにだけ置く。返すのは既存の登録と同じ形で、credential ID は後続のハンドル入力の認証用に
/// 不透明な `CredentialRef` としてだけ渡す。
const REGISTER_SCRIPT: &str = r#"
const done = arguments[arguments.length - 1];
const rpId = arguments[0];
const expectedOrigin = arguments[1];
const residentKey = arguments[2];
(async () => {
    let phase = 'pre';
    try {
        if (location.origin !== expectedOrigin) {
            done({ ok: false, errorName: 'OriginMismatch' });
            return;
        }
        const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
        const b64u = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        const challenge = rnd(32);
        const userId = rnd(16);
        const opts = { publicKey: {
            rp: { id: rpId, name: 'e2e' },
            user: { id: userId, name: 'e2e-user', displayName: 'e2e-user' },
            challenge,
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
            authenticatorSelection: { residentKey, userVerification: 'required' },
            attestation: 'none',
            timeout: 60000
        }};
        phase = 'invoke';
        const pending = navigator.credentials.create(opts);
        phase = 'call';
        const cred = await pending;
        phase = 'post';
        const cd = JSON.parse(new TextDecoder().decode(cred.response.clientDataJSON));
        const credId = b64u(new Uint8Array(cred.rawId));
        window.__fandheE2eHandleLess = { userId: b64u(userId), credId };
        done({
            ok: true,
            credentialId: credId,
            idOk: cred.id === credId,
            typeOk: cred.type === 'public-key',
            attestationLen: cred.response.attestationObject.byteLength,
            clientDataTypeOk: cd.type === 'webauthn.create',
            originOk: cd.origin === expectedOrigin && location.origin === expectedOrigin,
            challengeOk: cd.challenge === b64u(challenge)
        });
    } catch (e) {
        done({ ok: false, errorName: phase === 'call' ? String((e && e.name) || 'Error') : 'HarnessScript' });
    }
})();
"#;

/// handle なし認証のスクリプト。`[0]` RP ID、`[1]` origin、`[2]` `'modal'` か `'conditional'`。
/// 期限・phase・固定名は `authentication.rs` と同じ形。入力欄は DOM の API で作る（HTML 文字列を組み立てない）。
const AUTHENTICATE_SCRIPT: &str = r#"
const done = arguments[arguments.length - 1];
const rpId = arguments[0];
const expectedOrigin = arguments[1];
const mode = arguments[2];
(async () => {
    let timedOut = false;
    const ctl = new AbortController();
    const timer = setTimeout(() => { timedOut = true; ctl.abort(); }, 10000);
    let finished = false;
    const finish = (result) => {
        if (finished) { return; }
        finished = true;
        clearTimeout(timer);
        done(result);
    };
    let phase = 'pre';
    try {
        const saved = window.__fandheE2eHandleLess;
        if (location.origin !== expectedOrigin) {
            finish({ ok: false, errorName: 'OriginMismatch' });
            return;
        }
        if (!saved) {
            finish({ ok: false, errorName: 'HarnessScript' });
            return;
        }
        const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
        const b64u = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        const challenge = rnd(32);
        const opts = { signal: ctl.signal, publicKey: {
            challenge,
            rpId,
            allowCredentials: [],
            userVerification: 'required',
            timeout: 15000
        }};
        if (mode === 'conditional') {
            opts.mediation = 'conditional';
            const input = document.createElement('input');
            input.setAttribute('type', 'text');
            input.setAttribute('autocomplete', 'username webauthn');
            document.body.appendChild(input);
            input.focus();
        }
        phase = 'invoke';
        const pending = navigator.credentials.get(opts);
        phase = 'call';
        const cred = await pending;
        phase = 'post';
        if (finished) { return; }
        clearTimeout(timer);
        const cd = JSON.parse(new TextDecoder().decode(cred.response.clientDataJSON));
        const ad = new Uint8Array(cred.response.authenticatorData);
        const sig = new Uint8Array(cred.response.signature);
        const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId)));
        let hashOk = ad.length >= 37;
        for (let i = 0; hashOk && i < 32; i++) { if (ad[i] !== rpHash[i]) { hashOk = false; } }
        const uh = cred.response.userHandle;
        const present = uh !== null && uh !== undefined && uh.byteLength > 0;
        finish({
            ok: true,
            typeOk: cred.type === 'public-key',
            idOk: b64u(new Uint8Array(cred.rawId)) === saved.credId,
            clientDataTypeOk: cd.type === 'webauthn.get',
            originOk: cd.origin === expectedOrigin && location.origin === expectedOrigin,
            challengeOk: cd.challenge === b64u(challenge),
            rpIdHashOk: hashOk,
            upOk: ad.length >= 37 && (ad[32] & 0x01) !== 0,
            uvOk: ad.length >= 37 && (ad[32] & 0x04) !== 0,
            userHandlePresent: present,
            userHandleOk: present && b64u(new Uint8Array(uh)) === saved.userId,
            authenticatorDataLen: ad.length,
            signatureLen: sig.length
        });
    } catch (e) {
        finish({ ok: false, errorName: timedOut ? 'HarnessTimeout' : (phase === 'call' ? String((e && e.name) || 'Error') : 'HarnessScript') });
    }
})();
"#;

/// 診断（H0。合否に数えない）のスクリプト。真偽だけを返し、取れないものは `null`。
const DIAGNOSE_SCRIPT: &str = r#"
const done = arguments[arguments.length - 1];
(async () => {
    let cond = null;
    try {
        if (window.PublicKeyCredential && typeof PublicKeyCredential.isConditionalMediationAvailable === 'function') {
            cond = (await PublicKeyCredential.isConditionalMediationAvailable()) === true;
        }
    } catch (e) { cond = null; }
    done({ secureContext: typeof window.isSecureContext === 'boolean' ? window.isSecureContext : null, conditionalMediation: cond });
})();
"#;

const CHECKS: [&str; 10] = [
    "typeOk",
    "idOk",
    "clientDataTypeOk",
    "originOk",
    "challengeOk",
    "rpIdHashOk",
    "upOk",
    "uvOk",
    "userHandlePresent",
    "userHandleOk",
];

/// handle なし認証 1 件の結果。真偽・長さ・失敗の名前だけで、`userHandle`・署名・authenticator data の値を持たない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleLessOutcome {
    asserted: bool,
    checks: [bool; 10],
    authenticator_data_len: u64,
    signature_len: u64,
    error_name: Option<WebAuthnErrorName>,
}

impl HandleLessOutcome {
    /// ページ内の比較（`userHandle` の有無と一致を含む）がすべて成り立ち、長さが条件（37 以上・1 以上）を満たすか。
    pub fn succeeded(&self) -> bool {
        self.asserted
            && self.checks.iter().all(|c| *c)
            && self.authenticator_data_len >= 37
            && self.signature_len >= 1
    }

    /// `get()` が失敗したときの `DOMException.name`（既知の名前の列挙。未知は `Other`）。
    pub fn error_name(&self) -> Option<WebAuthnErrorName> {
        self.error_name
    }

    /// 証拠の種類。常に〔仮想〕で、実機・Safari に数えない（ACPT-7・ACPT-8）。
    pub fn evidence(&self) -> Evidence {
        AuthenticatorKind::WebDriverVirtual.evidence()
    }

    pub(crate) fn from_value(v: &Value) -> Option<Self> {
        let b = |k: &str| v.get(k).and_then(Value::as_bool);
        if b("ok")? {
            let mut checks = [false; 10];
            for (slot, key) in checks.iter_mut().zip(CHECKS) {
                *slot = b(key)?;
            }
            Some(Self {
                asserted: true,
                checks,
                authenticator_data_len: v.get("authenticatorDataLen")?.as_u64()?,
                signature_len: v.get("signatureLen")?.as_u64()?,
                error_name: None,
            })
        } else {
            Some(Self {
                asserted: false,
                checks: [false; 10],
                authenticator_data_len: 0,
                signature_len: 0,
                error_name: Some(WebAuthnErrorName::from_dom_name(
                    v.get("errorName")?.as_str()?,
                )),
            })
        }
    }
}

/// H0 の診断。取れない値は `None`（不明）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleLessDiagnostics {
    /// `isSecureContext`。
    pub secure_context: Option<bool>,
    /// `PublicKeyCredential.isConditionalMediationAvailable()`。
    pub conditional_mediation: Option<bool>,
}

impl HandleLessDiagnostics {
    /// 記録に出す 1 行（真偽と `unknown` だけ）。
    pub fn line(&self) -> String {
        let f = |v: Option<bool>| v.map_or("unknown".to_owned(), |b| b.to_string());
        format!(
            "diagnostic: secure_context={} conditional_mediation={}",
            f(self.secure_context),
            f(self.conditional_mediation)
        )
    }
}

fn failed() -> E2eError {
    E2eError::new(E2eErrorKind::CommandFailed, E2eComponentKind::BrowserDriver)
}

/// A10: RP ID は試験用 origin のホストと完全一致に限る。
fn check_rp_id(origin: &str, rp_id: &str) -> Result<(), E2eError> {
    if origin_host(origin) == Some(rp_id) {
        Ok(())
    } else {
        Err(failed())
    }
}

/// `residentKey` を選んで登録を 1 回通す。呼ぶ前に `origin` へ移動済みで、仮想 authenticator を足してあること。
pub fn register_resident_once(
    handle: &DriverHandle,
    origin: &str,
    rp_id: &str,
    resident_key: ResidentKeyRequirement,
) -> Result<RegistrationOutcome, E2eError> {
    check_rp_id(origin, rp_id)?;
    let v = handle.execute_async(
        REGISTER_SCRIPT,
        &[json!(rp_id), json!(origin), json!(resident_key.as_js())],
    )?;
    RegistrationOutcome::from_value(&v).ok_or_else(failed)
}

/// `allowCredentials` を空にした認証を 1 回通す。同じページで [`register_resident_once`] を済ませてあること
/// （無ければ `HarnessScript`）。
pub fn authenticate_handle_less_once(
    handle: &DriverHandle,
    origin: &str,
    rp_id: &str,
    mediation: Mediation,
) -> Result<HandleLessOutcome, E2eError> {
    check_rp_id(origin, rp_id)?;
    let v = handle.execute_async(
        AUTHENTICATE_SCRIPT,
        &[json!(rp_id), json!(origin), json!(mediation.as_js())],
    )?;
    HandleLessOutcome::from_value(&v).ok_or_else(failed)
}

/// H0 の診断を取る。合否に数えない。
pub fn diagnose_once(handle: &DriverHandle) -> Result<HandleLessDiagnostics, E2eError> {
    let v = handle.execute_async(DIAGNOSE_SCRIPT, &[])?;
    Ok(HandleLessDiagnostics {
        secure_context: v.get("secureContext").and_then(Value::as_bool),
        conditional_mediation: v.get("conditionalMediation").and_then(Value::as_bool),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn success() -> Value {
        let mut v = json!({ "ok": true, "authenticatorDataLen": 37, "signatureLen": 70 });
        for k in CHECKS {
            v[k] = json!(true);
        }
        v
    }

    #[test]
    fn unknown_error_name_is_not_kept_or_printed() {
        let o =
            HandleLessOutcome::from_value(&json!({ "ok": false, "errorName": "leaky-value-123" }))
                .unwrap();
        let shown = format!("{o:?} {:?}", o.error_name());
        assert!(!shown.contains("leaky-value-123"), "{shown}");
        assert_eq!(o.error_name(), Some(WebAuthnErrorName::Other));
        assert!(!o.succeeded());
    }

    #[test]
    fn get_is_invoked_once_between_invoke_and_call_phases() {
        let invoke = AUTHENTICATE_SCRIPT.find("phase = 'invoke'").unwrap();
        let get = AUTHENTICATE_SCRIPT
            .find("navigator.credentials.get(opts)")
            .unwrap();
        let call = AUTHENTICATE_SCRIPT.find("phase = 'call'").unwrap();
        assert!(invoke < get && get < call);
        assert_eq!(
            AUTHENTICATE_SCRIPT
                .matches("navigator.credentials.get(")
                .count(),
            1
        );
    }

    #[test]
    fn any_false_check_or_short_length_is_not_success() {
        assert!(
            HandleLessOutcome::from_value(&success())
                .unwrap()
                .succeeded()
        );
        for k in CHECKS {
            let mut v = success();
            v[k] = json!(false);
            assert!(
                !HandleLessOutcome::from_value(&v).unwrap().succeeded(),
                "{k}"
            );
        }
        for (k, n) in [("authenticatorDataLen", 36), ("signatureLen", 0)] {
            let mut v = success();
            v[k] = json!(n);
            assert!(
                !HandleLessOutcome::from_value(&v).unwrap().succeeded(),
                "{k}"
            );
        }
    }

    #[test]
    fn malformed_responses_are_none() {
        for v in [
            json!({}),
            json!({ "ok": "yes" }),
            json!({ "ok": false }),
            json!({ "ok": true, "typeOk": true }),
            {
                let mut s = success();
                s.as_object_mut().unwrap().remove("userHandleOk");
                s
            },
            {
                let mut s = success();
                s["signatureLen"] = json!("70");
                s
            },
        ] {
            assert!(HandleLessOutcome::from_value(&v).is_none(), "{v}");
        }
    }

    #[test]
    fn authenticate_script_shape() {
        assert!(AUTHENTICATE_SCRIPT.contains("allowCredentials: []"));
        assert!(AUTHENTICATE_SCRIPT.contains("userVerification: 'required'"));
        // mediation は conditional の分岐の 1 か所だけ。modal では指定しない。
        assert_eq!(AUTHENTICATE_SCRIPT.matches("mediation").count(), 1);
        let cond = AUTHENTICATE_SCRIPT.find("mode === 'conditional'").unwrap();
        let med = AUTHENTICATE_SCRIPT.find("opts.mediation").unwrap();
        assert!(cond < med);
        assert_eq!(Mediation::Modal.as_js(), "modal");
        assert_eq!(Mediation::Conditional.as_js(), "conditional");
        // HTML 文字列を組み立てない。
        assert!(!AUTHENTICATE_SCRIPT.contains("innerHTML"));
    }

    #[test]
    fn scripts_return_only_booleans_lengths_and_names() {
        // 返す欄は固定。userHandle・署名の値の欄を持たない。
        for key in ["userHandle:", "signature:", "authenticatorData:"] {
            assert!(!AUTHENTICATE_SCRIPT.contains(key), "{key}");
        }
        assert!(REGISTER_SCRIPT.contains("authenticatorSelection: { residentKey,"));
        assert!(!REGISTER_SCRIPT.contains("residentKey: '"));
        assert_eq!(ResidentKeyRequirement::Required.as_js(), "required");
        assert_eq!(ResidentKeyRequirement::Discouraged.as_js(), "discouraged");
    }

    #[test]
    fn rp_id_must_match_origin_host() {
        assert!(check_rp_id("http://localhost:1", "localhost").is_ok());
        assert!(check_rp_id("http://localhost:1", "example.com").is_err());
    }

    #[test]
    fn diagnostics_line_has_only_booleans_or_unknown() {
        let d = HandleLessDiagnostics {
            secure_context: Some(true),
            conditional_mediation: None,
        };
        assert_eq!(
            d.line(),
            "diagnostic: secure_context=true conditional_mediation=unknown"
        );
    }
}
