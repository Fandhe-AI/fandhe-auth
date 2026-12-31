//! 開始した値の直列化と暗号の口。保存先には、全部を 1 つの暗号文にまとめて渡す
//! （`D-2026-12-30-2` の (3)(a)）。暗号の処理と鍵は利用側が持ち、ここには置かない（`DPOL-4`）。
//!
//! 平文は、長さを前置した欄（`<バイト長>:<値>`）の並びで、先頭の欄が形式の版。欄の欠け・余り・
//! 知らない版・正規でない数の綴りは拒む。値は、秘密の値と数の形、`issuer`・`client_id` が今の設定と
//! 同じこと、`token_endpoint`・`redirect_uri` が開始と同じ条件を満たすこと、期限が開始の時刻より後で
//! 差が開始で作りうる最大以内であることを見る。名前は仮称。
//!
//! `redirect_uri` は今の設定と比べない（設定を替えた直後の途中のログインを落とさないため。交換には
//! 開始時の値を使う）。`redirect_uri` だけが違う設定は、関連データでも分かれない。

use fandhe_auth_secret::SecretString;

use super::super::provider_metadata::is_https_url;
use super::super::request_values::{CodeVerifier, Nonce, RequestState};
use super::super::state_cookie::{BrowserBindingValue, StateCookieMaxAge};
use super::super::{AuthorizationSettings, CallbackGuard, PendingAuthorization, is_redirect_uri};
use crate::pending_port::{
    PendingContext, PendingSealFailed, PendingSealPort, PendingStartKey, SealedPending,
};
use crate::thin_verifier::ExpectedIssuer;

#[cfg(test)]
mod tests;

/// 平文の形式の版。欄の並びか意味を変えるときに上げる。
const FORMAT_VERSION: &str = "1";
/// 関連データの先頭の語。同じ鍵で作った別の用途の暗号文を持ち込めないようにする（仮の値）。
const CONTEXT_PURPOSE: &str = "fandhe-auth/client/pending-authorization/v1";
/// 版を含む欄の数。
const FIELDS: usize = 11;

impl PendingContext {
    /// 用途の語・発行者・`client_id`・保存の鍵を、長さを前置して連結する。
    pub(in super::super) fn new(
        issuer: &ExpectedIssuer,
        client_id: &str,
        key: &PendingStartKey,
    ) -> Self {
        Self::from_secret(encode(&[
            CONTEXT_PURPOSE,
            issuer.as_str(),
            client_id,
            key.as_secret().expose(),
        ]))
    }
}

impl PendingAuthorization {
    /// 全部の値を 1 つの暗号文にする。
    pub(in super::super) fn seal<C: PendingSealPort>(
        &self,
        cipher: &C,
        context: &PendingContext,
    ) -> Result<SealedPending, PendingSealFailed> {
        cipher.seal(context, &self.to_plaintext())
    }

    /// 復号して読み戻す。復号の失敗と値の違いは区別せず `None`。
    /// 時計のずれの許容幅は保存せず、今の設定の値を使う。
    pub(in super::super) fn open<C: PendingSealPort>(
        cipher: &C,
        context: &PendingContext,
        sealed: &SealedPending,
        settings: &AuthorizationSettings,
    ) -> Option<Self> {
        let plaintext = cipher.open(context, sealed).ok()?;
        Self::from_plaintext(&plaintext, settings)
    }

    fn to_plaintext(&self) -> SecretString {
        // 欄を足したら分解がコンパイルできなくなる形にする。
        let Self {
            state,
            nonce,
            code_verifier,
            issuer,
            client_id,
            redirect_uri,
            token_endpoint,
            guard,
        } = self;
        let CallbackGuard {
            browser_binding,
            started_at,
            clock_tolerance: _,
            state_cookie_same_site: _,
            expires_at,
        } = guard;
        encode(&[
            FORMAT_VERSION,
            state.expose(),
            nonce.expose(),
            code_verifier.expose(),
            issuer.as_str(),
            client_id,
            redirect_uri,
            token_endpoint,
            browser_binding.expose(),
            &started_at.to_string(),
            &expires_at.to_string(),
        ])
    }

    fn from_plaintext(plaintext: &SecretString, settings: &AuthorizationSettings) -> Option<Self> {
        let [
            version,
            state,
            nonce,
            code_verifier,
            issuer,
            client_id,
            redirect_uri,
            token_endpoint,
            browser_binding,
            started_at,
            expires_at,
        ] = expose_fields::<FIELDS>(plaintext.expose())?;
        if version != FORMAT_VERSION {
            return None;
        }
        let issuer = ExpectedIssuer::new(issuer).ok()?;
        // 暗号の口が関連データを照らさない場合の 2 段目。宛先は開始と同じ条件で確かめる。
        if issuer != settings.issuer
            || client_id != settings.client_id
            || !is_https_url(token_endpoint)
            || token_endpoint.contains(['?', '#'])
            || !is_redirect_uri(redirect_uri)
        {
            return None;
        }
        // 有効時間は設定で短くできるので、今の設定でなく上限と比べる。
        let (started_at, expires_at) = (number(started_at)?, number(expires_at)?);
        let lifetime = expires_at.checked_sub(started_at)?;
        if !(1..=i64::from(StateCookieMaxAge::MAX_SECS)).contains(&lifetime) {
            return None;
        }
        Some(Self {
            state: RequestState::from_opened(state)?,
            nonce: Nonce::from_opened(nonce)?,
            code_verifier: CodeVerifier::from_opened(code_verifier)?,
            issuer,
            client_id: client_id.to_owned(),
            redirect_uri: redirect_uri.to_owned(),
            token_endpoint: token_endpoint.to_owned(),
            guard: CallbackGuard {
                browser_binding: BrowserBindingValue::from_opened(browser_binding)?,
                started_at,
                clock_tolerance: settings.clock_tolerance,
                state_cookie_same_site: settings.state_cookie_same_site,
                expires_at,
            },
        })
    }
}

/// 欄を `<バイト長>:<値>` で並べる。
fn encode(fields: &[&str]) -> SecretString {
    // 再確保で途中の写しを残さないよう、上限の長さを先に取る（長さの桁は 20 まで）。
    let cap = fields.iter().map(|field| field.len() + 21).sum();
    let mut out = String::with_capacity(cap);
    for field in fields {
        out.push_str(&field.len().to_string());
        out.push(':');
        out.push_str(field);
    }
    SecretString::new(out)
}

/// 平文をちょうど `N` 個の欄に分けて返す。欠け・余り・長さの不一致は `None`。
fn expose_fields<const N: usize>(mut rest: &str) -> Option<[&str; N]> {
    let mut fields = [""; N];
    for field in &mut fields {
        let (len, tail) = rest.split_once(':')?;
        let len = usize::try_from(number(len)?).ok()?;
        (*field, rest) = tail.split_at_checked(len)?;
    }
    rest.is_empty().then_some(fields)
}

/// 正規の綴り（`i64` を書き出した形）の数だけを読む。
fn number(value: &str) -> Option<i64> {
    let parsed: i64 = value.parse().ok()?;
    (parsed.to_string() == value).then_some(parsed)
}
