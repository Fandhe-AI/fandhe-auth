//! 保留した認可要求（`/login?req=`）の、画面に出してよい値の判定（`UISF-5` の本体の部分を参照。TASK-774）。
//!
//! 呼び出し元への契約:
//! - 保留の内容は、[`pending_authz_display`] の結果だけから描画する。組込み先が保留の複製を別に持つことは型では防げない。
//! - 結果をログインの成否の入力にしない。コードを出すかは `PendingAuthzStore::resume_pending_authz` の戻り値で決める。
//! - [`PendingAuthzView::redirect_uri_html`] は文字の表示専用で、`href`・`src`・`Location` に使わない
//!   （`SafeHtml` は URL の scheme を守らない）。
//! - 結果は遷移先を持たない。戻り先は `return_to::validate_return_to` が判定する（`UISF-6`）。
//! - `login_hint` は保留にも結果にも持たない。組込み先は認可要求の `login_hint` でハンドル欄を埋めず、画面にも出さない
//!   （`UISF-20`・`OPRV-13`）。`UISF-20` は検討中で、欄が無いことは画面の確認の代わりにならない（`ACPT-7`）。
//!
//! 持たないもの: 案内の文言・描画・HTTP（組込み先。LIB-1）、時刻の取得と I/O（DPOL-1）。
//! `UISF-5` は検討中で、確定ではない（`ACPT-7`）。名前と置き場は仮称で人の確認待ち。

use std::fmt;

use crate::client_registry::ClientName;
use crate::db_contract::{AuthCodeClientId, AuthCodeRedirectUri, HeldPendingAuthz, StoreError};
use crate::ui_safety::SafeHtml;

/// 保留した認可要求の表示の判定の結果。
///
/// 無効のときは中身を持たず、理由も区別しない。
///
/// ```
/// use fandhe_auth_core::pending_authz_display::{PendingAuthzDisplay, pending_authz_display};
/// let d = pending_authz_display(Ok(None), 0);
/// assert!(matches!(d, PendingAuthzDisplay::Invalid));
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::pending_authz_display::{PendingAuthzDisplay, pending_authz_display};
/// let d = pending_authz_display(Ok(None), 0);
/// assert!(matches!(d, PendingAuthzDisplay::Invalid(_)));
/// ```
#[non_exhaustive]
pub enum PendingAuthzDisplay {
    /// 有効。表示してよい値だけを持つ。
    Shown(PendingAuthzView),
    /// 無効（存在しない・消費済み・期限切れ）。
    Invalid,
    /// 保存先の失敗で有効か分からない。有効と読まない。
    Unavailable,
}

impl fmt::Debug for PendingAuthzDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Shown(_) => "PendingAuthzDisplay::Shown(..)",
            Self::Invalid => "PendingAuthzDisplay::Invalid",
            Self::Unavailable => "PendingAuthzDisplay::Unavailable",
        })
    }
}

/// 有効な保留のうち、表示に使ってよい値。`nonce`・`state`・PKCE・scope・`prompt` は持たない。
///
/// 外から組み立てられず、`state`・`nonce` の口も無い。
///
/// ```
/// use fandhe_auth_core::pending_authz_display::PendingAuthzView;
/// fn f(v: &PendingAuthzView) {
///     let _ = (v.client(), v.redirect_uri_html());
/// }
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{AuthCodeClientId, AuthCodeRedirectUri};
/// use fandhe_auth_core::pending_authz_display::PendingAuthzView;
/// fn f(client: AuthCodeClientId, redirect_uri: AuthCodeRedirectUri) -> PendingAuthzView {
///     PendingAuthzView { client, redirect_uri }
/// }
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::pending_authz_display::PendingAuthzView;
/// fn f(v: &PendingAuthzView) {
///     let _ = v.state();
/// }
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::pending_authz_display::PendingAuthzView;
/// fn f(v: &PendingAuthzView) {
///     let _ = v.nonce();
/// }
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::pending_authz_display::PendingAuthzView;
/// fn f(v: &PendingAuthzView) {
///     let _ = v.login_hint();
/// }
/// ```
pub struct PendingAuthzView {
    client: AuthCodeClientId,
    redirect_uri: AuthCodeRedirectUri,
}

impl PendingAuthzView {
    /// クライアントの内部 ID。組込み先が登録を引くための値で、画面には出さない。
    #[must_use]
    pub fn client(&self) -> &AuthCodeClientId {
        &self.client
    }

    /// エスケープした `redirect_uri`。文字の表示専用。
    pub fn redirect_uri_html(&self) -> SafeHtml {
        let raw = self.redirect_uri.as_str();
        SafeHtml::escape_text(raw)
    }

    /// エスケープしたクライアント名。登録の型を公開するまで crate 内にとどめる。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "crate-private until the client registration types are made public by a human decision"
        )
    )]
    pub(crate) fn client_name_html(&self, name: &ClientName) -> SafeHtml {
        let raw = name.as_str();
        SafeHtml::escape_text(raw)
    }
}

impl fmt::Debug for PendingAuthzView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingAuthzView(..)")
    }
}

/// `find_pending_authz` の結果から、表示してよい値を決める。
///
/// - `now_ms`: 呼び出し元の時刻（UTC の Unix ミリ秒）。`now_ms >= expires_at_ms` は期限切れ。
/// - 戻り値: 拒否と「無い」は `Invalid`、`Retryable`・`Unknown` は `Unavailable`。
/// - `found` は値で受け、`Shown` 以外では中身をここで捨てる。
#[must_use]
pub fn pending_authz_display(
    found: Result<Option<HeldPendingAuthz>, StoreError>,
    now_ms: i64,
) -> PendingAuthzDisplay {
    match found {
        // 保存先の期限の判定が漏れても、期限切れの中身は出さない。
        Ok(Some(held)) if now_ms < held.expires_at_ms() => {
            let request = held.request();
            PendingAuthzDisplay::Shown(PendingAuthzView {
                client: request.client().clone(),
                redirect_uri: request.redirect_uri().clone(),
            })
        }
        Ok(Some(_) | None) | Err(StoreError::Rejected(_)) => PendingAuthzDisplay::Invalid,
        // `_` を使わない。`StoreError` が増えたら、振り分けの見直しをコンパイルで促す。
        Err(StoreError::Retryable | StoreError::Unknown) => PendingAuthzDisplay::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_registry::unbound::load_registrations;
    use crate::client_registry::{
        CommonLifetimeMax, FirstPartyRpLifetimeMax, RegistrationEntry, RegistrationValue,
        StatelessExceptionLifetimeMax,
    };
    use crate::provider_profile::ProviderProfile;

    fn registered_name_view(name: &str) -> SafeHtml {
        let text = |s: &str| RegistrationValue::Text(s.to_owned());
        let list =
            |s: &[&str]| RegistrationValue::TextList(s.iter().map(|v| (*v).to_owned()).collect());
        let items = [
            ("client_id", text("c")),
            ("client_name", text(name)),
            ("client_type", text("public")),
            ("redirect_uris", list(&["https://x.example/cb"])),
            ("default_scopes", list(&["openid"])),
            ("grantable_scopes", list(&["openid"])),
            ("token_lifetime_secs", RegistrationValue::Integer(11)),
            ("declared_max_lifetime_secs", RegistrationValue::Integer(22)),
            ("dpop_required", RegistrationValue::Flag(false)),
            ("first_party_rp", RegistrationValue::Flag(true)),
            (
                "stateless_verification_only",
                RegistrationValue::Flag(false),
            ),
        ];
        let entry =
            RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect());
        let loaded = load_registrations(
            vec![entry],
            ProviderProfile::Production,
            CommonLifetimeMax::new(u64::MAX),
            FirstPartyRpLifetimeMax::new(u64::MAX),
            StatelessExceptionLifetimeMax::new(u64::MAX),
        )
        .expect("test registration loads");
        let view = PendingAuthzView {
            client: AuthCodeClientId::new(vec![1]).expect("non-empty"),
            redirect_uri: AuthCodeRedirectUri::new("https://x.example/cb".to_owned())
                .expect("non-empty"),
        };
        view.client_name_html(loaded.get("c").expect("loaded").client_name())
    }

    // UISF-20: 欄を足すとこの分解がコンパイルできなくなる。足すときは `login_hint` を持たないことを見直す。
    #[test]
    fn view_carries_only_client_and_redirect_uri() {
        let view = PendingAuthzView {
            client: AuthCodeClientId::new(vec![1]).expect("non-empty"),
            redirect_uri: AuthCodeRedirectUri::new("https://x.example/cb".to_owned())
                .expect("non-empty"),
        };
        let PendingAuthzView {
            client: _,
            redirect_uri: _,
        } = view;
    }

    // UISF-2: 登録の表示名はエスケープして出す。期待は試験側のリテラル。
    #[test]
    fn client_name_is_escaped() {
        for (raw, expected) in [
            ("<b>x</b>", "&lt;b&gt;x&lt;/b&gt;"),
            ("\" onx='1'", "&quot; onx=&#x27;1&#x27;"),
            ("a &amp; b", "a &amp;amp; b"),
            ("日本 é", "日本 é"),
        ] {
            assert_eq!(registered_name_view(raw).as_str(), expected);
        }
    }
}
